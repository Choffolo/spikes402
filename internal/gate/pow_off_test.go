package gate

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Choffolo/spikes402/internal/lightning"
	"github.com/Choffolo/spikes402/pow"
)

func lightningOnlyFixture(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	f.gate.opt.PowDisabled = true
	return f
}

func TestLightningOnly402HasNoPoW(t *testing.T) {
	f := lightningOnlyFixture(t)
	rec := f.get("/premium/article", "", "")
	if rec.Code != http.StatusPaymentRequired {
		t.Fatalf("status %d %s", rec.Code, rec.Body)
	}
	auth := strings.Join(rec.Header().Values("WWW-Authenticate"), " ")
	if strings.Contains(auth, "PoW") || !strings.Contains(auth, "L402") {
		t.Fatalf("WWW-Authenticate %q", auth)
	}
	var raw map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	if _, ok := raw["pow"]; ok {
		t.Fatalf("JSON still has pow: %s", rec.Body)
	}
	if raw["l402"] == nil {
		t.Fatal("missing l402")
	}

	html := f.get("/premium/article", "", "text/html")
	page := html.Body.String()
	for _, leak := range []string{`id="pow-box"`, "pow-worker", "Solve the puzzle", "solve a math puzzle"} {
		if strings.Contains(page, leak) {
			t.Errorf("HTML 402 still has %q", leak)
		}
	}
	if !strings.Contains(page, "Pay with Lightning") && !strings.Contains(page, "lightning:") {
		t.Fatal("HTML 402 has no Lightning payment")
	}
}

func TestLightningOnlyRejectsPoW(t *testing.T) {
	on := newFixture(t)
	b := on.challenge(t, "/premium/article")
	proof := solve(t, b)

	off := lightningOnlyFixture(t)
	off.gate.sign = on.gate.sign
	off.gate.opt.SecretKey = on.gate.opt.SecretKey

	if rec := off.get("/premium/article", proof, ""); rec.Code == http.StatusOK {
		t.Fatal("previously issued PoW proof was accepted")
	}
	fresh := off.challenge(t, "/premium/article")
	if rec := off.get("/premium/article", "PoW "+fresh.L402.Token+":1", ""); rec.Code == http.StatusOK {
		t.Fatal("fresh PoW proof was accepted")
	}
}

func TestLightningOnlyPayWorks(t *testing.T) {
	f := lightningOnlyFixture(t)
	b := f.challenge(t, "/premium/article")
	if b.L402 == nil {
		t.Fatal("no invoice")
	}
	rec := f.get("/premium/article", f.pay(t, b), "")
	if rec.Code != http.StatusOK || rec.Body.String() != "content of /premium/article" {
		t.Fatalf("paid: %d %s", rec.Code, rec.Body)
	}
}

func TestLightningOnlyInvoiceCap503(t *testing.T) {
	hits := 0
	f := lightningOnlyFixture(t)
	f.gate.opt.Next = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Write([]byte("content of " + r.URL.Path))
	})
	f.gate.pending = newPendingOffers(1)
	if rec := f.get("/premium/a", "", ""); rec.Code != http.StatusPaymentRequired {
		t.Fatalf("first: %d", rec.Code)
	}
	req := httptest.NewRequest(http.MethodGet, "/premium/b", nil)
	req.RemoteAddr = "192.0.2.9:1"
	rec := httptest.NewRecorder()
	f.gate.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("cap: %d %s retry=%q", rec.Code, rec.Body, rec.Header().Get("Retry-After"))
	}
	if hits != 0 {
		t.Fatalf("origin hit %d times", hits)
	}
}

func TestLightningOnlyNodeError503(t *testing.T) {
	hits := 0
	node := &scriptedNode{}
	node.fail.Store(true)
	g := New(Options{
		PriceSats: 10, Protect: []string{"/premium/**"},
		PoW:          func(int64) pow.Params { return pow.Params{Algorithm: pow.SHA256d, Difficulty: 8} },
		ChallengeTTL: time.Minute, PassTTL: DefaultPassTTL,
		SecretKey: []byte(strings.Repeat("s", 32)), Lightning: node,
		Next:                http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }),
		ChallengesPerMinute: 1000, MaxInvoicesPerMinute: 6000, MaxPendingInvoices: 1000,
		PowDisabled: true,
	})
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/premium/article", nil))
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("node error: %d %s", rec.Code, rec.Body)
	}
	if hits != 0 {
		t.Fatal("origin hit")
	}
}

func TestLightningOnlyPause503(t *testing.T) {
	f := lightningOnlyFixture(t)
	s := f.gate.Settings()
	s.Paused = true
	if err := f.gate.UpdateSettings(s); err != nil {
		t.Fatal(err)
	}
	rec := f.get("/premium/article", "", "")
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("pause: %d %s", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), "temporarily unavailable") {
		t.Fatalf("pause body %q", rec.Body)
	}
	if strings.Contains(strings.Join(rec.Header().Values("WWW-Authenticate"), " "), "L402") {
		t.Fatal("pause created an invoice")
	}
}

func TestLightningOnlyRateLimitUnchanged(t *testing.T) {
	f := lightningOnlyFixture(t)
	f.gate.limiter = newRateLimiter(1)
	if rec := f.get("/premium/a", "", ""); rec.Code != http.StatusPaymentRequired {
		t.Fatalf("first: %d", rec.Code)
	}
	rec := f.get("/premium/b", "", "")
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("rate: %d %s", rec.Code, rec.Body)
	}
}

func TestLightningOnlyMCP(t *testing.T) {
	f := newMCPFixture(t, 0, []MCPRoute{demoRoute()})
	f.gate.opt.PowDisabled = true
	rec := f.post("/mcp", rpcCall("ping", ""), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("free discovery: %d %s", rec.Code, rec.Body)
	}
	rec = f.post("/mcp", rpcCall("tools/call", "cheap"), nil)
	b := must402(t, rec)
	if b.L402 == nil || strings.Contains(rec.Body.String(), `"pow"`) {
		t.Fatalf("gated call: %s", rec.Body)
	}
	if strings.Contains(strings.Join(rec.Header().Values("WWW-Authenticate"), " "), "PoW") {
		t.Fatal("MCP 402 still offers PoW")
	}
	pre, err := f.ln.Pay(b.L402.Invoice)
	if err != nil {
		t.Fatal(err)
	}
	rec = f.post("/mcp", rpcCall("tools/call", "cheap"), map[string]string{"Authorization": "L402 " + b.L402.Token + ":" + pre})
	if rec.Code != http.StatusOK {
		t.Fatalf("paid MCP: %d %s", rec.Code, rec.Body)
	}
}

func TestLightningOnlyLogin(t *testing.T) {
	f := newLoginFixture(t)
	f.gate.opt.PowDisabled = true
	f.gate.opt.LoginPrice = &LoginPrice{BaseSats: 10}
	f.succeed = func(string) bool { return false }

	rec := f.do(loginReq("alice", "192.0.2.1", ""))
	if rec.Code != http.StatusPaymentRequired {
		t.Fatalf("login 402: %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), `"algorithm"`) || strings.Contains(rec.Body.String(), `"challenge"`) || strings.Contains(strings.Join(rec.Header().Values("WWW-Authenticate"), " "), "PoW") {
		t.Fatalf("login still offers Argon2: %s %v", rec.Body, rec.Header())
	}
	var offer loginChallenge
	if err := json.Unmarshal(rec.Body.Bytes(), &offer); err != nil || offer.PriceSats != 10 || offer.PayInstead != LoginInvoicePath {
		t.Fatalf("pay offer %+v %v", offer, err)
	}

	inv := decodeInvoice(t, f.invoiceFor("alice", "192.0.2.1"))
	if inv.PriceSats != 10 {
		t.Fatalf("base price %d", inv.PriceSats)
	}
	pre := f.pay(t, inv)
	redeem := f.redeemPaid("L402 "+inv.Challenge+":"+pre, "192.0.2.1")
	if redeem.Code != http.StatusNoContent {
		t.Fatalf("redeem: %d %s", redeem.Code, redeem.Body)
	}
	cookies := redeem.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("login pass cookies: %d", len(cookies))
	}
	if rec := f.do(loginReq("alice", "192.0.2.1", "", cookies[0])); rec.Code == http.StatusOK {
		t.Fatal("failed login reached a free success")
	}

	inv2 := decodeInvoice(t, f.invoiceFor("alice", "192.0.2.1"))
	if inv2.PriceSats != 20 {
		t.Fatalf("escalated price %d, want 20", inv2.PriceSats)
	}

	if rec := f.do(loginReq("alice", "192.0.2.1", "PoW deadbeef:1:1")); rec.Code == http.StatusFound && f.calls > 1 {
		t.Fatal("Argon2 proof accepted")
	}
	if rec := f.redeemPaid("PoW deadbeef:1:1", "192.0.2.1"); rec.Code != http.StatusForbidden {
		t.Fatalf("PoW redeem: %d %s", rec.Code, rec.Body)
	}

	f.gate.loginPay.lim = LoginInvoiceLimits{1, 100, 100, 100, 100}
	decodeInvoice(t, f.invoiceFor("bob", "198.51.100.1"))
	cap := f.invoiceFor("bob", "198.51.100.1")
	if cap.Code != http.StatusServiceUnavailable || cap.Header().Get("Retry-After") == "" || strings.Contains(cap.Body.String(), `"challenge"`) {
		t.Fatalf("login cap: %d %s", cap.Code, cap.Body)
	}
}

func TestLightningOnlySSH(t *testing.T) {
	f := newSSHFixture(t)
	f.gate.opt.PowDisabled = true
	f.gate.opt.SSHGate.Price = &LoginPrice{BaseSats: 10}

	rec := f.do(sshJSON(http.MethodPost, SSHChallengePath, "192.0.2.10", `{"username":"debian"}`))
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"algorithm"`) || strings.Contains(rec.Body.String(), `"challenge"`) {
		t.Fatalf("ssh challenge: %d %s", rec.Code, rec.Body)
	}
	if rec := f.redeem("debian", "192.0.2.10", "PoW deadbeef:1:1"); rec.Code != http.StatusForbidden || len(f.allows) != 0 {
		t.Fatalf("ssh PoW: %d allows=%v", rec.Code, f.allows)
	}

	inv := decodeInvoice(t, f.do(sshJSON(http.MethodPost, SSHInvoicePath, "192.0.2.10", `{"username":"debian"}`)))
	if _, err := f.gate.opt.Lightning.(*lightning.Fake).Pay(inv.Invoice); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(2 * time.Second)
	rec = f.redeem("debian", "192.0.2.10", "L402 "+inv.Challenge)
	if rec.Code != http.StatusOK || len(f.allows) != 1 {
		t.Fatalf("ssh paid: %d %s allows=%v", rec.Code, rec.Body, f.allows)
	}

	f.gate.sshPay.lim = LoginInvoiceLimits{1, 100, 100, 100, 100}
	decodeInvoice(t, f.do(sshJSON(http.MethodPost, SSHInvoicePath, "198.51.100.8", `{"username":"other"}`)))
	cap := f.do(sshJSON(http.MethodPost, SSHInvoicePath, "198.51.100.8", `{"username":"other"}`))
	if cap.Code != http.StatusServiceUnavailable || cap.Header().Get("Retry-After") == "" || strings.Contains(cap.Body.String(), `"algorithm"`) {
		t.Fatalf("ssh cap: %d %s", cap.Code, cap.Body)
	}
}

func TestLightningOnlyWallStatus(t *testing.T) {
	f := lightningOnlyFixture(t)
	rec := f.get(WallStatusPath, "", "")
	var s struct {
		PowEnabled bool `json:"pow_enabled"`
	}
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &s) != nil || s.PowEnabled {
		t.Fatalf("wall-status: %d %s", rec.Code, rec.Body)
	}
	on := newFixture(t)
	rec = on.get(WallStatusPath, "", "")
	if json.Unmarshal(rec.Body.Bytes(), &s) != nil || !s.PowEnabled {
		t.Fatalf("default wall-status: %s", rec.Body)
	}
}

func TestPowEnabledRegressionPayOrWork(t *testing.T) {
	f := newFixture(t)
	b := f.challenge(t, "/premium/article")
	if b.L402 == nil || b.PoW.Challenge == "" {
		t.Fatalf("default still offers both: %+v", b)
	}
	if rec := f.get("/premium/article", solve(t, b), ""); rec.Code != http.StatusOK {
		t.Fatalf("PoW still works: %d", rec.Code)
	}
}

func redeemPass(t *testing.T, f *fixture, target, auth string) *http.Cookie {
	t.Helper()
	rec := f.send("GET", target, map[string]string{"Authorization": auth, RedeemHeader: "cookie"})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("redeem pass: %d %s", rec.Code, rec.Body)
	}
	pass := cookieNamed(rec, passPrefix)
	if pass == nil {
		t.Fatal("no pass cookie")
	}
	return pass
}

func TestLightningOnlyRejectsPoWPasses(t *testing.T) {
	f := newFixture(t)
	f.gate.opt.PassTTL = 60 * time.Second

	powPass := redeemPass(t, f, "/premium/article", solve(t, f.challenge(t, "/premium/article")))
	paidPass := redeemPass(t, f, "/premium/paid", f.pay(t, f.challenge(t, "/premium/paid")))

	// Older issuers left the paid marker off: treat as PoW-earned.
	legacy, err := f.gate.sign.sign(claims{
		ID: "legacy", Resource: hashResource("GET /premium/legacy"),
		Expires: f.now.Add(time.Minute).Unix(), Kind: "pass",
	})
	if err != nil {
		t.Fatal(err)
	}
	legacyCookie := &http.Cookie{Name: passName(hashResource("GET /premium/legacy")), Value: legacy}

	if rec := f.send("GET", "/premium/article", nil, powPass); rec.Code != http.StatusOK {
		t.Fatalf("pow_enabled=true PoW pass: %d", rec.Code)
	}

	f.gate.opt.PowDisabled = true
	if rec := f.send("GET", "/premium/article", nil, powPass); rec.Code == http.StatusOK {
		t.Fatal("PoW-earned page pass accepted after pow_enabled=false")
	}
	if rec := f.send("GET", "/premium/legacy", nil, legacyCookie); rec.Code == http.StatusOK {
		t.Fatal("unmarked page pass accepted after pow_enabled=false")
	}
	if rec := f.send("GET", "/premium/paid", nil, paidPass); rec.Code != http.StatusOK || rec.Body.String() != "content of /premium/paid" {
		t.Fatalf("paid page pass: %d %s", rec.Code, rec.Body)
	}
}

func TestLightningOnlyRejectsPoWLoginPasses(t *testing.T) {
	f := newLoginFixture(t)
	f.succeed = func(string) bool { return true }

	ch := decodeChallenge(t, f.do(loginReq("alice", "192.0.2.1", "")))
	r := httptest.NewRequest(http.MethodPost, LoginRedeemPath, nil)
	r.RemoteAddr = "192.0.2.1:1"
	r.Header.Set("Authorization", solveLogin(t, ch))
	redeem := f.do(r)
	if redeem.Code != http.StatusNoContent || len(redeem.Result().Cookies()) != 1 {
		t.Fatalf("pow redeem: %d %s", redeem.Code, redeem.Body)
	}
	powPass := redeem.Result().Cookies()[0]
	if rec := f.do(loginReq("alice", "192.0.2.1", "", powPass)); rec.Code != http.StatusFound || f.calls != 1 {
		t.Fatalf("pow_enabled=true login pass: %d calls=%d", rec.Code, f.calls)
	}

	chDave := decodeChallenge(t, f.do(loginReq("dave", "192.0.2.1", "")))
	rDave := httptest.NewRequest(http.MethodPost, LoginRedeemPath, nil)
	rDave.RemoteAddr = "192.0.2.1:1"
	rDave.Header.Set("Authorization", solveLogin(t, chDave))
	daveRedeem := f.do(rDave)
	if daveRedeem.Code != http.StatusNoContent || len(daveRedeem.Result().Cookies()) != 1 {
		t.Fatalf("dave pow redeem: %d %s", daveRedeem.Code, daveRedeem.Body)
	}
	davePass := daveRedeem.Result().Cookies()[0]

	f.gate.opt.PowDisabled = true
	f.gate.opt.LoginPrice = &LoginPrice{BaseSats: 10}
	if rec := f.do(loginReq("dave", "192.0.2.1", "", davePass)); f.calls != 1 {
		t.Fatalf("PoW-earned login pass reached origin: %d calls=%d", rec.Code, f.calls)
	}

	legacy, err := f.gate.sign.sign(claims{
		ID: "legacy-login", Resource: loginResource(&f.gate.opt.LoginRoutes[0]),
		Expires: f.now.Add(time.Minute).Unix(), Kind: "loginpass",
		Acct: f.gate.loginAccount("bob"), Net: f.gate.loginNetwork(loginReq("bob", "192.0.2.1", "")),
		Level: LoginBaseLevel,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec := f.do(loginReq("bob", "192.0.2.1", "", &http.Cookie{Name: loginPassCookie, Value: legacy})); f.calls != 1 {
		t.Fatalf("unmarked login pass reached origin: %d calls=%d", rec.Code, f.calls)
	}

	inv := decodeInvoice(t, f.invoiceFor("carol", "192.0.2.1"))
	pre := f.pay(t, inv)
	paidRedeem := f.redeemPaid("L402 "+inv.Challenge+":"+pre, "192.0.2.1")
	if paidRedeem.Code != http.StatusNoContent || len(paidRedeem.Result().Cookies()) != 1 {
		t.Fatalf("paid redeem: %d %s", paidRedeem.Code, paidRedeem.Body)
	}
	if rec := f.do(loginReq("carol", "192.0.2.1", "", paidRedeem.Result().Cookies()[0])); rec.Code != http.StatusFound || f.calls != 2 {
		t.Fatalf("paid login pass: %d calls=%d", rec.Code, f.calls)
	}
}

func TestLightningOnlySSHPageOmitsProofButton(t *testing.T) {
	f := newSSHFixture(t)
	on := f.do(httptest.NewRequest(http.MethodGet, SSHPagePath, nil))
	if !strings.Contains(on.Body.String(), "Compute the proof") {
		t.Fatal("pow-on SSH page missing the proof button")
	}
	f.gate.opt.PowDisabled = true
	f.gate.opt.SSHGate.Price = &LoginPrice{BaseSats: 10}
	off := f.do(httptest.NewRequest(http.MethodGet, SSHPagePath, nil))
	if strings.Contains(off.Body.String(), "Compute the proof") || strings.Contains(off.Body.String(), `id="solve"`) {
		t.Fatalf("Lightning-only SSH page still has the proof button: %s", off.Body)
	}
	if !strings.Contains(off.Body.String(), "Pay with Lightning") {
		t.Fatal("Lightning-only SSH page missing the pay button")
	}
}
