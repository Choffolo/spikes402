package gate

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Choffolo/spikes402/internal/lightning"
	"github.com/Choffolo/spikes402/pow"
)

type mcpSeen struct {
	method, path, body, auth, proof, enc string
}

type mcpFixture struct {
	gate *Gate
	ln   *countLN
	hits atomic.Int32
	seen []mcpSeen
}

func newMCPFixture(t *testing.T, perMin int, routes []MCPRoute) *mcpFixture {
	t.Helper()
	if perMin < 1 {
		perMin = 1000
	}
	if err := CheckMCPRoutes(routes, nil); err != nil {
		t.Fatal(err)
	}
	f := &mcpFixture{ln: &countLN{Fake: lightning.NewFake()}}
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		f.seen = append(f.seen, mcpSeen{
			method: r.Method, path: r.URL.Path, body: string(b),
			auth: r.Header.Get("Authorization"), proof: r.Header.Get(MCPAuthHeader),
			enc: r.Header.Get("Content-Encoding"),
		})
		f.hits.Add(1)
		if strings.Contains(r.Header.Get("Accept"), "text/event-stream") && r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: {\"ok\":true}\n\n")
			return
		}
		_, _ = io.WriteString(w, "from-origin")
	})
	f.gate = New(Options{
		PriceSats: 10, Protect: []string{"/premium/**"},
		PoW:          func(int64) pow.Params { return pow.Params{Algorithm: pow.SHA256d, Difficulty: 8} },
		ChallengeTTL: time.Minute, PassTTL: DefaultPassTTL,
		SecretKey: []byte(strings.Repeat("s", 32)), Lightning: f.ln, Next: origin,
		ChallengesPerMinute: perMin, MaxInvoicesPerMinute: 6000, MaxPendingInvoices: 1000,
		MCPRoutes: routes,
	})
	f.gate.now = func() time.Time { return time.Unix(1_800_000_000, 0) }
	return f
}

func demoRoute() MCPRoute {
	return MCPRoute{Path: "/mcp", ToolPrices: map[string]int{"cheap": 1, "premium": 50}}
}

func (f *mcpFixture) do(r *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	f.gate.ServeHTTP(rec, r)
	return rec
}

func (f *mcpFixture) post(target, body string, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	return f.do(req)
}

func rpcCall(method, tool string) string {
	if tool == "" {
		return `{"jsonrpc":"2.0","id":1,"method":"` + method + `"}`
	}
	return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `"}}`
}

func must402(t *testing.T, rec *httptest.ResponseRecorder) challengeBody {
	t.Helper()
	if rec.Code != http.StatusPaymentRequired {
		t.Fatalf("status %d, want 402: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("content-type %q", ct)
	}
	if strings.Contains(strings.ToLower(rec.Body.String()), "<html") {
		t.Fatalf("MCP 402 was HTML: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("cache-control %q", rec.Header().Get("Cache-Control"))
	}
	var b challengeBody
	if err := json.Unmarshal(rec.Body.Bytes(), &b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestMCPFreeDiscovery(t *testing.T) {
	f := newMCPFixture(t, 0, []MCPRoute{demoRoute()})
	body := "  {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n"
	for _, method := range []string{"initialize", "ping", "tools/list", "resources/list", "resources/templates/list", "prompts/list"} {
		f.seen = nil
		rec := f.post("/mcp", rpcCall(method, ""), nil)
		if rec.Code != http.StatusOK || rec.Body.String() != "from-origin" {
			t.Fatalf("%s: %d %q", method, rec.Code, rec.Body.String())
		}
	}
	rec := f.post("/MCP", body, nil) // case and surrounding space still free, body intact
	if rec.Code != http.StatusOK || len(f.seen) == 0 || f.seen[len(f.seen)-1].body != body {
		t.Fatalf("ping body: %d %q", rec.Code, f.seen)
	}
	rec = f.post("/mcp", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("notification: %d %s", rec.Code, rec.Body.String())
	}
	if f.ln.n.Load() != 0 {
		t.Fatalf("free discovery created %d invoices", f.ln.n.Load())
	}
}

func TestMCPFreeDiscoveryRateLimit(t *testing.T) {
	f := newMCPFixture(t, 2, []MCPRoute{demoRoute()})
	for i := 0; i < 2; i++ {
		if rec := f.post("/mcp", rpcCall("initialize", ""), nil); rec.Code != http.StatusOK {
			t.Fatalf("initialize %d: %d", i, rec.Code)
		}
	}
	rec := f.post("/mcp", rpcCall("tools/call", "premium"), nil)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status %d, want 429: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Header().Get("Content-Type"), "application/json") || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("429 headers: %v", rec.Header())
	}
	if f.ln.n.Load() != 0 || f.hits.Load() != 2 {
		t.Fatalf("invoices %d origin hits %d", f.ln.n.Load(), f.hits.Load())
	}
}

func TestMCPToolPricesAndBinding(t *testing.T) {
	f := newMCPFixture(t, 0, []MCPRoute{demoRoute()})
	cheap := must402(t, f.post("/mcp", rpcCall("tools/call", "cheap"), map[string]string{"Accept": "text/html"}))
	if cheap.PriceSats != 1 || cheap.Resource != "POST /mcp | tools/call | cheap" {
		t.Fatalf("cheap: %+v", cheap)
	}
	if len(cheap.PoW.Challenge) == 0 || !strings.Contains(cheap.PoW.Usage, "Spikes402-Authorization") {
		t.Fatalf("pow usage: %+v", cheap.PoW)
	}
	auth := f.headerValues(t, "/mcp", rpcCall("tools/call", "cheap"))
	if len(auth) != 2 || !strings.HasPrefix(auth[0], "L402 ") || !strings.HasPrefix(auth[1], "PoW ") {
		t.Fatalf("WWW-Authenticate: %q", auth)
	}
	prem := must402(t, f.post("/mcp", rpcCall("tools/call", "premium"), nil))
	if prem.PriceSats != 50 || prem.Resource != "POST /mcp | tools/call | premium" {
		t.Fatalf("premium: %+v", prem)
	}
	other := must402(t, f.post("/mcp", rpcCall("tools/call", "other"), nil))
	if other.PriceSats != 10 || other.Resource != "POST /mcp | tools/call | other" {
		t.Fatalf("unlisted: %+v", other)
	}
	read := must402(t, f.post("/mcp", rpcCall("resources/read", ""), nil))
	if read.PriceSats != 10 || read.Resource != "POST /mcp | resources/read | " {
		t.Fatalf("resources/read: %+v", read)
	}

	// A token for the cheap tool must not unlock the expensive one, and
	// must still unlock the cheap one afterwards (the mismatch does not
	// burn it). Both PoW and L402.
	pow := solve(t, cheap)
	rec := f.post("/mcp", rpcCall("tools/call", "premium"), map[string]string{"Authorization": pow})
	got := must402(t, rec)
	if !strings.Contains(got.Problem, "different resource") || f.hits.Load() != 0 {
		t.Fatalf("cheap pow on premium: %s hits %d", got.Problem, f.hits.Load())
	}
	rec = f.post("/MCP", rpcCall("tools/call", "cheap"), map[string]string{"Authorization": pow})
	if rec.Code != http.StatusOK || len(f.seen) != 1 || f.seen[0].auth != "" || f.seen[0].body != rpcCall("tools/call", "cheap") {
		t.Fatalf("cheap pow retry: %d %+v", rec.Code, f.seen)
	}

	l402 := f.pay(t, cheap)
	rec = f.post("/mcp", rpcCall("tools/call", "premium"), map[string]string{"Authorization": l402})
	got = must402(t, rec)
	if !strings.Contains(got.Problem, "different resource") {
		t.Fatalf("cheap l402 on premium: %s", got.Problem)
	}
	before := f.hits.Load()
	rec = f.post("/mcp", rpcCall("tools/call", "cheap"), map[string]string{"Authorization": l402})
	if rec.Code != http.StatusOK || f.hits.Load() != before+1 || f.seen[len(f.seen)-1].auth != "" {
		t.Fatalf("cheap l402 retry: %d %+v", rec.Code, f.seen)
	}
}

func TestMCPBearerPassthrough(t *testing.T) {
	f := newMCPFixture(t, 0, []MCPRoute{demoRoute()})
	ch := must402(t, f.post("/mcp", rpcCall("tools/call", "cheap"), map[string]string{"Authorization": "Bearer secret-token"}))
	proof := solve(t, ch)
	rec := f.post("/mcp", rpcCall("tools/call", "cheap"), map[string]string{
		"Authorization": "Bearer secret-token",
		MCPAuthHeader:   proof,
	})
	if rec.Code != http.StatusOK || len(f.seen) != 1 {
		t.Fatalf("%d %+v", rec.Code, f.seen)
	}
	if f.seen[0].auth != "Bearer secret-token" || f.seen[0].proof != "" {
		t.Fatalf("headers forwarded: %+v", f.seen[0])
	}

	// A second Authorization value that is itself a proof must not reach
	// the origin next to the bearer token.
	f.seen = nil
	ch = must402(t, f.post("/mcp", rpcCall("tools/call", "premium"), nil))
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(rpcCall("tools/call", "premium")))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Add("Authorization", "Bearer secret-token")
	req.Header.Add("Authorization", solve(t, ch))
	rec = f.do(req)
	if rec.Code != http.StatusOK || len(f.seen) != 1 || f.seen[0].auth != "Bearer secret-token" {
		t.Fatalf("second Authorization: %d %+v", rec.Code, f.seen)
	}
}

func TestMCPBatchAndOpaque(t *testing.T) {
	f := newMCPFixture(t, 0, []MCPRoute{demoRoute()})
	cases := []struct {
		name string
		body string
		res  string
	}{
		{"batch", `[{"jsonrpc":"2.0","id":1,"method":"initialize"}]`, "POST /mcp | batch | "},
		{"batch space", "  [\n]", "POST /mcp | batch | "},
		{"dup method", `{"method":"initialize","method":"tools/call","id":1}`, "POST /mcp |  | "},
		{"dup method escape", `{"method":"initialize","\u006dethod":"tools/call","id":1}`, "POST /mcp |  | "},
		{"dup name", `{"method":"tools/call","params":{"name":"cheap","name":"premium"},"id":1}`, "POST /mcp |  | "},
		{"trailing", `{"method":"initialize","id":1}{"method":"tools/call"}`, "POST /mcp |  | "},
		{"garbage", `{`, "POST /mcp |  | "},
		{"not json", `tools/call`, "POST /mcp |  | "},
	}
	for _, c := range cases {
		f.seen = nil
		got := must402(t, f.post("/mcp", c.body, nil))
		if got.PriceSats != 50 || got.Resource != c.res {
			t.Errorf("%s: price %d resource %q", c.name, got.PriceSats, got.Resource)
		}
		if len(f.seen) != 0 {
			t.Errorf("%s reached origin", c.name)
		}
	}
}

func TestMCPOversizedBodyForwarded(t *testing.T) {
	route := demoRoute()
	route.MaxBodyBytes = 32
	f := newMCPFixture(t, 0, []MCPRoute{route})
	payload := `{"method":"tools/call","params":{"name":"cheap"}}` + strings.Repeat("X", 40)
	send := func(auth string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		req.ContentLength = -1 // force the peek + MultiReader path
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		return f.do(req)
	}
	ch := must402(t, send(""))
	if ch.PriceSats != 50 || ch.Resource != "POST /mcp |  | " {
		t.Fatalf("oversized: %+v", ch)
	}
	rec := send(solve(t, ch))
	if rec.Code != http.StatusOK || len(f.seen) != 1 || f.seen[0].body != payload {
		t.Fatalf("forwarded %d %q", rec.Code, f.seen)
	}
}

func TestMCPEncodedBodyForwarded(t *testing.T) {
	f := newMCPFixture(t, 0, []MCPRoute{demoRoute()})
	const raw = "not-really-gzip-but-intact"
	send := func(auth string) *httptest.ResponseRecorder {
		return f.post("/mcp", raw, map[string]string{"Content-Encoding": "gzip", "Authorization": auth})
	}
	ch := must402(t, send(""))
	if ch.PriceSats != 50 {
		t.Fatalf("encoded price %d", ch.PriceSats)
	}
	rec := send(solve(t, ch))
	if rec.Code != http.StatusOK || len(f.seen) != 1 || f.seen[0].body != raw || f.seen[0].enc != "gzip" {
		t.Fatalf("encoded forward: %d %+v", rec.Code, f.seen)
	}
}

func TestMCPPlumbingAndNearPath(t *testing.T) {
	f := newMCPFixture(t, 0, []MCPRoute{demoRoute()})
	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	req.Header.Set("Accept", "text/event-stream")
	rec := f.do(req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "data:") {
		t.Fatalf("GET: %d %s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodDelete, "/mcp", nil)
	if rec = f.do(req); rec.Code != http.StatusOK {
		t.Fatalf("DELETE: %d", rec.Code)
	}
	req = httptest.NewRequest(http.MethodPost, "/mcp/secret", strings.NewReader(rpcCall("initialize", "")))
	req.Header.Set("Content-Type", "application/json")
	rec = f.do(req)
	if rec.Code != http.StatusMethodNotAllowed || f.hits.Load() != 2 {
		t.Fatalf("near: %d hits %d", rec.Code, f.hits.Load())
	}
	if rec = f.post("/mcp.json", rpcCall("initialize", ""), nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("/mcp.json: %d", rec.Code)
	}
}

func TestMCPWriteDeadlineCleared(t *testing.T) {
	f := newMCPFixture(t, 0, []MCPRoute{demoRoute()})
	rec := httptest.NewRecorder()
	dw := &deadlineWriter{ResponseWriter: rec}
	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	f.gate.ServeHTTP(dw, req)
	if !dw.cleared {
		t.Fatal("write deadline was not cleared")
	}
}

type deadlineWriter struct {
	http.ResponseWriter
	cleared bool
}

func (d *deadlineWriter) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		d.cleared = true
	}
	return nil
}

func (d *deadlineWriter) Unwrap() http.ResponseWriter { return d.ResponseWriter }

func TestMCPResourceStrings(t *testing.T) {
	route := &MCPRoute{Path: "/mcp"}
	if got := mcpResource(route, "post", mcpCall{kind: mcpSingle, method: "tools/call", tool: "cheap", named: true}); got != "POST /mcp | tools/call | cheap" {
		t.Fatal(got)
	}
	if got := mcpResource(route, "POST", mcpCall{kind: mcpBatch}); got != "POST /mcp | batch | " {
		t.Fatal(got)
	}
	if got := mcpResource(route, "POST", mcpCall{kind: mcpOpaque}); got != "POST /mcp |  | " {
		t.Fatal(got)
	}
}

func TestCheckMCPRoutes(t *testing.T) {
	ok := []MCPRoute{{Path: "/mcp", ToolPrices: map[string]int{"premium": 21}}}
	if err := CheckMCPRoutes(ok, nil); err != nil {
		t.Fatal(err)
	}
	if ok[0].MaxBodyBytes != defaultMCPBody || len(ok[0].FreeMethods) != len(defaultMCPFreeMethods) {
		t.Fatalf("defaults: %+v", ok[0])
	}
	for _, m := range ok[0].FreeMethods {
		if m == "tools/call" {
			t.Fatal("tools/call must not be free by default")
		}
	}
	logins := []LoginRoute{{Path: "/login", UsernameField: "u", Success: LoginSuccess{Status: []int{200}}}}
	bad := []MCPRoute{
		{Path: "/"},
		{Path: "/MCP"},
		{Path: "/mcp/*"},
		{Path: "/.spikes402/ssh"},
		{Path: "/login"},
		{Path: "/mcp", ToolPrices: map[string]int{"": 1}},
		{Path: "/mcp", ToolPrices: map[string]int{"x": 0}},
		{Path: "/mcp", ToolPrices: map[string]int{"x": maxMCPToolPrice + 1}},
		{Path: "/mcp", FreeMethods: []string{"*"}},
		{Path: "/mcp", FreeMethods: []string{"tools/*"}},
		{Path: "/mcp", MaxBodyBytes: -1},
	}
	for _, r := range bad {
		routes := []MCPRoute{r}
		if r.Path == "/login" {
			if CheckMCPRoutes(routes, logins) == nil {
				t.Errorf("accepted overlap %+v", r)
			}
			continue
		}
		if r.FreeMethods != nil && r.FreeMethods[0] == "tools/*" {
			// tools/* is a legal prefix; overlap and the other rows are the rejects.
			if err := CheckMCPRoutes(routes, nil); err != nil {
				t.Errorf("tools/*: %v", err)
			}
			continue
		}
		if CheckMCPRoutes(routes, nil) == nil {
			t.Errorf("accepted %+v", r)
		}
	}
	two := []MCPRoute{{Path: "/mcp"}, {Path: "/mcp/extra"}}
	if CheckMCPRoutes(two, nil) == nil {
		t.Fatal("nested mcp routes accepted")
	}
	var many []MCPRoute
	for i := 0; i < maxMCPRoutes+1; i++ {
		many = append(many, MCPRoute{Path: "/m" + strings.Repeat("x", i)})
	}
	// paths like /m, /mx, /mxx don't overlap; the count does.
	if err := CheckMCPRoutes(many, nil); err == nil {
		t.Fatal("21 routes accepted")
	}
}

func (f *mcpFixture) headerValues(t *testing.T, target, body string) []string {
	t.Helper()
	rec := f.post(target, body, nil)
	if rec.Code != http.StatusPaymentRequired {
		t.Fatalf("%d", rec.Code)
	}
	return rec.Header().Values("WWW-Authenticate")
}

func (f *mcpFixture) pay(t *testing.T, b challengeBody) string {
	t.Helper()
	pre, err := f.ln.Pay(b.L402.Invoice)
	if err != nil {
		t.Fatal(err)
	}
	return "L402 " + b.L402.Token + ":" + pre
}

// lnInvoices asks the fake node how many invoices exist by creating none;
// the map length is not exported, so count CreateInvoice via a fresh gate
// is not available. Tests that must prove "no invoice" use hits plus a
// counting backend. This helper walks nothing; callers that need a count
// use countLN. It stays so a mistaken call fails the build... removed.
type countLN struct {
	*lightning.Fake
	n atomic.Int32
}

func (c *countLN) CreateInvoice(ctx context.Context, amount int64, memo string, exp time.Duration) (lightning.Invoice, error) {
	c.n.Add(1)
	return c.Fake.CreateInvoice(ctx, amount, memo, exp)
}

func TestMCPInvoiceCapsOnGatedCallsOnly(t *testing.T) {
	ln := &countLN{Fake: lightning.NewFake()}
	routes := []MCPRoute{demoRoute()}
	if err := CheckMCPRoutes(routes, nil); err != nil {
		t.Fatal(err)
	}
	g := New(Options{
		PriceSats: 10, Protect: []string{"/premium/**"},
		PoW:          func(int64) pow.Params { return pow.Params{Algorithm: pow.SHA256d, Difficulty: 8} },
		ChallengeTTL: time.Minute, PassTTL: DefaultPassTTL,
		SecretKey: []byte(strings.Repeat("s", 32)), Lightning: ln,
		Next:                http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
		ChallengesPerMinute: 100, MaxInvoicesPerMinute: 6000, MaxPendingInvoices: 1000,
		MCPRoutes: routes,
	})
	g.now = func() time.Time { return time.Unix(1_800_000_000, 0) }
	post := func(body string, cookie *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, req)
		return rec
	}
	if rec := post(rpcCall("initialize", ""), nil); rec.Code != http.StatusOK || ln.n.Load() != 0 {
		t.Fatalf("free created %d invoices, status %d", ln.n.Load(), rec.Code)
	}
	rec := post(rpcCall("tools/call", "cheap"), nil)
	if rec.Code != http.StatusPaymentRequired || ln.n.Load() != 1 {
		t.Fatalf("first 402: %d invoices %d", rec.Code, ln.n.Load())
	}
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == SessionCookie {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("no session cookie")
	}
	rec = post(rpcCall("tools/call", "cheap"), cookie)
	if rec.Code != http.StatusPaymentRequired || ln.n.Load() != 1 {
		t.Fatalf("reused offer created invoice %d", ln.n.Load())
	}
	rec = post(rpcCall("tools/call", "premium"), cookie)
	if rec.Code != http.StatusPaymentRequired || ln.n.Load() != 2 {
		t.Fatalf("other tool: invoices %d", ln.n.Load())
	}
}

func TestApplyMCPPerRoute(t *testing.T) {
	routes := []MCPRoute{
		{Path: "/mcp", FreeMethods: []string{"ping"}, ToolPrices: map[string]int{"premium": 50}},
		{Path: "/agent", ToolPrices: map[string]int{"other": 7}},
	}
	if err := CheckMCPRoutes(routes, nil); err != nil {
		t.Fatal(err)
	}
	f := newMCPFixture(t, 0, routes)
	off := false
	if err := f.gate.ApplyMCP(&off, map[string]int{"nope": 0}); err == nil {
		t.Fatal("bad price accepted")
	}
	if rec := f.post("/mcp", rpcCall("ping", ""), nil); rec.Code != http.StatusOK {
		t.Fatalf("rejected overlay changed ping: %d", rec.Code)
	}
	if err := f.gate.ApplyMCP(&off, nil); err != nil {
		t.Fatal(err)
	}
	if rec := f.post("/mcp", rpcCall("ping", ""), nil); rec.Code != http.StatusPaymentRequired {
		t.Fatalf("custom free method still open: %d", rec.Code)
	}
	if rec := f.post("/agent", rpcCall("initialize", ""), nil); rec.Code != http.StatusPaymentRequired {
		t.Fatalf("default discovery on /agent: %d", rec.Code)
	}
	on := true
	if err := f.gate.ApplyMCP(&on, map[string]int{"premium": 3}); err != nil {
		t.Fatal(err)
	}
	// ping is the route's own free list, not the built-in defaults.
	if rec := f.post("/mcp", rpcCall("ping", ""), nil); rec.Code != http.StatusOK {
		t.Fatalf("ping not restored: %d", rec.Code)
	}
	if rec := f.post("/mcp", rpcCall("tools/list", ""), nil); rec.Code != http.StatusPaymentRequired {
		t.Fatalf("tools/list became free: %d", rec.Code)
	}
	if rec := f.post("/agent", rpcCall("initialize", ""), nil); rec.Code != http.StatusOK {
		t.Fatalf("/agent discovery: %d", rec.Code)
	}
	prem := must402(t, f.post("/mcp", rpcCall("tools/call", "premium"), nil))
	other := must402(t, f.post("/agent", rpcCall("tools/call", "other"), nil))
	if prem.PriceSats != 3 || other.PriceSats != 10 {
		t.Fatalf("override: premium %d other %d", prem.PriceSats, other.PriceSats)
	}
	if err := f.gate.ApplyMCP(nil, map[string]int{"other": 7, "premium": 50}); err != nil {
		t.Fatal(err)
	}
	prem = must402(t, f.post("/mcp", rpcCall("tools/call", "premium"), nil))
	other = must402(t, f.post("/agent", rpcCall("tools/call", "other"), nil))
	if prem.PriceSats != 50 || other.PriceSats != 7 {
		t.Fatalf("updated: premium %d other %d", prem.PriceSats, other.PriceSats)
	}
	if err := f.gate.ApplyMCP(nil, map[string]int{}); err != nil {
		t.Fatal(err)
	}
	prem = must402(t, f.post("/mcp", rpcCall("tools/call", "premium"), nil))
	other = must402(t, f.post("/agent", rpcCall("tools/call", "other"), nil))
	if prem.PriceSats != 10 || other.PriceSats != 10 {
		t.Fatalf("cleared: premium %d other %d", prem.PriceSats, other.PriceSats)
	}
	if rec := f.post("/mcp", rpcCall("ping", ""), nil); rec.Code != http.StatusOK {
		t.Fatalf("clearing prices closed ping: %d", rec.Code)
	}
	if err := f.gate.ApplyMCP(nil, nil); err != nil {
		t.Fatal(err)
	}
	prem = must402(t, f.post("/mcp", rpcCall("tools/call", "premium"), nil))
	other = must402(t, f.post("/agent", rpcCall("tools/call", "other"), nil))
	if prem.PriceSats != 50 || other.PriceSats != 7 {
		t.Fatalf("restored: premium %d other %d", prem.PriceSats, other.PriceSats)
	}

	bare := New(Options{
		PriceSats: 10, Protect: []string{"/x"},
		PoW:          func(int64) pow.Params { return pow.Params{Algorithm: pow.SHA256d, Difficulty: 8} },
		ChallengeTTL: time.Minute, SecretKey: []byte(strings.Repeat("s", 32)),
		Lightning: lightning.NewFake(), Next: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
		ChallengesPerMinute: 10, MaxInvoicesPerMinute: 10, MaxPendingInvoices: 10,
	})
	if err := bare.ApplyMCP(&off, map[string]int{"x": 0}); err != nil {
		t.Fatalf("no routes: %v", err)
	}
}
