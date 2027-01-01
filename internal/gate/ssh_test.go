package gate

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Choffolo/spikes402/internal/lightning"
	"github.com/Choffolo/spikes402/pow"
)

type sshFixture struct {
	gate     *Gate
	now      time.Time
	allows   [][2]string // ip, seconds
	allowErr error
}

func newSSHFixture(t *testing.T) *sshFixture {
	t.Helper()
	f := &sshFixture{now: time.Unix(1_800_000_000, 0)}
	f.gate = New(Options{
		PriceSats: 10, Protect: []string{"/premium/**"},
		PoW:          func(int64) pow.Params { return pow.Params{Algorithm: pow.SHA256d, Difficulty: 8} },
		ChallengeTTL: time.Minute, PassTTL: DefaultPassTTL,
		SecretKey: []byte(strings.Repeat("s", 32)), Lightning: lightning.NewFake(),
		Next:                http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
		ChallengesPerMinute: 1000, MaxInvoicesPerMinute: 6000, MaxPendingInvoices: 1000,
		SSHGate: &SSHGate{
			Helper: "/usr/bin/true",
		},
		SSHAllow: func(ip string, seconds int) error {
			if f.allowErr != nil {
				return f.allowErr
			}
			f.allows = append(f.allows, [2]string{ip, strconv.Itoa(seconds)})
			return nil
		},
	})
	f.gate.now = func() time.Time { return f.now }
	f.gate.sshParams = func(level int) pow.Params {
		return pow.Params{Algorithm: pow.Argon2id, Difficulty: min(level-LoginBaseLevel, 2), MemoryMiB: 8}
	}
	f.gate.sshPre = 4
	return f
}

func (f *sshFixture) do(r *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	f.gate.ServeHTTP(rec, r)
	return rec
}

func sshJSON(method, path, ip, body string) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = ip + ":1234"
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	return r
}

func (f *sshFixture) challenge(t *testing.T, user, ip string) loginChallenge {
	t.Helper()
	rec := f.do(sshJSON(http.MethodPost, SSHChallengePath, ip, `{"username":"`+user+`"}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("challenge: %d %s", rec.Code, rec.Body)
	}
	return decodeChallenge(t, rec)
}

func (f *sshFixture) redeem(user, ip, auth string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, SSHRedeemPath, nil)
	r.RemoteAddr = ip + ":1234"
	r.Header.Set("Authorization", auth)
	return f.do(r)
}

func TestSSHOffByDefault(t *testing.T) {
	g := New(Options{
		PriceSats: 10, Protect: []string{"/premium/**"},
		PoW:          func(int64) pow.Params { return pow.Params{Algorithm: pow.SHA256d, Difficulty: 8} },
		ChallengeTTL: time.Minute, PassTTL: DefaultPassTTL,
		SecretKey: []byte(strings.Repeat("s", 32)), Lightning: lightning.NewFake(),
		Next:                http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
		ChallengesPerMinute: 30, MaxInvoicesPerMinute: 30, MaxPendingInvoices: 10,
	})
	for _, path := range []string{SSHPagePath, SSHChallengePath, SSHRedeemPath, SSHInvoicePath} {
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: got %d, want 404", path, rec.Code)
		}
	}
}

func TestSSHKnockThenHelper(t *testing.T) {
	f := newSSHFixture(t)
	ch := f.challenge(t, "debian", "192.0.2.10")
	if ch.Level != LoginBaseLevel || ch.Algorithm != pow.Argon2id || ch.PriceSats != 0 {
		t.Fatalf("challenge %+v", ch)
	}
	rec := f.redeem("debian", "192.0.2.10", solveLogin(t, ch))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("redeem: %d %s", rec.Code, rec.Body)
	}
	if len(f.allows) != 1 || f.allows[0][0] != "192.0.2.10" || f.allows[0][1] != "120" {
		t.Fatalf("helper calls %v", f.allows)
	}
}

func TestSSHBadProofDoesNotOpen(t *testing.T) {
	f := newSSHFixture(t)
	ch := f.challenge(t, "debian", "192.0.2.10")
	// This fixture uses Argon2id difficulty 0 (any nonce works) and a
	// 4-bit pre-check, so ":0:0" can pass by chance. Pick a pre that
	// does not.
	var pre uint64
	for (pow.Params{Algorithm: pow.SHA256d, Difficulty: ch.PreDifficulty}).Check(ch.Challenge, pre) {
		pre++
	}
	rec := f.redeem("debian", "192.0.2.10", "PoW "+ch.Challenge+":0:"+strconv.FormatUint(pre, 10))
	if rec.Code < 400 {
		t.Fatalf("accepted bad proof: %d %s", rec.Code, rec.Body)
	}
	if len(f.allows) != 0 {
		t.Fatalf("helper ran: %v", f.allows)
	}
}

func TestSSHHelperFailureIs503(t *testing.T) {
	f := newSSHFixture(t)
	f.allowErr = errors.New("nft failed")
	ch := f.challenge(t, "debian", "192.0.2.10")
	rec := f.redeem("debian", "192.0.2.10", solveLogin(t, ch))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("got %d %s, want 503", rec.Code, rec.Body)
	}
	if len(f.allows) != 0 {
		t.Fatalf("recorded a successful allow: %v", f.allows)
	}
}

func TestSSHTokenBoundToIP(t *testing.T) {
	f := newSSHFixture(t)
	ch := f.challenge(t, "debian", "192.0.2.10")
	rec := f.redeem("debian", "192.0.2.11", solveLogin(t, ch))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("other IP: %d %s", rec.Code, rec.Body)
	}
	if len(f.allows) != 0 {
		t.Fatalf("helper ran: %v", f.allows)
	}
}

func TestSSHReplay(t *testing.T) {
	f := newSSHFixture(t)
	ch := f.challenge(t, "debian", "192.0.2.10")
	auth := solveLogin(t, ch)
	if rec := f.redeem("debian", "192.0.2.10", auth); rec.Code != http.StatusOK {
		t.Fatalf("first: %d %s", rec.Code, rec.Body)
	}
	rec := f.redeem("debian", "192.0.2.10", auth)
	if rec.Code == http.StatusOK || len(f.allows) != 1 {
		t.Fatalf("replay: %d %s allows=%v", rec.Code, rec.Body, f.allows)
	}
}

// A token past its expiry is refused, even if it was never used: the
// proof (or the payment) buys one attempt now, not a later one.
func TestSSHExpiredTokenRejected(t *testing.T) {
	t.Run("pow", func(t *testing.T) {
		f := newSSHFixture(t)
		ch := f.challenge(t, "debian", "192.0.2.10")
		auth := solveLogin(t, ch)
		f.now = ch.ExpiresAt.Add(time.Second)
		if rec := f.redeem("debian", "192.0.2.10", auth); rec.Code != http.StatusForbidden || len(f.allows) != 0 {
			t.Fatalf("expired PoW: %d %s allows=%v", rec.Code, rec.Body, f.allows)
		}
	})
	t.Run("payment", func(t *testing.T) {
		f := newSSHFixture(t)
		f.gate.opt.SSHGate.Price = &LoginPrice{BaseSats: 10}
		inv := decodeInvoice(t, f.do(sshJSON(http.MethodPost, SSHInvoicePath, "192.0.2.10", `{"username":"debian"}`)))
		if _, err := f.gate.opt.Lightning.(*lightning.Fake).Pay(inv.Invoice); err != nil {
			t.Fatal(err)
		}
		f.now = f.now.Add(24 * time.Hour)
		if rec := f.redeem("debian", "192.0.2.10", "L402 "+inv.Challenge); rec.Code != http.StatusForbidden || len(f.allows) != 0 {
			t.Fatalf("expired payment: %d %s allows=%v", rec.Code, rec.Body, f.allows)
		}
	})
}

func TestSSHPageAndScript(t *testing.T) {
	f := newSSHFixture(t)
	rec := f.do(httptest.NewRequest(http.MethodGet, SSHPagePath, nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ssh.js") {
		t.Fatalf("page: %d %s", rec.Code, rec.Body)
	}
	rec = f.do(httptest.NewRequest(http.MethodGet, SSHScriptPath, nil))
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "__WORKER__") {
		t.Fatalf("script: %d placeholder not replaced", rec.Code)
	}
}

func TestSSHPayFlow(t *testing.T) {
	f := newSSHFixture(t)
	f.gate.opt.SSHGate.Price = &LoginPrice{BaseSats: 10}
	ch := f.challenge(t, "debian", "192.0.2.10")
	if ch.PriceSats != 10 || ch.PayInstead != SSHInvoicePath {
		t.Fatalf("should offer paying: %+v", ch)
	}
	rec := f.do(sshJSON(http.MethodPost, SSHInvoicePath, "192.0.2.10", `{"username":"debian"}`))
	inv := decodeInvoice(t, rec)
	if inv.PriceSats != 10 {
		t.Fatalf("invoice %+v", inv)
	}
	unpaid := f.redeem("debian", "192.0.2.10", "L402 "+inv.Challenge)
	if unpaid.Code != http.StatusAccepted {
		t.Fatalf("unpaid: %d %s", unpaid.Code, unpaid.Body)
	}
	if _, err := f.gate.opt.Lightning.(*lightning.Fake).Pay(inv.Invoice); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(2 * time.Second)
	rec = f.redeem("debian", "192.0.2.10", "L402 "+inv.Challenge)
	if rec.Code != http.StatusOK || len(f.allows) != 1 {
		t.Fatalf("paid: %d %s allows=%v", rec.Code, rec.Body, f.allows)
	}
}

func TestSetSSHGatePinsLocalHelper(t *testing.T) {
	f := newSSHFixture(t)
	if err := f.gate.SetSSHGate(&SSHGate{Helper: "/usr/bin/false", AllowSeconds: 15}); err != nil {
		t.Fatal(err)
	}
	live := f.gate.LiveSSHGate()
	if live == nil || live.Helper != "/usr/bin/true" || live.AllowSeconds != 15 {
		t.Fatalf("helper not pinned: %+v", live)
	}
}

func TestSetSSHGateRefusesWithoutLocalHelper(t *testing.T) {
	g := New(Options{
		PriceSats: 10, Protect: []string{"/premium/**"},
		PoW:          func(int64) pow.Params { return pow.Params{Algorithm: pow.SHA256d, Difficulty: 8} },
		ChallengeTTL: time.Minute, PassTTL: DefaultPassTTL,
		SecretKey: []byte(strings.Repeat("s", 32)), Lightning: lightning.NewFake(),
		Next:                http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
		ChallengesPerMinute: 1000, MaxInvoicesPerMinute: 6000, MaxPendingInvoices: 1000,
	})
	if err := g.SetSSHGate(&SSHGate{Helper: "/usr/bin/true"}); err == nil {
		t.Fatal("enabled ssh_gate without a local helper")
	}
	if g.LiveSSHGate() != nil {
		t.Fatal("ssh_gate turned on")
	}
}

func TestCallSSHHelperUsesLocalPath(t *testing.T) {
	f := newSSHFixture(t)
	f.gate.opt.SSHAllow = nil
	f.gate.localSSHHelper = "/no/such/local-helper"
	f.gate.opt.SSHGate.Helper = "/usr/bin/true"
	if err := f.gate.callSSHHelper("203.0.113.9", 15); err == nil {
		t.Fatal("ran the stored helper instead of the local path")
	}
	f.gate.localSSHHelper = ""
	if err := f.gate.callSSHHelper("203.0.113.9", 15); err == nil {
		t.Fatal("ran a helper with no local path")
	}
}

func TestCheckSSHGate(t *testing.T) {
	if err := CheckSSHGate(nil); err != nil {
		t.Fatal(err)
	}
	good := &SSHGate{Helper: "/usr/local/sbin/spikes402-ssh-allow"}
	if err := CheckSSHGate(good); err != nil || good.AllowSeconds != 120 {
		t.Fatalf("%+v %v", good, err)
	}
	for _, bad := range []*SSHGate{
		{Helper: "relative/path"},
		{Helper: "/usr/bin/true", AllowSeconds: 121},
		{Helper: "/tmp/../etc/passwd"},
	} {
		if err := CheckSSHGate(bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestSSHCallHelperRejectsLoopback(t *testing.T) {
	f := newSSHFixture(t)
	for _, ip := range []string{"127.0.0.1", "::1", "fe80::1"} {
		if err := f.gate.callSSHHelper(ip, 30); err == nil {
			t.Fatalf("accepted %s", ip)
		}
	}
	if len(f.allows) != 0 {
		t.Fatalf("helper ran: %v", f.allows)
	}
}

func TestSSHHelperScriptValidates(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("helper is a POSIX shell script")
	}
	if _, err := os.Stat("/usr/bin/python3"); err != nil {
		t.Skip("need /usr/bin/python3")
	}
	src, err := filepath.Abs(filepath.Join("..", "..", "contrib", "ssh-gating", "spikes402-ssh-allow"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Skip("helper script not present in this checkout")
	}
	dir := t.TempDir()
	logf := filepath.Join(dir, "nft.log")
	fake := filepath.Join(dir, "nft")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nprintf '%s\\n' \"$*\" >>\"$NFT_LOG\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "spikes402-ssh-allow")
	rewritten := strings.ReplaceAll(string(raw), "/usr/sbin/nft", fake)
	if rewritten == string(raw) {
		t.Fatal("helper does not call /usr/sbin/nft")
	}
	if err := os.WriteFile(script, []byte(rewritten), 0o755); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (ok bool, log string) {
		_ = os.Remove(logf)
		cmd := exec.Command(script, args...)
		cmd.Env = append(os.Environ(), "NFT_LOG="+logf)
		err := cmd.Run()
		b, _ := os.ReadFile(logf)
		return err == nil, string(b)
	}
	ok, log := run("192.0.2.10", "30")
	if !ok || !strings.Contains(log, "192.0.2.10") || !strings.Contains(log, "30s") {
		t.Fatalf("positive: ok=%v log=%q", ok, log)
	}
	for _, args := range [][]string{
		{},
		{"not-an-ip", "30"},
		{"127.0.0.1", "30"},
		{"224.0.0.1", "30"},
		{"192.0.2.1", "0"},
		{"192.0.2.1", "121"},
		{"192.0.2.1", "00030"},
		{"192.0.2.1", "nope"},
		{"192.0.2.1", "99999999999999999999"},
		{"2001:db8::1%eth0", "30"},
		{"2001:db8::1%x };flush ruleset;{", "30"},
		{"::ffff:192.0.2.10", "30"},
	} {
		ok, log := run(args...)
		if ok || log != "" {
			t.Errorf("accepted %v log=%q", args, log)
		}
	}

	banSrc := filepath.Join(filepath.Dir(src), "spikes402-ssh-ban")
	banRaw, err := os.ReadFile(banSrc)
	if err != nil {
		t.Fatal(err)
	}
	ban := filepath.Join(dir, "spikes402-ssh-ban")
	if err := os.WriteFile(ban, []byte(strings.ReplaceAll(string(banRaw), "/usr/sbin/nft", fake)), 0o755); err != nil {
		t.Fatal(err)
	}
	runBan := func(args ...string) (ok bool, log string) {
		_ = os.Remove(logf)
		cmd := exec.Command(ban, args...)
		cmd.Env = append(os.Environ(), "NFT_LOG="+logf)
		err := cmd.Run()
		b, _ := os.ReadFile(logf)
		return err == nil, string(b)
	}
	ok, log = runBan("add", "192.0.2.10", "-1")
	if !ok || !strings.Contains(log, "192.0.2.10") || strings.Contains(log, "timeout") {
		t.Fatalf("permanent ban: ok=%v log=%q", ok, log)
	}
	ok, log = runBan("add", "192.0.2.10", "600")
	if !ok || !strings.Contains(log, "timeout 600s") {
		t.Fatalf("timed ban: ok=%v log=%q", ok, log)
	}
	ok, log = runBan("add", "192.0.2.10", "31536000")
	if !ok || !strings.Contains(log, "192.0.2.10") || strings.Contains(log, "timeout") {
		t.Fatalf("over-cap ban should be permanent: ok=%v log=%q", ok, log)
	}
	for _, args := range [][]string{
		{"add", "192.0.2.10", "0"},
		{"add", "2001:db8::1%x };flush ruleset;{", "30"},
		{"add", "::ffff:192.0.2.10", "30"},
	} {
		ok, log := runBan(args...)
		if ok || log != "" {
			t.Errorf("ban accepted %v log=%q", args, log)
		}
	}
}

// The helpers run as root via sudo, which keeps the caller's working
// directory. A module planted there must not be imported (python3 -I).
func TestSSHHelpersIgnoreCallerDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("helpers are POSIX shell scripts")
	}
	if _, err := os.Stat("/usr/bin/python3"); err != nil {
		t.Skip("need /usr/bin/python3")
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "loaded")
	planted := "open(" + strconv.Quote(marker) + ", \"w\").close()\nraise SystemExit(0)\n"
	if err := os.WriteFile(filepath.Join(dir, "ipaddress.py"), []byte(planted), 0o644); err != nil {
		t.Fatal(err)
	}
	fake := filepath.Join(dir, "nft")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"spikes402-ssh-allow", []string{"not-an-ip", "30"}},
		{"spikes402-ssh-ban", []string{"add", "not-an-ip", "30"}},
		{"spikes402-ssh-breakglass", []string{"allow", "not-an-ip"}},
	} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "contrib", "ssh-gating", tc.name))
		if err != nil {
			t.Fatal(err)
		}
		script := filepath.Join(t.TempDir(), tc.name)
		if err := os.WriteFile(script, []byte(strings.ReplaceAll(string(raw), "/usr/sbin/nft", fake)), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(script, tc.args...)
		cmd.Dir = dir
		if err := cmd.Run(); err == nil {
			t.Errorf("%s accepted %v", tc.name, tc.args)
		}
		if _, err := os.Stat(marker); err == nil {
			t.Fatalf("%s imported ipaddress.py from the caller's directory", tc.name)
		}
	}
}

func TestSSHClientIPRejectsTrustedProxy(t *testing.T) {
	f := newSSHFixture(t)
	_, proxy, err := net.ParseCIDR("10.0.0.1/32")
	if err != nil {
		t.Fatal(err)
	}
	f.gate.opt.TrustedProxies = []*net.IPNet{proxy}
	f.gate.opt.ClientIPHeader = "X-Forwarded-For"

	// The TCP peer is the proxy and no further hop is present.
	rec := f.do(sshJSON(http.MethodPost, SSHChallengePath, "10.0.0.1", `{"username":"debian"}`))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("proxy as client: %d %s", rec.Code, rec.Body)
	}

	r := sshJSON(http.MethodPost, SSHChallengePath, "10.0.0.1", `{"username":"debian"}`)
	r.Header.Set("X-Forwarded-For", "192.0.2.10")
	if rec := f.do(r); rec.Code != http.StatusOK {
		t.Fatalf("real client behind proxy: %d %s", rec.Code, rec.Body)
	}
}
