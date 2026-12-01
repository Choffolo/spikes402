package gate

import (
	"errors"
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

func boolPtr(v bool) *bool { return &v }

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
			Helper:         "/usr/bin/true",
			RequireWatcher: boolPtr(false),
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
	f.gate.sshStart.Store(f.now.Unix())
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
	rec := f.redeem("debian", "192.0.2.10", "PoW "+ch.Challenge+":0:0")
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

func TestSSHWatcherFailClosed(t *testing.T) {
	f := newSSHFixture(t)
	f.gate.opt.SSHGate.RequireWatcher = boolPtr(true)
	f.gate.opt.SSHGate.WatcherGrace = 120
	f.gate.sshStart.Store(f.now.Add(-3 * time.Minute).Unix())
	rec := f.do(sshJSON(http.MethodPost, SSHChallengePath, "192.0.2.10", `{"username":"debian"}`))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "watcher") {
		t.Fatalf("got %d %s, want 503 about the watcher", rec.Code, rec.Body)
	}
	// A loopback heartbeat reopens knocks.
	hb := httptest.NewRequest(http.MethodPost, SSHHeartbeatPath, nil)
	hb.RemoteAddr = "127.0.0.1:9"
	if rec := f.do(hb); rec.Code != http.StatusNoContent {
		t.Fatalf("heartbeat: %d", rec.Code)
	}
	if rec := f.do(sshJSON(http.MethodPost, SSHChallengePath, "192.0.2.10", `{"username":"debian"}`)); rec.Code != http.StatusOK {
		t.Fatalf("after beat: %d %s", rec.Code, rec.Body)
	}
	// A heartbeat from a public address is ignored.
	bad := httptest.NewRequest(http.MethodPost, SSHHeartbeatPath, nil)
	bad.RemoteAddr = "192.0.2.10:9"
	if rec := f.do(bad); rec.Code != http.StatusForbidden {
		t.Fatalf("public heartbeat: %d", rec.Code)
	}
}

func TestSSHOutcomeResetsPair(t *testing.T) {
	f := newSSHFixture(t)
	ch := f.challenge(t, "debian", "192.0.2.10")
	if rec := f.redeem("debian", "192.0.2.10", solveLogin(t, ch)); rec.Code != http.StatusOK {
		t.Fatalf("redeem: %d", rec.Code)
	}
	acct := f.gate.loginAccount("debian")
	net := f.gate.loginNetwork(sshJSON(http.MethodPost, "/", "192.0.2.10", ""))
	if lvl := f.gate.ssh.Level(acct, net, f.now); lvl <= LoginBaseLevel {
		t.Fatalf("expected escalation after redeem, got %d", lvl)
	}
	body := `{"username":"debian","ip":"192.0.2.10","success":true}`
	r := httptest.NewRequest(http.MethodPost, SSHOutcomePath, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = "127.0.0.1:9"
	if rec := f.do(r); rec.Code != http.StatusNoContent {
		t.Fatalf("outcome: %d %s", rec.Code, rec.Body)
	}
	if lvl := f.gate.ssh.Level(acct, net, f.now); lvl != LoginBaseLevel {
		t.Fatalf("after success: level %d", lvl)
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

func TestCheckSSHGate(t *testing.T) {
	if err := CheckSSHGate(nil); err != nil {
		t.Fatal(err)
	}
	good := &SSHGate{Helper: "/usr/local/sbin/spikes402-ssh-allow"}
	if err := CheckSSHGate(good); err != nil || good.Port != 22 || good.AllowSeconds != 120 || !*good.RequireWatcher {
		t.Fatalf("%+v %v", good, err)
	}
	for _, bad := range []*SSHGate{
		{Helper: "relative/path"},
		{Helper: "/usr/bin/true", Port: 70000},
		{Helper: "/usr/bin/true", AllowSeconds: 121},
		{Helper: "/tmp/../etc/passwd"},
		{Helper: "/usr/bin/true", WatcherGrace: 1},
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
	script, err := filepath.Abs(filepath.Join("..", "..", "contrib", "ssh-gating", "spikes402-ssh-allow"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(script); err != nil {
		t.Skip("helper script not present in this checkout")
	}
	// A relative path from internal/gate to contrib.
	for _, args := range [][]string{
		{},
		{"not-an-ip", "30"},
		{"127.0.0.1", "30"},
		{"224.0.0.1", "30"},
		{"192.0.2.1", "0"},
		{"192.0.2.1", "121"},
		{"192.0.2.1", "nope"},
	} {
		cmd := execHelper(script, args...)
		if err := cmd; err == nil {
			t.Errorf("accepted %v", args)
		}
	}
}

func execHelper(script string, args ...string) error {
	cmd := exec.Command(script, args...)
	return cmd.Run()
}
