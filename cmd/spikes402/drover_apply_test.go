package main

import (
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Choffolo/spikes402/internal/botid"
	"github.com/Choffolo/spikes402/internal/drover"
	"github.com/Choffolo/spikes402/internal/gate"
	"github.com/Choffolo/spikes402/internal/lightning"
	"github.com/Choffolo/spikes402/pow"
)

// A signed config sets pause, and the next one reverts it.
func TestApplyDroverPauseAndRevert(t *testing.T) {
	g := gate.New(gate.Options{
		PriceSats: 10,
		Protect:   []string{"/premium/**"},
		PoW:       func(int64) pow.Params { return pow.Params{Algorithm: pow.SHA256d, Difficulty: 8} },
		SecretKey: []byte(strings.Repeat("s", 32)),
		Lightning: lightning.NewFake(),
		Next:      http.NotFoundHandler(),

		ChallengeTTL: time.Minute, ChallengesPerMinute: 100, MaxInvoicesPerMinute: 100, MaxPendingInvoices: 100,

		PausedPoWDifficulty: 12,
	})
	decision := func(version int, paused bool) drover.Decision {
		var d drover.Decision
		d.Config.Version = version
		d.Config.Settings.Paused = &paused
		return d
	}
	applyDrover(g, decision(1, true))
	if !g.Settings().Paused {
		t.Fatal("signed config did not pause")
	}
	bits := 40
	d := decision(2, true)
	d.Config.Settings.PausedPoWDifficulty = &bits
	applyDrover(g, d)
	if g.Settings().PausedPoWDifficulty != 40 {
		t.Fatalf("signed difficulty not applied: %d", g.Settings().PausedPoWDifficulty)
	}
	tooHigh := 41
	d.Config.Settings.PausedPoWDifficulty = &tooHigh
	applyDrover(g, d)
	if g.Settings().PausedPoWDifficulty != 40 {
		t.Fatalf("out-of-range difficulty applied: %d", g.Settings().PausedPoWDifficulty)
	}
	applyDrover(g, decision(3, false))
	if g.Settings().Paused {
		t.Fatal("signed config did not revert the pause")
	}
}

const googleUA = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"

func applyGate(t *testing.T, opt gate.Options) *gate.Gate {
	t.Helper()
	if opt.PriceSats == 0 {
		opt.PriceSats = 10
	}
	if opt.Protect == nil {
		opt.Protect = []string{"/premium/**"}
	}
	if opt.PoW == nil {
		opt.PoW = func(int64) pow.Params { return pow.Params{Algorithm: pow.SHA256d, Difficulty: 8} }
	}
	if len(opt.SecretKey) == 0 {
		opt.SecretKey = []byte(strings.Repeat("s", 32))
	}
	if opt.Lightning == nil {
		opt.Lightning = lightning.NewFake()
	}
	if opt.Next == nil {
		opt.Next = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("page"))
		})
	}
	if opt.ChallengeTTL == 0 {
		opt.ChallengeTTL = time.Minute
	}
	if opt.ChallengesPerMinute == 0 {
		opt.ChallengesPerMinute = 1000
	}
	if opt.MaxInvoicesPerMinute == 0 {
		opt.MaxInvoicesPerMinute = 100
	}
	if opt.MaxPendingInvoices == 0 {
		opt.MaxPendingInvoices = 100
	}
	return gate.New(opt)
}

func googleClassifier() *botid.Classifier {
	c := botid.New([]botid.Bot{{Name: "Googlebot", UserAgent: "Googlebot", IPRangesURL: "x"}}, nil)
	c.SetRanges("Googlebot", []netip.Prefix{netip.MustParsePrefix("20.0.0.0/24")})
	return c
}

func doGate(g *gate.Gate, method, target, ip, ua, body string, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.RemoteAddr = net.JoinHostPort(ip, "1234")
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	return rec
}

func droverVer(v int) drover.Decision {
	var d drover.Decision
	d.Config.Version = v
	return d
}

func TestApplyDroverBotPolicies(t *testing.T) {
	g := applyGate(t, gate.Options{
		Classifier: googleClassifier(),
		Policies:   map[string]gate.Policy{"impostor": {Action: gate.ActionBlock}},
	})
	// Omitted bot_policies keeps the wall's own policy.
	d := droverVer(1)
	applyDrover(g, d)
	if g.Settings().Policies["impostor"].Action != gate.ActionBlock || g.Settings().Policies["Googlebot"].Action != "" {
		t.Fatalf("nil bot_policies changed the wall: %+v", g.Settings().Policies)
	}
	if rec := doGate(g, http.MethodGet, "/premium/a", "6.6.6.6", googleUA, "", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("wall impostor policy: %d", rec.Code)
	}

	d = droverVer(2)
	d.Config.Settings.BotPolicies = map[string]drover.BotPolicy{
		"Googlebot": {Action: "free"},
	}
	applyDrover(g, d)
	rec := doGate(g, http.MethodGet, "/premium/a", "20.0.0.5", googleUA, "", nil)
	class := rec.Header().Get(gate.ClassHeader)
	if rec.Code != http.StatusOK || rec.Body.String() != "page" || !strings.Contains(class, "verified") || !strings.Contains(class, "Googlebot") {
		t.Fatalf("verified Googlebot: %d %q %q", rec.Code, class, rec.Body.String())
	}
	rec = doGate(g, http.MethodGet, "/premium/a", "6.6.6.6", googleUA, "", nil)
	class = rec.Header().Get(gate.ClassHeader)
	if rec.Code != http.StatusPaymentRequired || !strings.Contains(class, "impostor") {
		t.Fatalf("impostor must still be challenged: %d %q", rec.Code, class)
	}

	// One bad entry rejects the whole map.
	d = droverVer(3)
	d.Config.Settings.BotPolicies = map[string]drover.BotPolicy{
		"Googlebot": {Action: "ban"},
		"impostor":  {Action: "pay", PriceMultiplier: -2},
	}
	applyDrover(g, d)
	if g.Settings().Policies["Googlebot"].Action != gate.ActionFree || len(g.Settings().Policies) != 1 {
		t.Fatalf("invalid policies applied: %+v", g.Settings().Policies)
	}
	d.Config.Settings.BotPolicies = map[string]drover.BotPolicy{
		"Googlebot": {Action: "pay", PriceMultiplier: math.NaN()},
	}
	applyDrover(g, d)
	if g.Settings().Policies["Googlebot"].Action != gate.ActionFree {
		t.Fatal("NaN multiplier applied")
	}
	many := make(map[string]drover.BotPolicy, 101)
	for i := 0; i < 101; i++ {
		many[fmt.Sprintf("b%d", i)] = drover.BotPolicy{Action: "free"}
	}
	d.Config.Settings.BotPolicies = many
	applyDrover(g, d)
	if g.Settings().Policies["Googlebot"].Action != gate.ActionFree {
		t.Fatal("oversized policy map applied")
	}
	if rec = doGate(g, http.MethodGet, "/premium/a", "20.0.0.5", googleUA, "", nil); rec.Code != http.StatusOK {
		t.Fatalf("Googlebot after rejected policies: %d", rec.Code)
	}

	// An empty map clears the signed policies. Everyone pays again.
	d = droverVer(4)
	d.Config.Settings.BotPolicies = map[string]drover.BotPolicy{}
	applyDrover(g, d)
	if len(g.Settings().Policies) != 0 {
		t.Fatalf("policies not cleared: %+v", g.Settings().Policies)
	}
	rec = doGate(g, http.MethodGet, "/premium/a", "20.0.0.5", googleUA, "", nil)
	if rec.Code != http.StatusPaymentRequired {
		t.Fatalf("cleared Googlebot: %d, want 402", rec.Code)
	}
	rec = doGate(g, http.MethodGet, "/premium/a", "6.6.6.6", googleUA, "", nil)
	if rec.Code != http.StatusPaymentRequired {
		t.Fatalf("cleared impostor: %d, want 402", rec.Code)
	}

	// A later map can set a price. The impostor still does not inherit it.
	d = droverVer(5)
	d.Config.Settings.BotPolicies = map[string]drover.BotPolicy{
		"Googlebot": {Action: "pay", PriceMultiplier: 2},
	}
	applyDrover(g, d)
	if price := challengeSats(t, doGate(g, http.MethodGet, "/premium/a", "20.0.0.5", googleUA, "", nil)); price != 20 {
		t.Fatalf("verified price %d, want 20", price)
	}
	if price := challengeSats(t, doGate(g, http.MethodGet, "/premium/a", "6.6.6.6", googleUA, "", nil)); price != 10 {
		t.Fatalf("impostor price %d, want 10", price)
	}
}

func TestApplyDroverMCP(t *testing.T) {
	routes := []gate.MCPRoute{{
		Path:       "/mcp",
		ToolPrices: map[string]int{"cheap": 1, "premium": 50},
	}}
	if err := gate.CheckMCPRoutes(routes, nil); err != nil {
		t.Fatal(err)
	}
	g := applyGate(t, gate.Options{MCPRoutes: routes})

	// No mcp object: discovery stays free and the route's prices stay.
	d := droverVer(1)
	price := 12
	d.Config.Settings.PriceSats = &price
	applyDrover(g, d)
	if g.Settings().PriceSats != 12 {
		t.Fatalf("price %d", g.Settings().PriceSats)
	}
	if rec := mcpCall(g, "initialize", ""); rec.Code != http.StatusOK || rec.Body.String() != "page" {
		t.Fatalf("initialize: %d %s", rec.Code, rec.Body.String())
	}
	if got := toolPrice(t, g, "premium"); got != 50 {
		t.Fatalf("premium %d, want configured 50", got)
	}
	if got := toolPrice(t, g, "other"); got != 12 {
		t.Fatalf("unlisted %d, want site price 12", got)
	}

	off := false
	d = droverVer(2)
	d.Config.Settings.MCP = &drover.MCPSettings{FreeDiscovery: &off}
	applyDrover(g, d)
	for _, method := range []string{"initialize", "tools/list", "notifications/initialized"} {
		rec := mcpCall(g, method, "")
		if rec.Code != http.StatusPaymentRequired {
			t.Fatalf("%s with discovery off: %d", method, rec.Code)
		}
	}
	if rec := doGate(g, http.MethodGet, "/mcp", "1.2.3.4", "", "", nil); rec.Code != http.StatusOK {
		t.Fatalf("session listen: %d, want 200", rec.Code)
	}
	if got := toolPrice(t, g, "premium"); got != 50 {
		t.Fatalf("discovery off changed premium to %d", got)
	}

	// A bad price rejects the whole mcp object, including discovery.
	on := true
	d = droverVer(3)
	d.Config.Settings.MCP = &drover.MCPSettings{
		FreeDiscovery: &on,
		ToolPrices:    map[string]int{"premium": 0, "bad name": 3},
	}
	applyDrover(g, d)
	if rec := mcpCall(g, "initialize", ""); rec.Code != http.StatusPaymentRequired {
		t.Fatalf("invalid mcp applied discovery: %d", rec.Code)
	}
	if got := toolPrice(t, g, "premium"); got != 50 {
		t.Fatalf("invalid mcp applied price %d", got)
	}
	d.Config.Settings.MCP = &drover.MCPSettings{ToolPrices: map[string]int{"premium": 1_000_001}}
	applyDrover(g, d)
	if got := toolPrice(t, g, "premium"); got != 50 {
		t.Fatalf("over-max price applied: %d", got)
	}

	// Repeating free_discovery false keeps discovery gated while prices change.
	d = droverVer(4)
	d.Config.Settings.MCP = &drover.MCPSettings{
		FreeDiscovery: &off,
		ToolPrices:    map[string]int{"cheap": 4, "premium": 9},
	}
	applyDrover(g, d)
	if got := toolPrice(t, g, "cheap"); got != 4 {
		t.Fatalf("cheap %d", got)
	}
	if got := toolPrice(t, g, "premium"); got != 9 {
		t.Fatalf("premium %d", got)
	}
	if rec := mcpCall(g, "initialize", ""); rec.Code != http.StatusPaymentRequired {
		t.Fatalf("discovery: %d", rec.Code)
	}

	// A new map replaces the previous one. Omitting free_discovery puts
	// the configured methods back.
	d = droverVer(5)
	d.Config.Settings.MCP = &drover.MCPSettings{ToolPrices: map[string]int{"premium": 21}}
	applyDrover(g, d)
	if got := toolPrice(t, g, "premium"); got != 21 {
		t.Fatalf("updated premium %d", got)
	}
	if got := toolPrice(t, g, "cheap"); got != 12 {
		t.Fatalf("old cheap price stuck: %d", got)
	}
	if rec := mcpCall(g, "initialize", ""); rec.Code != http.StatusOK {
		t.Fatalf("omitted free_discovery: %d", rec.Code)
	}

	// An empty map clears per-tool prices. Calls cost the site price.
	d = droverVer(6)
	d.Config.Settings.MCP = &drover.MCPSettings{FreeDiscovery: &off, ToolPrices: map[string]int{}}
	applyDrover(g, d)
	if got := toolPrice(t, g, "premium"); got != 12 {
		t.Fatalf("cleared premium %d, want site price 12", got)
	}
	if got := toolPrice(t, g, "cheap"); got != 12 {
		t.Fatalf("cleared cheap %d, want site price 12", got)
	}
	if rec := mcpCall(g, "initialize", ""); rec.Code != http.StatusPaymentRequired {
		t.Fatalf("discovery while prices cleared: %d", rec.Code)
	}

	// true restores discovery. Omitting tool_prices restores configured prices.
	d = droverVer(7)
	d.Config.Settings.MCP = &drover.MCPSettings{FreeDiscovery: &on}
	applyDrover(g, d)
	if rec := mcpCall(g, "initialize", ""); rec.Code != http.StatusOK {
		t.Fatalf("free_discovery true: %d %s", rec.Code, rec.Body.String())
	}
	if got := toolPrice(t, g, "premium"); got != 50 {
		t.Fatalf("omitted tool_prices: premium %d, want 50", got)
	}
	if got := toolPrice(t, g, "cheap"); got != 1 {
		t.Fatalf("omitted tool_prices: cheap %d, want 1", got)
	}

	// No mcp object at all puts the wall's routes back.
	d = droverVer(8)
	d.Config.Settings.MCP = &drover.MCPSettings{FreeDiscovery: &off, ToolPrices: map[string]int{"premium": 8}}
	applyDrover(g, d)
	d = droverVer(9)
	paused := false
	d.Config.Settings.Paused = &paused
	applyDrover(g, d)
	if rec := mcpCall(g, "tools/list", ""); rec.Code != http.StatusOK {
		t.Fatalf("nil mcp discovery: %d", rec.Code)
	}
	if got := toolPrice(t, g, "premium"); got != 50 {
		t.Fatalf("nil mcp premium %d, want configured 50", got)
	}

	// Both fields, then an update.
	d = droverVer(10)
	d.Config.Settings.MCP = &drover.MCPSettings{FreeDiscovery: &off, ToolPrices: map[string]int{"cheap": 3}}
	applyDrover(g, d)
	if rec := mcpCall(g, "ping", ""); rec.Code != http.StatusPaymentRequired {
		t.Fatalf("combined discovery: %d", rec.Code)
	}
	if got := toolPrice(t, g, "cheap"); got != 3 {
		t.Fatalf("combined cheap %d", got)
	}
	if got := toolPrice(t, g, "premium"); got != 12 {
		t.Fatalf("combined premium %d, want site price", got)
	}
	d = droverVer(11)
	d.Config.Settings.MCP = &drover.MCPSettings{FreeDiscovery: &on, ToolPrices: map[string]int{"premium": 6}}
	applyDrover(g, d)
	if rec := mcpCall(g, "ping", ""); rec.Code != http.StatusOK {
		t.Fatalf("updated discovery: %d", rec.Code)
	}
	if got := toolPrice(t, g, "premium"); got != 6 {
		t.Fatalf("updated premium %d", got)
	}
	if got := toolPrice(t, g, "cheap"); got != 12 {
		t.Fatalf("updated cheap %d", got)
	}
}

func TestApplyDroverMCPWithoutRoutes(t *testing.T) {
	g := applyGate(t, gate.Options{})
	off := false
	d := droverVer(1)
	d.Config.Settings.MCP = &drover.MCPSettings{
		FreeDiscovery: &off,
		ToolPrices:    map[string]int{"premium": 0},
	}
	applyDrover(g, d)
	rec := doGate(g, http.MethodGet, "/premium/a", "1.2.3.4", "", "", nil)
	if rec.Code != http.StatusPaymentRequired {
		t.Fatalf("protected path: %d", rec.Code)
	}
}

func mcpCall(g *gate.Gate, method, tool string) *httptest.ResponseRecorder {
	body := `{"jsonrpc":"2.0","id":1,"method":"` + method + `"}`
	if tool != "" {
		body = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `"}}`
	}
	return doGate(g, http.MethodPost, "/mcp", "1.2.3.4", "", body, map[string]string{"Content-Type": "application/json"})
}

func TestApplyDroverLightningOnlyRejectsPoWSettings(t *testing.T) {
	g := applyGate(t, gate.Options{PowDisabled: true, PriceSats: 10})
	before := g.Settings().PriceSats
	d := droverVer(1)
	price := 99
	d.Config.Settings.PriceSats = &price
	d.Config.Settings.BotPolicies = map[string]drover.BotPolicy{"unknown": {Action: "pow-only"}}
	applyDrover(g, d)
	if g.Settings().PriceSats != before {
		t.Fatalf("incompatible signed config was applied: price %d", g.Settings().PriceSats)
	}
	if g.Settings().Policies["unknown"].Action == gate.ActionPoWOnly {
		t.Fatal("pow-only policy applied on a Lightning-only wall")
	}

	d = droverVer(2)
	d.Config.Settings.PriceSats = &price
	applyDrover(g, d)
	if g.Settings().PriceSats != 99 {
		t.Fatalf("compatible signed config not applied: %d", g.Settings().PriceSats)
	}
}

func TestApplyDroverSSHHelperPinned(t *testing.T) {
	local := "/usr/local/sbin/spikes402-ssh-allow"
	g := applyGate(t, gate.Options{
		SSHGate:  &gate.SSHGate{Helper: local, AllowSeconds: 60},
		SSHAllow: func(string, int) error { return nil },
	})
	before := g.Settings().PriceSats

	d := droverVer(1)
	price := 99
	d.Config.Settings.PriceSats = &price
	d.SSHChanged = true
	d.Config.Settings.SSHGate = &drover.SSHGate{Helper: "/usr/bin/true", AllowSeconds: 30}
	applyDrover(g, d)
	if g.Settings().PriceSats != before {
		t.Fatalf("config with a different helper was applied: price %d", g.Settings().PriceSats)
	}
	if live := g.LiveSSHGate(); live == nil || live.Helper != local || live.AllowSeconds != 60 {
		t.Fatalf("helper changed: %+v", live)
	}

	d = droverVer(2)
	d.Config.Settings.PriceSats = &price
	d.SSHChanged = true
	sshPrice := 7
	d.Config.Settings.SSHGate = &drover.SSHGate{Helper: local, AllowSeconds: 30, Price: &sshPrice}
	applyDrover(g, d)
	live := g.LiveSSHGate()
	if g.Settings().PriceSats != 99 || live == nil || live.Helper != local || live.AllowSeconds != 30 || live.Price == nil || live.Price.BaseSats != 7 {
		t.Fatalf("identical helper should apply price and duration: settings=%d ssh=%+v", g.Settings().PriceSats, live)
	}

	d = droverVer(3)
	d.SSHChanged = true
	d.Config.Settings.SSHGate = &drover.SSHGate{Helper: local + "/", AllowSeconds: 15}
	applyDrover(g, d)
	live = g.LiveSSHGate()
	if live == nil || live.Helper != local || live.AllowSeconds != 30 {
		t.Fatalf("path trick applied: %+v", live)
	}
}

func TestLegacyLastGoodKeepsPause(t *testing.T) {
	local := "/usr/local/sbin/spikes402-ssh-allow"
	g := applyGate(t, gate.Options{
		SSHGate:  &gate.SSHGate{Helper: local, AllowSeconds: 60},
		SSHAllow: func(string, int) error { return nil },
	})
	paused := true
	d := droverVer(4)
	d.Config.Settings.Paused = &paused
	d.Config.Settings.SSHGate = &drover.SSHGate{Helper: "/usr/bin/true", AllowSeconds: 30}
	d = pinStoredSSH(g, d)
	applyDrover(g, d)
	if !g.Settings().Paused {
		t.Fatal("legacy last-good pause was dropped")
	}
	if live := g.LiveSSHGate(); live == nil || live.Helper != local {
		t.Fatalf("helper: %+v", live)
	}
}

func TestPrudentIncompatibleAppliesCapsNeverLoosens(t *testing.T) {
	g := applyGate(t, gate.Options{ChallengesPerMinute: 100})
	d := droverVer(5)
	d.Prudent = true
	cpm := 10
	d.Config.Settings.ChallengesPerMinute = &cpm
	d.Config.Settings.SSHGate = &drover.SSHGate{Helper: "/usr/bin/true"}
	applyDrover(g, d)
	if g.Settings().ChallengesPerMinute != 10 {
		t.Fatalf("prudent cap: %d", g.Settings().ChallengesPerMinute)
	}
	s := g.Settings()
	s.ChallengesPerMinute = 5
	if err := g.UpdateSettings(s); err != nil {
		t.Fatal(err)
	}
	applyDrover(g, d)
	if g.Settings().ChallengesPerMinute != 5 {
		t.Fatalf("prudent loosened caps to %d", g.Settings().ChallengesPerMinute)
	}
}

func TestHandlePullIncompatibleFailedAndPrudent(t *testing.T) {
	g := apGate(t, gate.Autopilot{Mode: gate.AutopilotPause})
	a, now := newAutopilot(g), time.Now()
	st := handlePull(g, a, now, signed(1, false), nil, "")
	inc := drover.Decision{Reason: "helper"}
	err := drover.ErrIncompatible
	for i := 0; i < 3; i++ {
		st = handlePull(g, a, now, inc, err, st)
	}
	if st != "failed" || !a.lost || !g.Settings().Paused {
		t.Fatalf("incompatible pulls: status %q lost=%v paused=%v", st, a.lost, g.Settings().Paused)
	}

	g2 := applyGate(t, gate.Options{ChallengesPerMinute: 100})
	a2 := newAutopilot(g2)
	pr := drover.Decision{Prudent: true, Reason: "expired"}
	pr.Config.Version = 2
	pr.Config.Settings.SSHGate = &drover.SSHGate{Helper: "/usr/bin/true"}
	st = handlePull(g2, a2, now, pr, err, "ok")
	if st != "prudent" || g2.Settings().ChallengesPerMinute != 10 {
		t.Fatalf("expired incompatible: status %q cpm %d", st, g2.Settings().ChallengesPerMinute)
	}
}

func TestDiscardMismatchedPendingSSH(t *testing.T) {
	dir := t.TempDir()
	st, err := drover.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	local := "/usr/local/sbin/spikes402-ssh-allow"
	g := applyGate(t, gate.Options{
		SSHGate:  &gate.SSHGate{Helper: local},
		SSHAllow: func(string, int) error { return nil },
	})
	pending := `{"previous":{"helper":"/usr/bin/true","allow_seconds":60},"applied":{"helper":"/usr/bin/true","allow_seconds":30},"deadline":"2099-01-01T00:00:00Z","confirmed":false}`
	if err := os.WriteFile(filepath.Join(dir, "ssh-gate-revert.json"), []byte(pending), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err = drover.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := st.PendingSSH(); !ok {
		t.Fatal("pending not loaded")
	}
	discardMismatchedPendingSSH(st, g)
	if _, ok := st.PendingSSH(); ok {
		t.Fatal("mismatched pending revert kept")
	}
}

func TestApplyDroverSSHGateNeedsLocal(t *testing.T) {
	g := applyGate(t, gate.Options{})
	d := droverVer(1)
	price := 50
	d.Config.Settings.PriceSats = &price
	d.SSHChanged = true
	d.Config.Settings.SSHGate = &drover.SSHGate{Helper: "/usr/local/sbin/spikes402-ssh-allow", AllowSeconds: 30}
	applyDrover(g, d)
	if g.Settings().PriceSats == 50 {
		t.Fatal("signed ssh_gate without a local helper was applied")
	}
	if g.LiveSSHGate() != nil {
		t.Fatalf("ssh_gate enabled from Drover: %+v", g.LiveSSHGate())
	}
}

func challengeSats(t *testing.T, rec *httptest.ResponseRecorder) int64 {
	t.Helper()
	if rec.Code != http.StatusPaymentRequired {
		t.Fatalf("status %d, want 402: %s", rec.Code, rec.Body.String())
	}
	var b struct {
		Price int64 `json:"price_sats"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &b); err != nil {
		t.Fatal(err)
	}
	return b.Price
}

func toolPrice(t *testing.T, g *gate.Gate, tool string) int64 {
	t.Helper()
	return challengeSats(t, mcpCall(g, "tools/call", tool))
}
