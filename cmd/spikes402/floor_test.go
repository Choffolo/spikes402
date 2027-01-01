package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Choffolo/spikes402/internal/config"
	"github.com/Choffolo/spikes402/internal/drover"
	"github.com/Choffolo/spikes402/internal/gate"
)

func TestApplyDroverClampsToFloor(t *testing.T) {
	g := applyGate(t, gate.Options{PriceSats: 10, Protect: []string{"/premium/**"}})
	droverCfg = &config.Config{
		PriceSats: 10, Protect: []string{"/premium/**"}, ChallengesPerMinute: 30,
		ProtectionFloor: &config.ProtectionFloor{MinPriceSats: 5, Protect: []string{"/premium/**"}, NoFreeBots: true, MaxChallengesPerMinute: 30, SlowMode: "keep"},
	}
	t.Cleanup(func() { droverCfg = nil })

	for i, price := range []int{9, 8, 7, 6, 5, 4, 3} {
		d := droverVer(i + 1)
		d.Config.Settings.PriceSats = &price
		applyDrover(g, d)
		if g.Settings().PriceSats < 5 {
			t.Fatalf("walk-down to %d", g.Settings().PriceSats)
		}
	}

	d := droverVer(20)
	d.Config.Settings.Protect = []string{"/never-exists"}
	applyDrover(g, d)
	found := false
	for _, p := range g.Settings().Protect {
		if p == "/premium/**" {
			found = true
		}
	}
	if !found {
		t.Fatalf("protect: %v", g.Settings().Protect)
	}

	d = droverVer(21)
	d.Config.Settings.BotPolicies = map[string]drover.BotPolicy{"unknown": {Action: "free"}, "Googlebot": {Action: "free"}}
	applyDrover(g, d)
	if g.Settings().Policies["unknown"].Action == gate.ActionFree || g.Settings().Policies["Googlebot"].Action == gate.ActionFree {
		t.Fatalf("free bots: %+v", g.Settings().Policies)
	}

	paused := true
	d = droverVer(22)
	d.Config.Settings.Paused = &paused
	applyDrover(g, d)
	off := false
	d = droverVer(23)
	d.Config.Settings.Paused = &off
	applyDrover(g, d)
	if !g.Settings().Paused {
		t.Fatal("slow_mode keep lifted")
	}
}

func TestAutopilotAdaptHonoursPausedFloor(t *testing.T) {
	g := applyGate(t, gate.Options{PriceSats: 10, Protect: []string{"/premium/**"}, PausedPoWDifficulty: 36})
	droverCfg = &config.Config{
		PriceSats: 10, Protect: []string{"/premium/**"}, ChallengesPerMinute: 30, PausedPoWDifficulty: 36,
		ProtectionFloor: &config.ProtectionFloor{MinPausedPoWDifficulty: 36},
		Autopilot:       gate.Autopilot{Mode: gate.AutopilotAdapt, MinBits: 8, MaxBits: 40},
	}
	t.Cleanup(func() { droverCfg = nil })
	live := g.Settings()
	live.Autopilot = droverCfg.Autopilot
	live, _ = config.ClampLive(droverCfg.ProtectionFloor, false, false, live)
	if err := g.UpdateSettings(live); err != nil {
		t.Fatal(err)
	}
	d := droverVer(1)
	d.Config.Settings.Autopilot = &drover.Autopilot{Mode: "adapt", MinBits: 8, MaxBits: 40, MaxHours: 6}
	applyDrover(g, d)
	if g.Settings().Autopilot.Effective().MinBits < 36 {
		t.Fatalf("signed min_bits not clamped: %+v", g.Settings().Autopilot)
	}
	a, now := newAutopilot(g), time.Now()
	handlePull(g, a, now, d, nil, "")
	for i := 0; i < 3; i++ {
		handlePull(g, a, now, unreachable(d, false), errDown, "failed")
	}
	if !g.Settings().Paused || g.Settings().PausedPoWDifficulty < 36 {
		t.Fatalf("adapt started below floor: paused=%v bits=%d", g.Settings().Paused, g.Settings().PausedPoWDifficulty)
	}
	a.tick(now.Add(time.Minute))
	if g.Settings().PausedPoWDifficulty < 36 {
		t.Fatalf("adapt tick went below floor: %d", g.Settings().PausedPoWDifficulty)
	}
}

func TestStartupLoadsAndClampsAutopilot(t *testing.T) {
	cfg := &config.Config{
		PriceSats: 10, Protect: []string{"/premium/**"}, ChallengesPerMinute: 30,
		Autopilot:       gate.Autopilot{Mode: gate.AutopilotAdapt, MinBits: 8, MaxBits: 40},
		ProtectionFloor: &config.ProtectionFloor{MinPausedPoWDifficulty: 36, LinkLoss: "slow"},
	}
	g := applyGate(t, gate.Options{PriceSats: 10, Autopilot: cfg.Autopilot, PausedPoWDifficulty: 36})
	if g.Settings().Autopilot.Mode != gate.AutopilotAdapt {
		t.Fatalf("startup autopilot not loaded: %+v", g.Settings().Autopilot)
	}
	live, why := config.ClampLive(cfg.ProtectionFloor, false, false, g.Settings())
	if err := g.UpdateSettings(live); err != nil {
		t.Fatal(err)
	}
	if len(why) == 0 || g.Settings().Autopilot.MinBits != 36 {
		t.Fatalf("startup clamp: why=%v ap=%+v", why, g.Settings().Autopilot)
	}
}

func TestApplyDroverClampsSSHPrice(t *testing.T) {
	local := "/usr/local/sbin/spikes402-ssh-allow"
	g := applyGate(t, gate.Options{
		SSHGate:  &gate.SSHGate{Helper: local, AllowSeconds: 60, Price: &gate.LoginPrice{BaseSats: 10}},
		SSHAllow: func(string, int) error { return nil },
	})
	droverCfg = &config.Config{
		PriceSats: 10, Protect: []string{"/premium/**"},
		SSHGate:         &gate.SSHGate{Helper: local, Price: &gate.LoginPrice{BaseSats: 10}},
		ProtectionFloor: &config.ProtectionFloor{MinPriceSats: 5},
	}
	t.Cleanup(func() { droverCfg = nil })
	d := droverVer(1)
	d.SSHChanged = true
	low := 1
	d.Config.Settings.SSHGate = &drover.SSHGate{Helper: local, AllowSeconds: 30, Price: &low}
	applyDrover(g, d)
	if live := g.LiveSSHGate(); live == nil || live.Price == nil || live.Price.BaseSats < 5 {
		t.Fatalf("ssh price not clamped: %+v", live)
	}
	d = droverVer(2)
	d.SSHChanged = true
	d.Config.Settings.SSHGate = &drover.SSHGate{Helper: local, AllowSeconds: 30}
	applyDrover(g, d)
	if live := g.LiveSSHGate(); live == nil || live.Price == nil || live.Price.BaseSats < 5 {
		t.Fatalf("removed ssh price not restored: %+v", live)
	}
}

func TestSSHRevertClampsPrice(t *testing.T) {
	local := "/usr/local/sbin/spikes402-ssh-allow"
	g := applyGate(t, gate.Options{
		SSHGate:  &gate.SSHGate{Helper: local, AllowSeconds: 60, Price: &gate.LoginPrice{BaseSats: 10, MaxSats: 80}},
		SSHAllow: func(string, int) error { return nil },
	})
	cfg := &config.Config{
		PriceSats: 10, Protect: []string{"/premium/**"},
		SSHGate:         &gate.SSHGate{Helper: local, Price: &gate.LoginPrice{BaseSats: 10, MaxSats: 80}},
		ProtectionFloor: &config.ProtectionFloor{MinPriceSats: 5},
	}
	droverCfg = cfg

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var ver atomic.Int32
	ver.Store(1)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/register", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"group_id":"shop-a","instance_id":"web-1"}`))
	})
	mux.HandleFunc("POST /v1/config", func(w http.ResponseWriter, r *http.Request) {
		sc := signedSSHConfig(t, priv, int(ver.Load()), local)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(sc)
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	tok := filepath.Join(dir, "group.token")
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(tok, []byte("dvg1_test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cert := srv.Certificate()
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := drover.OpenClient(drover.Config{
		URL: srv.URL, TokenFile: tok, InstanceID: "web-1",
		CAPin: drover.PinOfDER(cert.Raw), CACertFile: ca,
		VerifyKeys: []string{hex.EncodeToString(pub)}, PullInterval: "1s",
	}, filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	client.Allow = func(sc drover.SignedConfig) error { return cfg.CheckDroverSettings(sc.Settings) }
	cfg.Drover = &drover.Config{InstanceID: "web-1", PullInterval: "1s"}
	startDroverLoop(client, g, cfg)

	waitLast := func(want int) {
		t.Helper()
		deadline := time.Now().Add(8 * time.Second)
		path := filepath.Join(dir, "state", "drover-last-good.json")
		for time.Now().Before(deadline) {
			b, err := os.ReadFile(path)
			if err == nil {
				var sc drover.SignedConfig
				if json.Unmarshal(b, &sc) == nil && sc.Version >= want {
					return
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("last good version %d not stored", want)
	}
	waitAllow := func(allow int, minPrice int64) {
		t.Helper()
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			live := g.LiveSSHGate()
			if live != nil && live.AllowSeconds == allow && live.Price != nil && live.Price.BaseSats >= minPrice {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		live := g.LiveSSHGate()
		price := int64(-1)
		if live != nil && live.Price != nil {
			price = live.Price.BaseSats
		}
		t.Fatalf("ssh gate not ready: %+v price=%d", live, price)
	}
	waitLast(1)
	ver.Store(2) // lower the SSH price
	waitLast(2)
	waitAllow(60, 5)
	if live := g.LiveSSHGate(); live.Price.MaxSats != 80 {
		t.Fatalf("max_sats lost on clamp: %+v", live.Price)
	}
	ver.Store(3) // second unconfirmed ssh change
	waitLast(3)
	waitAllow(20, 5)
	// The confirm-or-revert timer restores allow_seconds 60 from the
	// previous signed ssh_gate, whose stored price is still 1.
	waitAllow(60, 5)
	live := g.LiveSSHGate()
	if live == nil || live.Price == nil || live.Price.BaseSats < 5 {
		t.Fatalf("revert restored a below-floor ssh price: %+v", live)
	}
	if live.Price.MaxSats != 80 {
		t.Fatalf("revert dropped max_sats: %+v", live.Price)
	}
}

func signedSSHConfig(t *testing.T, priv ed25519.PrivateKey, ver int, helper string) drover.SignedConfig {
	t.Helper()
	price := 2
	sshPrice := 10
	allow := 60
	revert := ""
	switch ver {
	case 2:
		sshPrice = 1
	case 3:
		sshPrice = 1
		allow = 20
		revert = "1s"
	}
	sc := drover.SignedConfig{
		GroupConfig: drover.GroupConfig{
			Version:            ver,
			ExpiresAt:          time.Now().Add(time.Hour),
			SSHGateRevertAfter: revert,
			Settings: drover.Settings{
				PriceSats: &price,
				SSHGate:   &drover.SSHGate{Helper: helper, AllowSeconds: allow, Price: &sshPrice},
			},
		},
		GroupID: "shop-a", InstanceID: "web-1", Alg: "ed25519",
	}
	body := struct {
		drover.GroupConfig
		GroupID    string `json:"group_id"`
		InstanceID string `json:"instance_id"`
		Alg        string `json:"alg"`
	}{GroupConfig: sc.GroupConfig, GroupID: sc.GroupID, InstanceID: sc.InstanceID, Alg: "ed25519"}
	msg, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	sc.Sig = hex.EncodeToString(ed25519.Sign(priv, msg))
	return sc
}

func TestSlowModeKeepHoldsOperatorPauseDuringOutage(t *testing.T) {
	g := applyGate(t, gate.Options{PriceSats: 10, Protect: []string{"/premium/**"}})
	droverCfg = &config.Config{
		PriceSats: 10, Protect: []string{"/premium/**"},
		ProtectionFloor: &config.ProtectionFloor{SlowMode: "keep"},
	}
	t.Cleanup(func() { droverCfg = nil })

	a, now := newAutopilot(g), time.Now()
	d := droverVer(1)
	off := false
	d.Config.Settings.Paused = &off
	handlePull(g, a, now, d, nil, "")
	for i := 0; i < 3; i++ {
		handlePull(g, a, now, unreachable(d, false), errDown, "failed")
	}
	s := g.Settings()
	s.Paused = true
	if err := g.UpdateSettings(s); err != nil {
		t.Fatal(err)
	}
	d2 := droverVer(2)
	d2.Config.Settings.Paused = &off
	handlePull(g, a, now, d2, nil, "failed")
	if !g.Settings().Paused {
		t.Fatal("slow_mode keep lifted an operator pause started during the outage")
	}
}

func TestSlowModeKeepAllowsAutopilotRestore(t *testing.T) {
	g := applyGate(t, gate.Options{
		PriceSats: 10, Protect: []string{"/premium/**"},
		Autopilot: gate.Autopilot{Mode: gate.AutopilotPause},
	})
	droverCfg = &config.Config{
		PriceSats: 10, Protect: []string{"/premium/**"},
		ProtectionFloor: &config.ProtectionFloor{SlowMode: "keep"},
		Autopilot:       gate.Autopilot{Mode: gate.AutopilotPause},
	}
	t.Cleanup(func() { droverCfg = nil })
	live := g.Settings()
	live.Autopilot = droverCfg.Autopilot
	if err := g.UpdateSettings(live); err != nil {
		t.Fatal(err)
	}
	a, now := newAutopilot(g), time.Now()
	d := droverVer(1)
	off := false
	d.Config.Settings.Paused = &off
	handlePull(g, a, now, d, nil, "")
	for i := 0; i < 3; i++ {
		handlePull(g, a, now, unreachable(d, false), errDown, "failed")
	}
	if !g.Settings().Paused {
		t.Fatal("autopilot did not pause")
	}
	handlePull(g, a, now, droverVer(2), nil, "failed")
	if !g.Settings().Paused {
		t.Fatal("slow_mode keep unpaused on autopilot restore")
	}
}

func TestSlowModeKeepLinkLossOperatorPauseSameDifficulty(t *testing.T) {
	g := applyGate(t, gate.Options{
		PriceSats: 10, Protect: []string{"/premium/**"},
		Autopilot:           gate.Autopilot{Mode: gate.AutopilotPause},
		PausedPoWDifficulty: 32,
	})
	droverCfg = &config.Config{
		PriceSats: 10, Protect: []string{"/premium/**"}, PausedPoWDifficulty: 32,
		ProtectionFloor: &config.ProtectionFloor{SlowMode: "keep", LinkLoss: "slow"},
		Autopilot:       gate.Autopilot{Mode: gate.AutopilotPause},
	}
	t.Cleanup(func() { droverCfg = nil })
	live := g.Settings()
	live.Autopilot = droverCfg.Autopilot
	live.PausedPoWDifficulty = 32
	if err := g.UpdateSettings(live); err != nil {
		t.Fatal(err)
	}
	a, now := newAutopilot(g), time.Now()
	d := droverVer(1)
	off := false
	d.Config.Settings.Paused = &off
	handlePull(g, a, now, d, nil, "")
	for i := 0; i < 3; i++ {
		handlePull(g, a, now, unreachable(d, false), errDown, "failed")
	}
	if !g.Settings().Paused {
		t.Fatal("link_loss slow did not pause")
	}
	s := g.Settings()
	s.Paused = true
	s.PausedPoWDifficulty = 32
	if err := g.UpdateSettings(s); err != nil {
		t.Fatal(err)
	}
	d2 := droverVer(2)
	d2.Config.Settings.Paused = &off
	handlePull(g, a, now, d2, nil, "failed")
	if !g.Settings().Paused {
		t.Fatal("operator pause at the same difficulty was lifted when Drover returned paused:false")
	}
}

func TestApplyDroverNoFloorUnchanged(t *testing.T) {
	droverCfg = nil
	g := applyGate(t, gate.Options{PriceSats: 10})
	d := droverVer(1)
	price := 2
	d.Config.Settings.PriceSats = &price
	applyDrover(g, d)
	if g.Settings().PriceSats != 2 {
		t.Fatalf("no floor changed price: %d", g.Settings().PriceSats)
	}
}
