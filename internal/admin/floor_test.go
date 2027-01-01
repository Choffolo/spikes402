package admin

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Choffolo/spikes402/internal/config"
)

func TestDashboardClampsBelowFloor(t *testing.T) {
	e := newEnvJSON(t, "", `"challenges_per_minute":20,"protection_floor":{"min_price_sats":8,"protect":["/premium/**"],"no_free_bots":true,"max_challenges_per_minute":20},`)
	rec, out := e.call("PUT", "/api/settings", adminKey, map[string]any{"price_sats": 1})
	if rec.Code != 200 {
		t.Fatalf("price: %d %s", rec.Code, rec.Body)
	}
	if e.gate.Settings().PriceSats != 8 {
		t.Fatalf("price not clamped: %d", e.gate.Settings().PriceSats)
	}
	if out["last_floor_clamp"] == nil {
		t.Fatalf("dashboard missing clamp: %v", out)
	}

	rec, _ = e.call("PUT", "/api/settings", adminKey, map[string]any{"protect": []string{"/never-exists"}})
	if rec.Code != 200 {
		t.Fatalf("protect: %d %s", rec.Code, rec.Body)
	}
	found := false
	for _, p := range e.gate.Settings().Protect {
		if p == "/premium/**" {
			found = true
		}
	}
	if !found {
		t.Fatalf("protect not re-added: %v", e.gate.Settings().Protect)
	}

	rec, _ = e.call("PUT", "/api/settings", adminKey, map[string]any{
		"bot_policies": map[string]any{"unknown": map[string]any{"action": "free"}, "Googlebot": map[string]any{"action": "free"}},
	})
	if rec.Code != 200 {
		t.Fatalf("bots: %d %s", rec.Code, rec.Body)
	}
	if e.gate.Settings().Policies["unknown"].Action == "free" || e.gate.Settings().Policies["Googlebot"].Action == "free" {
		t.Fatalf("free bot survived: %+v", e.gate.Settings().Policies)
	}

	rec, _ = e.call("PUT", "/api/settings", adminKey, map[string]any{"challenges_per_minute": 100})
	if rec.Code != 200 || e.gate.Settings().ChallengesPerMinute != 20 {
		t.Fatalf("cpm: %d %d", rec.Code, e.gate.Settings().ChallengesPerMinute)
	}

	if rec, _ := e.call("PUT", "/api/settings", adminKey, map[string]any{"protection_floor": map[string]any{"min_price_sats": 1}}); rec.Code == 200 {
		t.Fatal("dashboard must not set protection_floor")
	}
}

func TestAIClampNotRecordedWhenRefused(t *testing.T) {
	e := newEnvJSON(t, `,"ai_can_apply":true`, `"protection_floor":{"min_price_sats":5},`)
	if rec, _ := e.call("PUT", "/api/settings", adminKey, map[string]any{"price_sats": 10}); rec.Code != 200 {
		t.Fatalf("admin price: %d", rec.Code)
	}
	_, before, _ := e.gate.FloorStatus()
	rec, _ := e.call("PUT", "/api/settings", aiKey, map[string]any{"price_sats": 1})
	if rec.Code != 403 {
		t.Fatalf("AI below floor should still be refused as weakening: %d %s", rec.Code, rec.Body)
	}
	_, after, _ := e.gate.FloorStatus()
	if after != before {
		t.Fatalf("clamp recorded on refused AI change: %d -> %d", before, after)
	}
	if e.gate.Settings().PriceSats != 10 {
		t.Fatalf("price changed: %d", e.gate.Settings().PriceSats)
	}
}

func TestOverridesCannotSetFloor(t *testing.T) {
	e := newEnvJSON(t, "", `"protection_floor":{"min_price_sats":8},`)
	path := filepath.Join(filepath.Dir(e.file), "state", "config.overrides.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"price_sats":10,"prices":[],"protect":["/premium/**"],"pow_seconds_per_sat":10,"challenges_per_minute":30,"bot_policies":{},"paused":false,"protection_floor":{"min_price_sats":1}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(e.file)
	if err == nil {
		t.Fatalf("overrides with protection_floor loaded: %+v", cfg.ProtectionFloor)
	}
}
