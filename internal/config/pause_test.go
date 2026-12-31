package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Choffolo/spikes402/internal/gate"
)

func pauseConfig(t *testing.T, extra string) (*Config, string) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(file, []byte(`{`+base+`,"lightning":{"backend":"fake"}`+extra+`}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(file)
	if err != nil {
		t.Fatal(err)
	}
	return c, file
}

func TestPausedDifficultyChangeAndPersist(t *testing.T) {
	c, file := pauseConfig(t, "")
	if c.PausedDifficulty() != gate.DefaultPausedPoWDifficulty || c.Public().PausedPoWDifficulty != 32 {
		t.Fatalf("default: %d", c.PausedDifficulty())
	}
	bits := 40
	n, err := c.Apply(Changes{PausedPoWDifficulty: &bits})
	if err != nil || n.PausedDifficulty() != 40 || n.GateSettings().PausedPoWDifficulty != 40 {
		t.Fatalf("apply 40: %v %v", n, err)
	}
	for _, bad := range []int{-1, 41} {
		if _, err := c.Apply(Changes{PausedPoWDifficulty: &bad}); err == nil || !strings.Contains(err.Error(), "paused_pow_difficulty") {
			t.Fatalf("%d accepted: %v", bad, err)
		}
	}
	if err := WriteOverrides(OverridesPath(file), n); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(file)
	if err != nil || loaded.PausedDifficulty() != 40 {
		t.Fatalf("reload: %v %v", loaded, err)
	}
}

// An overrides file written before the field existed must not reset the
// value set in config.json.
func TestOldOverridesKeepConfiguredPausedDifficulty(t *testing.T) {
	c, file := pauseConfig(t, `,"paused_pow_difficulty":36`)
	old := `{"price_sats":5,"prices":[],"protect":["/x"],"pow_seconds_per_sat":5,"challenges_per_minute":30,"bot_policies":{},"paused":false}`
	if err := os.WriteFile(OverridesPath(file), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	n, err := ReadSnapshotFile(OverridesPath(file), c)
	if err != nil || n.PausedPoWDifficulty != 36 {
		t.Fatalf("old overrides: %v %v", n, err)
	}
}

func TestLoweringPausedDifficultyWeakens(t *testing.T) {
	cur, _ := pauseConfig(t, `,"paused_pow_difficulty":36`)
	lower, higher := 30, 38
	n, _ := cur.Apply(Changes{PausedPoWDifficulty: &lower})
	if why := WeakensProtection(cur, n); len(why) != 1 || !strings.Contains(why[0], "paused_pow_difficulty") {
		t.Fatalf("lower: %v", why)
	}
	n, _ = cur.Apply(Changes{PausedPoWDifficulty: &higher})
	if why := WeakensProtection(cur, n); len(why) != 0 {
		t.Fatalf("higher: %v", why)
	}
}

func TestAutopilotConfig(t *testing.T) {
	c, file := pauseConfig(t, `,"autopilot":{"mode":"adapt","min_bits":30}`)
	if got := c.Public().Autopilot; got != (gate.Autopilot{Mode: "adapt", MinBits: 30, MaxBits: 40, MaxHours: 6}) {
		t.Fatalf("public: %+v", got)
	}
	if c.GateSettings().Autopilot != c.Autopilot {
		t.Fatal("gate settings")
	}
	if _, err := load(t, `{`+base+`,"lightning":{"backend":"fake"},"autopilot":{"mode":"open"}}`); err == nil {
		t.Fatal("bad mode accepted")
	}
	pause := gate.Autopilot{Mode: "pause"}
	n, err := c.Apply(Changes{Autopilot: &pause})
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteOverrides(OverridesPath(file), n); err != nil {
		t.Fatal(err)
	}
	if loaded, err := Load(file); err != nil || loaded.Autopilot != pause {
		t.Fatalf("reload: %+v %v", loaded, err)
	}
}

// An overrides file without the field keeps the autopilot from config.json.
func TestOldOverridesKeepAutopilot(t *testing.T) {
	c, file := pauseConfig(t, `,"autopilot":{"mode":"pause"}`)
	old := `{"price_sats":5,"prices":[],"protect":["/x"],"pow_seconds_per_sat":5,"challenges_per_minute":30,"bot_policies":{},"paused":false}`
	if err := os.WriteFile(OverridesPath(file), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := ReadSnapshotFile(OverridesPath(file), c); err != nil || n.Autopilot.Mode != "pause" {
		t.Fatalf("old overrides: %v %v", n, err)
	}
}

func TestAutopilotWeakening(t *testing.T) {
	cur, _ := pauseConfig(t, `,"autopilot":{"mode":"adapt"}`)
	cases := map[string]gate.Autopilot{
		"to keep":     {Mode: "keep"},
		"lower min":   {Mode: "adapt", MinBits: 30},
		"lower max":   {Mode: "adapt", MaxBits: 38},
		"shorter cap": {Mode: "adapt", MaxHours: 2},
	}
	for name, a := range cases {
		n, err := cur.Apply(Changes{Autopilot: &a})
		if err != nil {
			t.Fatal(err)
		}
		if len(WeakensProtection(cur, n)) == 0 {
			t.Errorf("%s does not weaken", name)
		}
	}
	for _, a := range []gate.Autopilot{{Mode: "pause"}, {Mode: "adapt", MinBits: 34, MaxHours: 12}} {
		n, _ := cur.Apply(Changes{Autopilot: &a})
		if why := WeakensProtection(cur, n); len(why) != 0 {
			t.Errorf("%+v weakens: %v", a, why)
		}
	}
}
