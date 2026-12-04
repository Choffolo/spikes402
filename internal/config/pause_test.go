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
