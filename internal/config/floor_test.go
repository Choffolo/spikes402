package config

import (
	"strings"
	"testing"

	"github.com/Choffolo/spikes402/internal/gate"
)

func TestProtectionFloorOffByDefault(t *testing.T) {
	c, err := load(t, `{"origin":"http://o","price_sats":2,"protect":["/x"],"lightning":{"backend":"fake"}}`)
	if err != nil || c.ProtectionFloor.On() || c.Public().ProtectionFloor != nil {
		t.Fatalf("default floor: %+v %v", c.ProtectionFloor, err)
	}
	if h := c.ProtectionFloor.Header(); h != "" {
		t.Fatalf("header %q", h)
	}
}

func TestProtectionFloorHeaderCanonical(t *testing.T) {
	f := &ProtectionFloor{
		MinPriceSats: 5, Protect: []string{"/premium/**", "/api/**"}, SlowMode: "keep",
		MinPausedPoWDifficulty: 32, LinkLoss: "slow", NoFreeBots: true, MaxChallengesPerMinute: 30,
	}
	want := "link_loss=slow;max_challenges_per_minute=30;min_paused_pow_difficulty=32;min_price_sats=5;no_free_bots=true;protect=%2Fapi%2F%2A%2A|%2Fpremium%2F%2A%2A;slow_mode=keep"
	if got := f.Header(); got != want {
		t.Fatalf("got %q", got)
	}
}

func TestProtectionFloorStartupRefuses(t *testing.T) {
	base := `"origin":"http://o","price_sats":5,"protect":["/premium/**"],"lightning":{"backend":"fake"}`
	cases := []struct {
		name, json, want string
	}{
		{"unknown key", `{` + base + `,"protection_floor":{"nope":1}}`, "unknown"},
		{"bad slow_mode", `{` + base + `,"protection_floor":{"slow_mode":"hold"}}`, "slow_mode"},
		{"bad link_loss", `{` + base + `,"protection_floor":{"link_loss":"keep"}}`, "link_loss"},
		{"price below", `{` + base + `,"protection_floor":{"min_price_sats":9}}`, "min_price_sats"},
		{"missing protect", `{` + base + `,"protection_floor":{"protect":["/api/**"]}}`, "protect"},
		{"link_loss lightning-only", `{"origin":"http://o","price_sats":5,"protect":["/premium/**"],"pow_enabled":false,"lightning":{"backend":"fake"},"protection_floor":{"link_loss":"slow"}}`, "link_loss"},
		{"argon floor too high", `{` + base + `,"pow_algorithm":"argon2id","protection_floor":{"min_paused_pow_difficulty":32}}`, "min_paused_pow_difficulty"},
		{"control in protect", `{` + base + `,"protection_floor":{"protect":["/premium/\u0001"]}}`, "control"},
		{"ssh price below", `{"origin":"http://o","price_sats":5,"protect":["/premium/**"],"ssh_gate":{"helper":"/usr/bin/true","price":{"base_sats":1}},"protection_floor":{"min_price_sats":5},"lightning":{"backend":"fake"}}`, "ssh_gate.price"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := load(t, tc.json)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %s", err, tc.want)
			}
		})
	}
}

func TestProtectionFloorClampPriceWalkDown(t *testing.T) {
	c, err := load(t, `{"origin":"http://o","price_sats":10,"protect":["/premium/**"],"protection_floor":{"min_price_sats":5},"lightning":{"backend":"fake"}}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []int64{9, 8, 7, 6, 5, 4, 3, 2, 1} {
		n, err := c.Apply(Changes{PriceSats: &p})
		if err != nil {
			t.Fatal(err)
		}
		n.ClampToFloor(false)
		if n.PriceSats < 5 {
			t.Fatalf("walk-down reached %d", n.PriceSats)
		}
		c = n
	}
	if c.PriceSats != 5 {
		t.Fatalf("ended at %d", c.PriceSats)
	}
}

func TestProtectionFloorProtectTricks(t *testing.T) {
	c := &Config{
		PriceSats: 5, Protect: []string{"/never-exists"}, ProtectCaseSensitive: false,
		ProtectionFloor:     &ProtectionFloor{Protect: []string{"/premium/**"}},
		ChallengesPerMinute: 30, PowSecondsPerSat: 10,
	}
	for _, trick := range [][]string{
		{"/never-exists"},
		{"/premium/x/**"},
		{"/premium/**/"},
		{"/premium//**"},
		{"/premium%2F**"},
	} {
		n := *c
		n.Protect = append([]string(nil), trick...)
		n.ClampToFloor(false)
		if !protectHas(n.Protect, "/premium/**", false) {
			t.Fatalf("trick %v left protect %v", trick, n.Protect)
		}
	}
	n := *c
	n.Protect = []string{"/Premium/**"}
	n.ClampToFloor(false)
	if len(n.Protect) != 1 {
		t.Fatalf("case variant should count as present: %v", n.Protect)
	}
}

func TestProtectionFloorFreeBotsAndSlow(t *testing.T) {
	c := &Config{
		PriceSats: 5, Protect: []string{"/x"}, Paused: true, PausedPoWDifficulty: 8,
		ChallengesPerMinute: 90, Autopilot: gate.Autopilot{Mode: gate.AutopilotKeep},
		BotPolicies: map[string]gate.Policy{
			"unknown":   {Action: gate.ActionFree},
			"Googlebot": {Action: gate.ActionFree},
			"verified":  {Action: gate.ActionPay, PriceMultiplier: 0.001},
		},
		ProtectionFloor: &ProtectionFloor{
			MinPriceSats: 5, SlowMode: "keep", MinPausedPoWDifficulty: 32,
			LinkLoss: "slow", NoFreeBots: true, MaxChallengesPerMinute: 30,
		},
		PowSecondsPerSat: 10,
	}
	c.Paused = false
	why := c.ClampToFloor(true)
	if !c.Paused || c.PausedDifficulty() < 32 || c.ChallengesPerMinute != 30 {
		t.Fatalf("slow/challenges: %+v why=%v", c, why)
	}
	if c.BotPolicies["unknown"].Action != gate.ActionBlock || c.BotPolicies["Googlebot"].Action != gate.ActionBlock {
		t.Fatalf("free bots: %+v", c.BotPolicies)
	}
	if policyPrice(c.BotPolicies["verified"], c.PriceSats) < 5 {
		t.Fatalf("multiplier price %d", policyPrice(c.BotPolicies["verified"], c.PriceSats))
	}
	if c.Autopilot.Effective().Mode == gate.AutopilotKeep {
		t.Fatal("link_loss left keep")
	}
}

func TestProtectionFloorRaisesMinBitsWithoutLinkLoss(t *testing.T) {
	c := &Config{
		PriceSats: 5, Protect: []string{"/x"}, ChallengesPerMinute: 30, PowSecondsPerSat: 10,
		Autopilot:       gate.Autopilot{Mode: gate.AutopilotAdapt, MinBits: 8, MaxBits: 12},
		ProtectionFloor: &ProtectionFloor{MinPausedPoWDifficulty: 36},
	}
	c.ClampToFloor(false)
	if c.Autopilot.MinBits != 36 || c.Autopilot.MaxBits < 36 {
		t.Fatalf("min_bits not raised: %+v", c.Autopilot)
	}
}

func TestProtectionFloorHeaderRejectsOversize(t *testing.T) {
	pats := make([]string, 80)
	for i := range pats {
		pats[i] = "/p" + strings.Repeat("a", 40) + "/**"
	}
	f := &ProtectionFloor{Protect: pats}
	c := &Config{ProtectCaseSensitive: true, ProtectionFloor: f, PowAlgorithm: "sha256d", PowEnabled: nil}
	// checkFloor needs a Config; call through a loaded file is enough if patterns are valid.
	_ = c
	if !f.headerTooLong() {
		t.Fatalf("expected oversize header, len %d", len(f.Header()))
	}
}

func TestClampLiveNoFloorUnchanged(t *testing.T) {
	live := gate.Settings{PriceSats: 2, Protect: []string{"/x"}, ChallengesPerMinute: 30}
	got, why := ClampLive(nil, false, false, live)
	if len(why) != 0 || got.PriceSats != 2 {
		t.Fatalf("%+v %v", got, why)
	}
}
