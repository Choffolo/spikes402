package config

import (
	"strings"
	"testing"

	"github.com/Choffolo/spikes402/internal/drover"
	"github.com/Choffolo/spikes402/internal/gate"
)

func TestPowEnabledDefaultOn(t *testing.T) {
	c, err := load(t, `{"origin":"http://o","price_sats":2,"protect":["/x"],"lightning":{"backend":"fake"}}`)
	if err != nil || !c.PoWOn() || !c.Public().PowEnabled {
		t.Fatalf("omitted pow_enabled: on=%v public=%v err=%v", c.PoWOn(), c.Public().PowEnabled, err)
	}
	c, err = load(t, `{"origin":"http://o","price_sats":2,"protect":["/x"],"pow_enabled":true,"lightning":{"backend":"fake"}}`)
	if err != nil || !c.PoWOn() {
		t.Fatalf("pow_enabled true: %v %v", c.PoWOn(), err)
	}
}

func TestPowEnabledLightningOnlyLoads(t *testing.T) {
	c, err := load(t, `{"origin":"http://o","price_sats":2,"protect":["/x"],"pow_enabled":false,"pow_seconds_per_sat":5,"pow_algorithm":"sha256d","lightning":{"backend":"fake"}}`)
	if err != nil || c.PoWOn() || c.Public().PowEnabled {
		t.Fatalf("lightning-only: on=%v err=%v", c.PoWOn(), err)
	}
}

func TestPowEnabledRefusesIncompatible(t *testing.T) {
	base := `"origin":"http://o","price_sats":2,"protect":["/x"],"pow_enabled":false,"lightning":{"backend":"fake"}`
	login := `"login_routes":[{"path":"/login","username_field":"user","success":{"status":[200]}}]`
	cases := []struct {
		name, json, want string
	}{
		{"no backend", `{"origin":"http://o","price_sats":2,"protect":["/x"],"pow_enabled":false}`, "lightning.backend"},
		{"pow_first", `{` + base + `,"wall_mode":"pow_first"}`, "wall_mode"},
		{"autopilot pause", `{` + base + `,"autopilot":{"mode":"pause"}}`, "autopilot.mode"},
		{"autopilot adapt", `{` + base + `,"autopilot":{"mode":"adapt"}}`, "autopilot.mode"},
		{"pow-only policy", `{` + base + `,"bot_policies":{"unknown":{"action":"pow-only"}}}`, "pow-only"},
		{"login without price", `{` + base + `,` + login + `}`, "login_price"},
		{"ssh without price", `{` + base + `,"ssh_gate":{"helper":"/usr/bin/true"}}`, "ssh_gate"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := load(t, tc.json)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "pow_enabled") {
				t.Fatalf("got %v, want error naming pow_enabled and %s", err, tc.want)
			}
		})
	}
}

func TestPowEnabledAllowsLoginAndSSHWithPrice(t *testing.T) {
	c, err := load(t, `{"origin":"http://o","price_sats":2,"protect":["/x"],"pow_enabled":false,"login_price":{"base_sats":10},"login_routes":[{"path":"/login","username_field":"user","success":{"status":[200]}}],"ssh_gate":{"helper":"/usr/bin/true","price":{"base_sats":5}},"lightning":{"backend":"fake"}}`)
	if err != nil || c.PoWOn() {
		t.Fatalf("priced login and ssh: %v", err)
	}
}

func TestCheckDroverSettingsLightningOnly(t *testing.T) {
	off := false
	c := &Config{PowEnabled: &off, SSHGate: &gate.SSHGate{Helper: "/bin/allow"}}
	price := 3
	cases := []struct {
		name string
		s    drover.Settings
		ok   bool
	}{
		{"empty", drover.Settings{}, true},
		{"pause autopilot", drover.Settings{Autopilot: &drover.Autopilot{Mode: "pause"}}, false},
		{"adapt autopilot", drover.Settings{Autopilot: &drover.Autopilot{Mode: "adapt"}}, false},
		{"pow-only", drover.Settings{BotPolicies: map[string]drover.BotPolicy{"unknown": {Action: "pow-only"}}}, false},
		{"ssh no price", drover.Settings{SSHGate: &drover.SSHGate{Helper: "/bin/allow"}}, false},
		{"ssh priced", drover.Settings{SSHGate: &drover.SSHGate{Helper: "/bin/allow", Price: &price}}, true},
		{"pay policy", drover.Settings{BotPolicies: map[string]drover.BotPolicy{"unknown": {Action: "pay"}}}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := c.CheckDroverSettings(tc.s)
			if tc.ok && err != nil {
				t.Fatal(err)
			}
			if !tc.ok && (err == nil || !strings.Contains(err.Error(), "pow_enabled")) {
				t.Fatalf("got %v", err)
			}
		})
	}
	on := &Config{}
	if err := on.CheckDroverSettings(drover.Settings{BotPolicies: map[string]drover.BotPolicy{"x": {Action: string(gate.ActionPoWOnly)}}}); err != nil {
		t.Fatal(err)
	}
}

func TestCheckDroverSSHHelperPinned(t *testing.T) {
	local := "/usr/local/sbin/spikes402-ssh-allow"
	c := &Config{SSHGate: &gate.SSHGate{Helper: local}}
	price := 3
	ok := []drover.Settings{
		{},
		{SSHGate: &drover.SSHGate{Helper: local, AllowSeconds: 30, Price: &price}},
	}
	for i, s := range ok {
		if err := c.CheckDroverSettings(s); err != nil {
			t.Fatalf("accepted %d: %v", i, err)
		}
	}
	bad := []struct {
		name string
		s    drover.Settings
	}{
		{"other binary", drover.Settings{SSHGate: &drover.SSHGate{Helper: "/usr/bin/true"}}},
		{"unclean", drover.Settings{SSHGate: &drover.SSHGate{Helper: "/usr/local/sbin/../sbin/spikes402-ssh-allow"}}},
		{"trailing slash", drover.Settings{SSHGate: &drover.SSHGate{Helper: local + "/"}}},
		{"double slash", drover.Settings{SSHGate: &drover.SSHGate{Helper: "/usr/local/sbin//spikes402-ssh-allow"}}},
		{"dot", drover.Settings{SSHGate: &drover.SSHGate{Helper: "/usr/local/sbin/./spikes402-ssh-allow"}}},
		{"empty helper", drover.Settings{SSHGate: &drover.SSHGate{Helper: ""}}},
		{"relative", drover.Settings{SSHGate: &drover.SSHGate{Helper: "spikes402-ssh-allow"}}},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			err := c.CheckDroverSettings(tc.s)
			if err == nil || !strings.Contains(err.Error(), "ssh_gate") {
				t.Fatalf("got %v", err)
			}
		})
	}
	none := &Config{}
	if err := none.CheckDroverSettings(drover.Settings{SSHGate: &drover.SSHGate{Helper: local}}); err == nil || !strings.Contains(err.Error(), "local config") {
		t.Fatalf("enable without local ssh_gate: %v", err)
	}
	if err := none.CheckDroverSettings(drover.Settings{}); err != nil {
		t.Fatal(err)
	}
}

func TestApplyPowOnlyWhileLightningOnly(t *testing.T) {
	c, err := load(t, `{"origin":"http://o","price_sats":2,"protect":["/x"],"pow_enabled":false,"lightning":{"backend":"fake"}}`)
	if err != nil {
		t.Fatal(err)
	}
	pol := map[string]gate.Policy{"unknown": {Action: gate.ActionPoWOnly}}
	if _, err := c.Apply(Changes{BotPolicies: &pol}); err == nil || !strings.Contains(err.Error(), "pow-only") {
		t.Fatalf("dashboard pow-only: %v", err)
	}
}
