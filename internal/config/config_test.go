package config

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Choffolo/spikes402/internal/gate"
)

func load(t *testing.T, json string) (*Config, error) {
	t.Helper()
	f := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(f, []byte(json), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(f)
}

func TestExampleConfigLoads(t *testing.T) {
	c, err := Load("../../config.example.json")
	if err != nil {
		t.Fatal(err)
	}
	if !c.PoWOn() {
		t.Fatal("example config must keep proof-of-work on")
	}
	if lo, err := Load("../../config.lightning-only.example.json"); err != nil || lo.PoWOn() {
		t.Fatalf("lightning-only example: on=%v err=%v", lo.PoWOn(), err)
	}
	if c.Listen != "127.0.0.1:8402" || c.PriceSats != 2 || c.PowSecondsPerSat != 5 || c.PoW(c.PriceSats).Difficulty != 24 || c.WallMode != "pow_first" || c.ChallengeTTLSeconds != 600 || c.PassTTL() != 10*time.Second ||
		c.ChallengesPerMinute != 30 || c.MaxInvoicesPerMinute != 300 || c.MaxPendingInvoices != 10_000 || c.ClientIPHeader != "" {
		t.Fatalf("unexpected defaults: %+v", c)
	}
}

func TestWallMode(t *testing.T) {
	base := `{"origin":"http://o","price_sats":2,"protect":["/x"],"lightning":{"backend":"fake"}}`
	c, err := load(t, base)
	if err != nil || c.WallMode != "" {
		t.Fatalf("omitted: mode=%q err=%v", c.WallMode, err)
	}
	c, err = load(t, `{"origin":"http://o","price_sats":2,"protect":["/x"],"wall_mode":"pow_first","lightning":{"backend":"fake"}}`)
	if err != nil || c.WallMode != "pow_first" || c.Public().WallMode != "pow_first" {
		t.Fatalf("pow_first: mode=%q public=%q err=%v", c.WallMode, c.Public().WallMode, err)
	}
	if _, err := load(t, `{"origin":"http://o","price_sats":2,"protect":["/x"],"wall_mode":"lazy","lightning":{"backend":"fake"}}`); err == nil || (err != nil && !strings.Contains(err.Error(), "wall_mode")) {
		t.Fatalf("want wall_mode error, got %v", err)
	}
}

func TestPassTTLConfig(t *testing.T) {
	base := `{"origin":"http://o","price_sats":5,"protect":["/x/**"],"lightning":{"backend":"fake"}}`
	c, err := load(t, base)
	if err != nil || c.PassTTL() != 10*time.Second || c.Public().PassTTLSeconds != 10 {
		t.Fatalf("omitted: ttl=%v public=%d err=%v", c.PassTTL(), c.Public().PassTTLSeconds, err)
	}
	for _, n := range []int{0, 10, 60} {
		c, err := load(t, `{"origin":"http://o","price_sats":5,"protect":["/x/**"],"pass_ttl_seconds":`+strconv.Itoa(n)+`,"lightning":{"backend":"fake"}}`)
		if err != nil || c.PassTTL() != time.Duration(n)*time.Second || c.Public().PassTTLSeconds != n {
			t.Fatalf("%d: ttl=%v public=%d err=%v", n, c.PassTTL(), c.Public().PassTTLSeconds, err)
		}
	}
	for _, n := range []int{-1, 61} {
		if _, err := load(t, `{"origin":"http://o","price_sats":5,"protect":["/x/**"],"pass_ttl_seconds":`+strconv.Itoa(n)+`,"lightning":{"backend":"fake"}}`); err == nil || !strings.Contains(err.Error(), "pass_ttl_seconds") {
			t.Fatalf("%d: want pass_ttl_seconds error, got %v", n, err)
		}
	}
}

func TestEnvSecrets(t *testing.T) {
	t.Setenv("SPIKES402_SECRET_KEY", strings.Repeat("k", 32))
	t.Setenv("PHOENIXD_PASSWORD", "pw")
	c, err := load(t, `{"origin":"http://o","price_sats":5,"protect":["/x/**"],"lightning":{"backend":"phoenixd"}}`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Lightning.PhoenixdPassword != "pw" || c.Lightning.PhoenixdURL != "http://127.0.0.1:9740" {
		t.Fatalf("unexpected: %+v", c.Lightning)
	}
}

func TestInvalid(t *testing.T) {
	cases := map[string]string{
		"no origin":           `{"price_sats":5,"protect":["/x"],"lightning":{"backend":"fake"}}`,
		"zero price":          `{"origin":"http://o","price_sats":0,"protect":["/x"],"lightning":{"backend":"fake"}}`,
		"huge price":          `{"origin":"http://o","price_sats":1000001,"protect":["/x"],"lightning":{"backend":"fake"}}`,
		"bad prices pattern":  `{"origin":"http://o","price_sats":5,"protect":["/x"],"prices":[{"pattern":"x","price_sats":2}],"lightning":{"backend":"fake"}}`,
		"zero path price":     `{"origin":"http://o","price_sats":5,"protect":["/x"],"prices":[{"pattern":"/x","price_sats":0}],"lightning":{"backend":"fake"}}`,
		"huge path price":     `{"origin":"http://o","price_sats":5,"protect":["/x"],"prices":[{"pattern":"/x","price_sats":1000001}],"lightning":{"backend":"fake"}}`,
		"preview bad mode":    `{"origin":"http://o","price_sats":5,"protect":["/x"],"previews":[{"pattern":"/x","mode":"full"}],"lightning":{"backend":"fake"}}`,
		"preview no mode":     `{"origin":"http://o","price_sats":5,"protect":["/x"],"previews":[{"pattern":"/x"}],"lightning":{"backend":"fake"}}`,
		"preview huge chars":  `{"origin":"http://o","price_sats":5,"protect":["/x"],"previews":[{"pattern":"/x","mode":"excerpt","max_chars":1001}],"lightning":{"backend":"fake"}}`,
		"preview chars/title": `{"origin":"http://o","price_sats":5,"protect":["/x"],"previews":[{"pattern":"/x","mode":"title","max_chars":10}],"lightning":{"backend":"fake"}}`,
		"preview bad pattern": `{"origin":"http://o","price_sats":5,"protect":["/x"],"previews":[{"pattern":"x","mode":"title"}],"lightning":{"backend":"fake"}}`,
		"no patterns":         `{"origin":"http://o","price_sats":5,"lightning":{"backend":"fake"}}`,
		"bad pattern":         `{"origin":"http://o","price_sats":5,"protect":["x"],"lightning":{"backend":"fake"}}`,
		"trailing slash":      `{"origin":"http://o","price_sats":5,"protect":["/docs/"],"lightning":{"backend":"fake"}}`,
		"short secret":        `{"origin":"http://o","price_sats":5,"protect":["/x"],"secret_key":"short","lightning":{"backend":"fake"}}`,
		"typo":                `{"origin":"http://o","price_sat":5,"protect":["/x"],"lightning":{"backend":"fake"}}`,
		"no backend":          `{"origin":"http://o","price_sats":5,"protect":["/x"]}`,
		"negative pow":        `{"origin":"http://o","price_sats":5,"protect":["/x"],"pow_seconds_per_sat":-1,"lightning":{"backend":"fake"}}`,
		"bad rate limit":      `{"origin":"http://o","price_sats":5,"protect":["/x"],"challenges_per_minute":-1,"lightning":{"backend":"fake"}}`,
		"header no proxies":   `{"origin":"http://o","price_sats":5,"protect":["/x"],"client_ip_header":"X-Forwarded-For","lightning":{"backend":"fake"}}`,
		"preserve no proxies": `{"origin":"http://o","price_sats":5,"protect":["/x"],"preserve_host":true,"lightning":{"backend":"fake"}}`,
		"bad proxy":           `{"origin":"http://o","price_sats":5,"protect":["/x"],"trusted_proxies":["nope"],"lightning":{"backend":"fake"}}`,
		"phoenixd no pw":      `{"origin":"http://o","price_sats":5,"protect":["/x"],"secret_key":"` + strings.Repeat("k", 32) + `","lightning":{"backend":"phoenixd"}}`,
		"bad algorithm":       `{"origin":"http://o","price_sats":5,"protect":["/x"],"pow_algorithm":"scrypt","lightning":{"backend":"fake"}}`,
		"argon memory bomb":   `{"origin":"http://o","price_sats":5,"protect":["/x"],"pow_algorithm":"argon2id","argon2_memory_mib":4096,"lightning":{"backend":"fake"}}`,
		"argon too little":    `{"origin":"http://o","price_sats":5,"protect":["/x"],"pow_algorithm":"argon2id","argon2_memory_mib":1,"lightning":{"backend":"fake"}}`,
		"argon too hard":      `{"origin":"http://o","price_sats":5,"protect":["/x"],"pow_algorithm":"argon2id","pow_difficulty":30,"lightning":{"backend":"fake"}}`,
		"memory w/o argon":    `{"origin":"http://o","price_sats":5,"protect":["/x"],"argon2_memory_mib":16,"lightning":{"backend":"fake"}}`,
		"argon over budget":   `{"origin":"http://o","price_sats":5,"protect":["/x"],"pow_algorithm":"argon2id","argon2_memory_mib":64,"argon2_max_memory_mib":32,"lightning":{"backend":"fake"}}`,
		"argon budget huge":   `{"origin":"http://o","price_sats":5,"protect":["/x"],"pow_algorithm":"argon2id","argon2_max_memory_mib":99999,"lightning":{"backend":"fake"}}`,
		"negative pow diff":   `{"origin":"http://o","price_sats":5,"protect":["/x"],"pow_difficulty":-1,"lightning":{"backend":"fake"}}`,
		"bad policy":          `{"origin":"http://o","price_sats":5,"protect":["/x"],"bot_policies":{"impostor":{"action":"ban"}},"lightning":{"backend":"fake"}}`,
		"bad multiplier":      `{"origin":"http://o","price_sats":5,"protect":["/x"],"bot_policies":{"impostor":{"action":"pay","price_multiplier":-2}},"lightning":{"backend":"fake"}}`,
		"bot without name":    `{"origin":"http://o","price_sats":5,"protect":["/x"],"known_bots":[{"user_agent":"x"}],"lightning":{"backend":"fake"}}`,
		"bot list over http":  `{"origin":"http://o","price_sats":5,"protect":["/x"],"known_bots":[{"name":"x","user_agent":"x","ip_ranges_url":"http://x"}],"lightning":{"backend":"fake"}}`,
		"dev mode in prod":    `{"origin":"http://o","price_sats":5,"protect":["/x"],"web_bot_auth_dev_mode":true,"secret_key":"` + strings.Repeat("k", 32) + `","lightning":{"backend":"phoenixd","phoenixd_password":"p"}}`,
		"surge cap":           `{"origin":"http://o","price_sats":5,"protect":["/x"],"surge":{"enabled":true,"max_multiplier":11},"lightning":{"backend":"fake"}}`,
		"surge step":          `{"origin":"http://o","price_sats":5,"protect":["/x"],"surge":{"enabled":true,"step":-1},"lightning":{"backend":"fake"}}`,
		"surge floor":         `{"origin":"http://o","price_sats":5,"protect":["/x"],"surge":{"enabled":true,"min_per_minute":-5},"lightning":{"backend":"fake"}}`,
		"surge ratio":         `{"origin":"http://o","price_sats":5,"protect":["/x"],"surge":{"enabled":true,"surge_ratio":1},"lightning":{"backend":"fake"}}`,
		"surge interval":      `{"origin":"http://o","price_sats":5,"protect":["/x"],"surge":{"enabled":true,"step_interval_minutes":0.01},"lightning":{"backend":"fake"}}`,
		"surge unknown group": `{"origin":"http://o","price_sats":5,"protect":["/x"],"surge":{"enabled":true,"groups":{"/nope/**":{"enabled":true}}},"lightning":{"backend":"fake"}}`,
	}
	for name, json := range cases {
		if _, err := load(t, json); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestPowFromPrice(t *testing.T) {
	c, err := load(t, `{"origin":"http://o","price_sats":10,"protect":["/x"],"pow_seconds_per_sat":1,"lightning":{"backend":"fake"}}`)
	if err != nil {
		t.Fatal(err)
	}
	if d := c.PoW(c.PriceSats).Difficulty; d != 24 { // 10 sats x 1 s x 2e6 hashes/s = 2^24.25
		t.Fatalf("got %d", d)
	}
	c, err = load(t, `{"origin":"http://o","price_sats":10,"protect":["/x"],"pow_difficulty":12,"lightning":{"backend":"fake"}}`)
	if err != nil || c.PoW(c.PriceSats).Difficulty != 12 {
		t.Fatalf("explicit difficulty: %v %+v", err, c)
	}
}

func TestTrustedProxies(t *testing.T) {
	c, err := load(t, `{"origin":"http://o","price_sats":5,"protect":["/x"],"client_ip_header":"X-Forwarded-For",
		"trusted_proxies":["127.0.0.1","::1","10.0.0.0/8"],"lightning":{"backend":"fake"}}`)
	if err != nil {
		t.Fatal(err)
	}
	nets, _ := c.TrustedProxyNets()
	if len(nets) != 3 || nets[0].String() != "127.0.0.1/32" || nets[1].String() != "::1/128" || nets[2].String() != "10.0.0.0/8" {
		t.Fatalf("got %v", nets)
	}
}

func TestArgon2id(t *testing.T) {
	c, err := load(t, `{"origin":"http://o","price_sats":1,"protect":["/x"],"pow_algorithm":"argon2id","lightning":{"backend":"fake"}}`)
	if err != nil {
		t.Fatal(err)
	}
	p := c.PoW(1)
	if p.Algorithm != "argon2id" || p.MemoryMiB != 16 || p.Difficulty != 10 { // 10 s / (16 MiB / 1500 MiB/s) = 2^9.9
		t.Fatalf("got %+v", p)
	}
	if p := c.PoW(10); p.Difficulty != 13 { // ten times the price, ~2^3.3 more work
		t.Fatalf("got %+v", p)
	}
	if c.Argon2MaxMemoryMiB != 256 {
		t.Fatalf("default budget %d, want 256", c.Argon2MaxMemoryMiB)
	}
}

func TestBotDefaults(t *testing.T) {
	c, err := load(t, `{"origin":"http://o","price_sats":1,"protect":["/x"],"lightning":{"backend":"fake"}}`)
	if err != nil {
		t.Fatal(err)
	}
	if !c.IdentifyBotsOn() || len(c.Bots()) == 0 || len(c.BotPolicies) != 0 || c.WebBotAuthDevMode {
		t.Fatalf("unexpected defaults: %+v", c)
	}
	c, err = load(t, `{"origin":"http://o","price_sats":1,"protect":["/x"],"identify_bots":false,
		"known_bots":[{"name":"MyBot","user_agent":"MyBot","reverse_dns":["example.org"]}],
		"bot_policies":{"impostor":{"action":"pow-only"},"verified":{"action":"pay","price_multiplier":2}},"lightning":{"backend":"fake"}}`)
	if err != nil {
		t.Fatal(err)
	}
	if c.IdentifyBotsOn() || c.Bots()[0].Name != "MyBot" || c.BotPolicies["impostor"].PriceMultiplier != 1 || c.BotPolicies["verified"].PriceMultiplier != 2 {
		t.Fatalf("got %+v", c)
	}
}

func TestDangerousConfigRefused(t *testing.T) {
	const b = `"origin":"http://o","price_sats":5,"protect":["/x/**"],"lightning":{"backend":"fake"}`
	for name, extra := range map[string]string{
		"trust every IPv4":        `"client_ip_header":"X-Forwarded-For","trusted_proxies":["0.0.0.0/0"]`,
		"trust every IPv6":        `"client_ip_header":"X-Forwarded-For","trusted_proxies":["10.0.0.1","::/0"]`,
		"admin open to all":       `"admin":{"key":"` + strings.Repeat("a", 32) + `","listen":"0.0.0.0:8404","allowed_ips":["0.0.0.0/0"]}`,
		"fake backend, public":    `"listen":":8402"`,
		"fake backend, LAN":       `"listen":"192.168.1.5:8402"`,
		"fake backend, all v6":    `"listen":"[::]:8402"`,
		"trusted agents, no host": `"web_bot_auth_trusted_agents":["example.com"]`,
		"bad trusted agent":       `"web_bot_auth_trusted_agents":["https://example.com/x"],"public_hosts":["mysite.example"]`,
		"bad public host":         `"public_hosts":["https://mysite.example"]`,
		"zero connections":        `"max_connections":-1`,
	} {
		if _, err := load(t, `{`+b+`,`+extra+`}`); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The explicit override accepts the dangerous ones.
	for _, extra := range []string{`"trusted_proxies":["0.0.0.0/0"],"client_ip_header":"X-Real-IP"`, `"listen":":8402"`} {
		if _, err := load(t, `{`+b+`,"unsafe_allow_dangerous_config":true,`+extra+`}`); err != nil {
			t.Errorf("override: %v", err)
		}
	}
	// Normal settings stay accepted, and the fake backend defaults to localhost.
	c, err := load(t, `{`+b+`,"client_ip_header":"X-Forwarded-For","trusted_proxies":["10.0.0.0/8","::1"],"public_hosts":["MySite.Example."],"web_bot_auth_trusted_agents":["Bots.Example"]}`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != "127.0.0.1:8402" || c.PublicHosts[0] != "mysite.example" || c.WebBotAuthTrustedAgents[0] != "bots.example" ||
		c.MaxConnections != 10_000 || c.ReadTimeoutSeconds != 60 || c.WriteTimeoutSeconds != 300 || c.ProtectCaseSensitive {
		t.Fatalf("unexpected: %+v", c)
	}
}

func TestPathPrices(t *testing.T) {
	c, err := load(t, `{"origin":"http://o","price_sats":5,"protect":["/articles/**","/premium/**"],`+
		`"prices":[{"pattern":"/premium/special/**","price_sats":1},{"pattern":"/premium/**","price_sats":20}],`+
		`"lightning":{"backend":"fake"}}`)
	if err != nil {
		t.Fatal(err)
	}
	if c.PriceSats != 5 || len(c.Prices) != 2 || c.Prices[0].PriceSats != 1 || c.Prices[1].Pattern != "/premium/**" {
		t.Fatalf("got %+v", c.Prices)
	}
	if pub := c.Public(); len(pub.Prices) != 2 {
		t.Fatalf("public prices: %+v", pub.Prices)
	}
}

func TestPriceRuleLimits(t *testing.T) {
	raw := `{"origin":"http://o","price_sats":5,"protect":["/x"],"prices":[` +
		strings.Repeat(`{"pattern":"/x","price_sats":1},`, maxPriceRules) +
		`{"pattern":"/x","price_sats":1}],"lightning":{"backend":"fake"}}`
	if _, err := load(t, raw); err == nil {
		t.Fatal("accepted too many price rules")
	}
	if _, err := load(t, `{"origin":"http://o","price_sats":5,"protect":["/x"],"prices":[{"pattern":"/[","price_sats":2}],"lightning":{"backend":"fake"}}`); err == nil {
		t.Fatal("accepted a bad prices glob")
	}
}

func TestPreviewsConfig(t *testing.T) {
	c, err := load(t, `{"origin":"http://o","price_sats":5,"protect":["/x/**"],"previews":[{"pattern":"/x/free/**","mode":"none"},{"pattern":"/x/**","mode":"excerpt","max_chars":200}],"lightning":{"backend":"fake"}}`)
	if err != nil || len(c.Previews) != 2 || c.Previews[1].MaxChars != 200 {
		t.Fatalf("%+v, %v", c.Previews, err)
	}
	if c, err = load(t, `{"origin":"http://o","price_sats":5,"protect":["/x/**"],"lightning":{"backend":"fake"}}`); err != nil || len(c.Previews) != 0 {
		t.Fatalf("previews must be off by default: %+v, %v", c.Previews, err)
	}
	raw := `{"origin":"http://o","price_sats":5,"protect":["/x"],"previews":[` +
		strings.Repeat(`{"pattern":"/x","mode":"title"},`, maxPriceRules) +
		`{"pattern":"/x","mode":"title"}],"lightning":{"backend":"fake"}}`
	if _, err := load(t, raw); err == nil {
		t.Fatal("accepted too many preview rules")
	}
}

func TestStateDirDefaultAndRelative(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "c.json")
	js := `{"origin":"http://o","price_sats":1,"protect":["/x/**"],"secret_key":"` + strings.Repeat("k", 32) + `","lightning":{"backend":"fake"}}`
	if err := os.WriteFile(file, []byte(js), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(file)
	if err != nil {
		t.Fatal(err)
	}
	if c.StateDir != filepath.Join(dir, "state") {
		t.Fatalf("default state_dir: %s", c.StateDir)
	}

	js2 := `{"origin":"http://o","price_sats":1,"protect":["/x/**"],"state_dir":"data","secret_key":"` + strings.Repeat("k", 32) + `","lightning":{"backend":"fake"}}`
	file2 := filepath.Join(dir, "d.json")
	if err := os.WriteFile(file2, []byte(js2), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err = Load(file2)
	if err != nil {
		t.Fatal(err)
	}
	if c.StateDir != filepath.Join(dir, "data") {
		t.Fatalf("relative state_dir: %s", c.StateDir)
	}
}

func TestTrailingSlashProtectPattern(t *testing.T) {
	_, err := load(t, `{"origin":"http://o","price_sats":5,"protect":["/docs/"],"lightning":{"backend":"fake"}}`)
	if err == nil || !strings.Contains(err.Error(), "trailing slash") {
		t.Fatalf("got %v", err)
	}
}

func TestSurgeConfig(t *testing.T) {
	c, err := load(t, `{"origin":"http://o","price_sats":5,"protect":["/x"],"lightning":{"backend":"fake"}}`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Surge.Active() {
		t.Fatal("surge must be off by default")
	}
	c, err = load(t, `{"origin":"http://o","price_sats":5,"protect":["/articles/**","/premium/**"],`+
		`"prices":[{"pattern":"/premium/**","price_sats":20}],`+
		`"surge":{"enabled":true},"lightning":{"backend":"fake"}}`)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Surge.Active() || c.Surge.MaxMultiplier != 3 || c.Surge.MinPerMinute != 60 || c.Surge.SurgeRatio != 2 || c.Surge.Step != 0.25 || c.Surge.StepIntervalMinutes != 2 {
		t.Fatalf("defaults: %+v", c.Surge)
	}
	if pub := c.Public(); !pub.Surge.Active() || pub.Surge.MaxMultiplier != 3 {
		t.Fatalf("public: %+v", pub.Surge)
	}
	s := c.GateSettings()
	if !s.Surge.Active() {
		t.Fatal("gate settings lost surge")
	}
	c, err = load(t, `{"origin":"http://o","price_sats":5,"protect":["/articles/**","/premium/**"],`+
		`"surge":{"enabled":false,"max_multiplier":3,"groups":{"/premium/**":{"enabled":true,"max_multiplier":5}}},`+
		`"lightning":{"backend":"fake"}}`)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Surge.Active() || c.Surge.Groups["/premium/**"].MaxMultiplier != 5 {
		t.Fatalf("group override: %+v", c.Surge)
	}
}

func TestPublicSiegeFlag(t *testing.T) {
	c, err := load(t, `{"origin":"http://o","price_sats":5,"protect":["/x/**"],"lightning":{"backend":"fake"}}`)
	if err != nil || c.PublicSiege {
		t.Fatalf("default should be off: %+v err=%v", c.PublicSiege, err)
	}
	c, err = load(t, `{"origin":"http://o","price_sats":5,"protect":["/x/**"],"public_siege":true,"lightning":{"backend":"fake"}}`)
	if err != nil || !c.PublicSiege {
		t.Fatalf("true: %+v err=%v", c != nil && c.PublicSiege, err)
	}
}

func TestPublicStatsFlag(t *testing.T) {
	c, err := load(t, `{"origin":"http://o","price_sats":5,"protect":["/x/**"],"lightning":{"backend":"fake"}}`)
	if err != nil || c.PublicStats {
		t.Fatalf("default should be off: %+v err=%v", c.PublicStats, err)
	}
	c, err = load(t, `{"origin":"http://o","price_sats":5,"protect":["/x/**"],"public_stats":true,"lightning":{"backend":"fake"}}`)
	if err != nil || !c.PublicStats {
		t.Fatalf("true: %+v err=%v", c != nil && c.PublicStats, err)
	}
	c, err = Load("../../config.example.json")
	if err != nil || c.PublicStats {
		t.Fatalf("example should leave it off: %v err=%v", c != nil && c.PublicStats, err)
	}
}

func TestLoginRoutesConfig(t *testing.T) {
	base := `{"origin":"http://o","price_sats":2,"protect":["/x"],"lightning":{"backend":"fake"},`
	c, err := load(t, base+`"login_routes":[{"path":"/login","username_field":"email","success":{"status":[302],"set_cookie":"sid"}}]}`)
	if err != nil || len(c.LoginRoutes) != 1 || c.LoginRoutes[0].Method != "POST" || *c.LoginSurge != [2]int{100, 1000} {
		t.Fatalf("valid route: %+v %v", c.LoginRoutes, err)
	}
	for _, bad := range []string{
		`"login_routes":[{"path":"/login","success":{"status":[302]}}]}`,
		`"login_routes":[{"path":"/login/*","username_field":"u","success":{"status":[302]}}]}`,
		`"login_surge_failures_per_minute":[1000,100]}`,
		`"login_surge_failures_per_minute":[0,100]}`,
		`"login_surge_failures_per_minute":[100]}`,
	} {
		if _, err := load(t, base+bad); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
}

// preserve_host forwards the client's Host, which an origin may echo into
// a login redirect: without public_hosts no absolute Location could be
// trusted, so the combination is refused.
func TestLoginPreserveHostNeedsPublicHosts(t *testing.T) {
	base := `{"origin":"http://o","price_sats":2,"protect":["/x"],"lightning":{"backend":"fake"},"trusted_proxies":["10.0.0.0/8"],"preserve_host":true,` +
		`"login_routes":[{"path":"/login","username_field":"email","success":{"status":[302],"location_prefix":"/home"}}]`
	if _, err := load(t, base+`}`); err == nil || !strings.Contains(err.Error(), "public_hosts") {
		t.Fatalf("accepted preserve_host + login_routes without public_hosts: %v", err)
	}
	if _, err := load(t, base+`,"public_hosts":["example.com"]}`); err != nil {
		t.Fatalf("with public_hosts: %v", err)
	}
}

func TestLoginPriceConfig(t *testing.T) {
	base := `{"origin":"http://o","price_sats":2,"protect":["/x"],"lightning":{"backend":"fake"},` +
		`"login_routes":[{"path":"/login","username_field":"u","success":{"status":[200]},"price":{"base_sats":3}}],`
	c, err := load(t, base+`"login_price":{"base_sats":10,"max_sats":500},"login_invoice_limits":{"per_minute":30}}`)
	if err != nil || c.LoginPrice.BaseSats != 10 || c.LoginRoutes[0].Price.BaseSats != 3 ||
		c.LoginInvoiceLimits != (gate.LoginInvoiceLimits{AccountNetworkOpen: 2, AccountNetworkPerMinute: 6, NetworkPerMinute: 20, PerMinute: 30, Open: 500}) {
		t.Fatalf("%+v %+v %v", c.LoginPrice, c.LoginInvoiceLimits, err)
	}
	for _, bad := range []string{
		`"login_price":{"base_sats":-1}}`,
		`"login_price":{"base_sats":10,"max_sats":5}}`,
		`"login_invoice_limits":{"open":-3}}`,
		`"login_invoice_limits":{"opn":3}}`,
	} {
		if _, err := load(t, base+bad); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
}

func TestLoginSurgeConfig(t *testing.T) {
	c, err := load(t, `{"origin":"http://o","price_sats":2,"protect":["/x"],"lightning":{"backend":"fake"},"login_surge_failures_per_minute":[20,200]}`)
	if err != nil || *c.LoginSurge != [2]int{20, 200} {
		t.Fatalf("%v %v", c.LoginSurge, err)
	}
}

// public_hosts takes names and addresses with an optional port, strictly:
// IPv6 only in brackets, ports 1-65535 in plain decimal.
func TestPublicHostsWithPorts(t *testing.T) {
	const b = `{"origin":"http://o","price_sats":5,"protect":["/x/**"],"lightning":{"backend":"fake"},"public_hosts":`
	for in, want := range map[string]string{
		"Example.COM.":          "example.com",
		"example.com:8443":      "example.com:8443",
		"localhost:8402":        "localhost:8402",
		"192.0.2.1":             "192.0.2.1",
		"192.0.2.1:8443":        "192.0.2.1:8443",
		"[2001:DB8:0::1]":       "[2001:db8::1]",
		"[2001:db8::1]:8443":    "[2001:db8::1]:8443",
		"example.com.:65535":    "example.com:65535",
		"XN--BCHER-KVA.example": "xn--bcher-kva.example",
	} {
		c, err := load(t, b+`["`+in+`"]}`)
		if err != nil || c.PublicHosts[0] != want {
			t.Errorf("%q: got %v %v, want %q", in, c, err, want)
		}
	}
	for _, in := range []string{
		"example.com:", "example.com:0", "example.com:65536", "example.com:08443", "example.com:+443",
		"example.com:https", "example.com:443:1", ":443", "2001:db8::1", "2001:db8::1:8443",
		"[example.com]", "[example.com]:443", "[192.0.2.1]:443", "[::ffff:192.0.2.1]", "[fe80::1%25eth0]:443",
		"[2001:db8::1", "https://example.com", "example.com/x", "user@example.com", "*.example.com", "example",
		"example.com:0443", "example.com:00080", "bücher.example", "bücher.example:8443", "exa\u200bmple.com",
		"example.com\u3002", "\uff45xample.com",
	} {
		if _, err := load(t, b+`["`+in+`"]}`); err == nil {
			t.Errorf("%q: accepted", in)
		}
	}
	c, err := load(t, b+`["example.com:8443","[2001:db8::1]:8443","www.example.com"]}`)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.PublicHostNames(), " "); got != "example.com 2001:db8::1 www.example.com" {
		t.Fatalf("names: %q", got)
	}
}

// PublicHostNames drops ports and IPv6 brackets, keeping order.
func TestPublicHostNames(t *testing.T) {
	for _, tc := range []struct{ in, want []string }{
		{nil, nil},
		{[]string{"example.com"}, []string{"example.com"}},
		{[]string{"example.com:8443"}, []string{"example.com"}},
		{[]string{"localhost:8402"}, []string{"localhost"}},
		{[]string{"192.0.2.1:443"}, []string{"192.0.2.1"}},
		{[]string{"[2001:db8::1]"}, []string{"2001:db8::1"}},
		{[]string{"[2001:db8::1]:8443"}, []string{"2001:db8::1"}},
		{[]string{"www.example.com", "example.com:8443"}, []string{"www.example.com", "example.com"}},
	} {
		c := &Config{PublicHosts: tc.in}
		if got := c.PublicHostNames(); strings.Join(got, " ") != strings.Join(tc.want, " ") || len(got) != len(tc.want) {
			t.Errorf("%q: got %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSSHGateConfig(t *testing.T) {
	base := `{"origin":"http://o","price_sats":2,"protect":["/x"],"lightning":{"backend":"fake"}`
	c, err := load(t, base+`}`)
	if err != nil || c.SSHGate != nil {
		t.Fatalf("off by default: %+v %v", c.SSHGate, err)
	}
	c, err = load(t, base+`,"ssh_gate":{"helper":"/usr/local/sbin/spikes402-ssh-allow","price":{"base_sats":10}}}`)
	if err != nil {
		t.Fatalf("valid: %v", err)
	}
	if c.SSHGate == nil || c.SSHGate.AllowSeconds != 120 || c.SSHGate.Price.BaseSats != 10 {
		t.Fatalf("valid: %+v", c.SSHGate)
	}
	for _, bad := range []string{
		`,"ssh_gate":{}}`,
		`,"ssh_gate":{"helper":"relative"}}`,
		`,"ssh_gate":{"helper":"/usr/bin/true","allow_seconds":121}}`,
		`,"ssh_gate":{"helper":"/usr/bin/true","port":22}}`,
		`,"ssh_gate":{"helper":"/usr/bin/true","require_watcher":false}}`,
		`,"ssh_gate":{"helper":"/usr/bin/true","invoice_limits":{}}}`,
	} {
		if _, err := load(t, base+bad); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
}

func TestMCPRoutesConfig(t *testing.T) {
	base := `{"origin":"http://o","price_sats":2,"protect":["/x"],"lightning":{"backend":"fake"}`
	c, err := load(t, base+`}`)
	if err != nil || len(c.MCPRoutes) != 0 {
		t.Fatalf("off by default: %+v %v", c.MCPRoutes, err)
	}
	c, err = load(t, base+`,"mcp_routes":[{"path":"/mcp","tool_prices":{"demo_premium":21}}]}`)
	if err != nil || len(c.MCPRoutes) != 1 || c.MCPRoutes[0].MaxBodyBytes != 65536 || c.MCPRoutes[0].ToolPrices["demo_premium"] != 21 {
		t.Fatalf("valid: %+v %v", c.MCPRoutes, err)
	}
	for _, m := range c.MCPRoutes[0].FreeMethods {
		if m == "tools/call" {
			t.Fatal("tools/call is free by default")
		}
	}
	if _, err := load(t, base+`,"login_routes":[{"path":"/login","username_field":"u","success":{"status":[200]}}],"mcp_routes":[{"path":"/login"}]}`); err == nil {
		t.Fatal("mcp route overlapping a login route was accepted")
	}
	for _, bad := range []string{
		`,"mcp_routes":[{"path":"/.spikes402/ssh"}]}`,
		`,"mcp_routes":[{"path":"/mcp","nope":true}]}`,
		`,"mcp_routes":[{"path":"/MCP"}]}`,
		`,"mcp_routes":[{"path":"/mcp","tool_prices":{"x":0}}]}`,
		`,"mcp_routes":[{"path":"/a"},{"path":"/a"}]}`,
	} {
		if _, err := load(t, base+bad); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
}

func TestPausedPoWDifficulty(t *testing.T) {
	base := `{"origin":"http://o","price_sats":2,"protect":["/x"],"lightning":{"backend":"fake"}`
	if c, err := load(t, base+`}`); err != nil || c.PausedPoWDifficulty != 0 {
		t.Fatalf("omitted: %v %v", c, err)
	}
	if c, err := load(t, base+`,"paused_pow_difficulty":30}`); err != nil || c.PausedPoWDifficulty != 30 {
		t.Fatalf("30: %v %v", c, err)
	}
	for _, bad := range []string{"-1", "41"} {
		if _, err := load(t, base+`,"paused_pow_difficulty":`+bad+`}`); err == nil || !strings.Contains(err.Error(), "paused_pow_difficulty") {
			t.Fatalf("%s accepted: %v", bad, err)
		}
	}
}
