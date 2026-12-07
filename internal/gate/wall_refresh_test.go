package gate

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestWallStatusEndpoint(t *testing.T) {
	f := pausedFixture(t)
	get := func(method string) (int, http.Header, string) {
		rec := httptest.NewRecorder()
		f.gate.ServeHTTP(rec, httptest.NewRequest(method, WallStatusPath, nil))
		return rec.Code, rec.Header(), rec.Body.String()
	}
	code, h, body := get(http.MethodGet)
	if code != 200 || h.Get("Cache-Control") != "public, max-age=15" || h.Get("Set-Cookie") != "" || h.Get("Content-Type") != "application/json" {
		t.Fatalf("status: %d %v", code, h)
	}
	var s struct {
		Paused           bool   `json:"paused"`
		PausedDifficulty int    `json:"paused_difficulty"`
		Version          string `json:"version"`
	}
	if err := json.Unmarshal([]byte(body), &s); err != nil || s.Paused || s.PausedDifficulty != testPausedDifficulty || s.Version != "dev" {
		t.Fatalf("not paused: %q %v", body, err)
	}
	f.setPaused(t, true)
	_, _, body = get(http.MethodGet)
	if json.Unmarshal([]byte(body), &s) != nil || !s.Paused {
		t.Fatalf("paused: %q", body)
	}
	if code, _, body := get(http.MethodHead); code != 200 || body != "" {
		t.Fatalf("HEAD: %d %q", code, body)
	}
	if code, _, _ := get(http.MethodPost); code != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %d", code)
	}
	before := f.gate.Challenges()
	get(http.MethodGet)
	if f.gate.Challenges() != before {
		t.Fatal("a status read counted as a 402")
	}
	f.challenge(t, "/premium/a")
	if f.gate.Challenges() != before+1 {
		t.Fatal("a 402 was not counted")
	}
}

// Only a slow-mode page carries what the script needs to poll.
func TestWallPageRefreshAttributes(t *testing.T) {
	f := pausedFixture(t)
	if body := f.get("/premium/a", "", "text/html").Body.String(); strings.Contains(body, `data-slow-bits="`) {
		t.Fatal("normal page polls")
	}
	f.setPaused(t, true)
	body := f.get("/premium/a", "", "text/html").Body.String()
	if !strings.Contains(body, `data-slow-bits="12"`) || !strings.Contains(body, `data-status="`+WallStatusPath+`"`) {
		t.Fatal("slow page lacks the refresh attributes")
	}
}

func TestAutopilotValidate(t *testing.T) {
	for _, ok := range []Autopilot{{}, {Mode: "keep"}, {Mode: "pause"}, {Mode: "adapt", MinBits: 30, MaxBits: 40, MaxHours: 168}} {
		if err := ok.Validate(); err != nil {
			t.Errorf("%+v: %v", ok, err)
		}
	}
	for _, bad := range []Autopilot{{Mode: "open"}, {MinBits: 39, MaxBits: 38}, {MaxBits: 41}, {MinBits: -1}, {MaxHours: 169}, {MaxHours: -1}, {MinBits: 41}} {
		if bad.Validate() == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	if e := (Autopilot{}).Effective(); e != (Autopilot{Mode: "keep", MinBits: 32, MaxBits: 40, MaxHours: 6}) {
		t.Fatalf("defaults: %+v", e)
	}
}

// wallRefreshHarness runs wall.js with a stub page, clock and fetch, and
// prints after how many status reads the page reloaded (0 = never).
const wallRefreshHarness = `
const fs = require("fs"), vm = require("vm");
const [js, slowBits, script, hiddenFor] = process.argv.slice(2);
const answers = JSON.parse(script); // each: {paused, paused_difficulty} | "error" | 429
const el = () => ({ hidden: true, textContent: "", className: "", classList: { add() {}, remove() {}, toggle() {} }, addEventListener() {}, getAttribute: () => null });
const box = el();
const attrs = { "data-challenge": "c", "data-difficulty": slowBits || "12", "data-worker": "/w.js" };
if (slowBits) { attrs["data-slow-bits"] = slowBits; attrs["data-status"] = "/.spikes402/wall-status"; }
box.getAttribute = (k) => (k in attrs ? attrs[k] : null);
let timers = [], reads = 0, reloaded = 0, hiddenTicks = +hiddenFor, credentials = [];
const document = { getElementById: (id) => (id === "pow-box" ? box : el()), get hidden() { return hiddenTicks-- > 0; } };
const ctx = { document, window: {}, navigator: { hardwareConcurrency: 2 }, Worker: function () {}, Math, Date, JSON,
  location: { reload() { reloaded = reads; } },
  setTimeout: (fn, ms) => { timers.push({ fn, ms }); return timers.length; }, clearTimeout() {},
  fetch: (url, opt) => { credentials.push(opt && opt.credentials); const a = answers[reads++];
    if (a === "error") return Promise.reject(new Error("x"));
    if (a === 429) return Promise.resolve({ ok: false, json: () => Promise.resolve({}) });
    return Promise.resolve({ ok: true, json: () => Promise.resolve(a) }); } };
vm.runInNewContext(fs.readFileSync(js, "utf8"), ctx);
(async () => {
  let delays = [];
  for (let i = 0; i < 20 && timers.length && !reloaded; i++) {
    const t = timers.shift(); delays.push(t.ms); t.fn();
    for (let k = 0; k < 5; k++) await new Promise((r) => setImmediate(r));
  }
  console.log(JSON.stringify({ reloaded, reads, timers: timers.length, delays, credentials }));
})();
`

func TestWallScriptRefresh(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("node is required in CI to test wall.js")
		}
		t.Skip("node not installed")
	}
	dir := t.TempDir()
	h, js := filepath.Join(dir, "h.js"), filepath.Join(dir, "wall.js")
	if os.WriteFile(h, []byte(wallRefreshHarness), 0o600) != nil || os.WriteFile(js, []byte(wallJS), 0o600) != nil {
		t.Fatal("write")
	}
	easy, hard := `{"paused":false,"paused_difficulty":12}`, `{"paused":true,"paused_difficulty":12}`
	fewer := `{"paused":true,"paused_difficulty":10}`
	cases := []struct {
		name, bits, answers, hidden string
		reloadAt                    int
	}{
		{"two easier reads", "12", "[" + easy + "," + easy + "]", "0", 2},
		{"fewer bits counts as easier", "12", "[" + fewer + "," + fewer + "]", "0", 2},
		{"needs two in a row", "12", "[" + easy + "," + hard + "," + easy + `,"error",` + easy + ",429," + easy + "," + easy + "]", "0", 8},
		{"still hard", "12", "[" + hard + "," + hard + "," + hard + "]", "0", 0},
		{"hidden tab does not ask", "12", "[" + easy + "," + easy + "]", "3", 2},
		{"normal page never polls", "", "[" + easy + "," + easy + "]", "0", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			raw, err := exec.Command(node, h, js, c.bits, c.answers, c.hidden).Output()
			var got struct {
				Reloaded, Reads, Timers int
				Delays                  []float64
				Credentials             []string
			}
			if err != nil || json.Unmarshal(raw, &got) != nil {
				t.Fatalf("node: %v %s", err, raw)
			}
			if got.Reloaded != c.reloadAt {
				t.Fatalf("reloaded after %d reads, want %d (%s)", got.Reloaded, c.reloadAt, raw)
			}
			if c.bits == "" && (got.Reads != 0 || len(got.Delays) != 0) {
				t.Fatalf("normal page: %s", raw)
			}
			for _, d := range got.Delays {
				if d < 25000 || d > 35000 {
					t.Fatalf("poll delay %v ms outside 25-35 s", d)
				}
			}
			for _, cr := range got.Credentials {
				if cr != "omit" {
					t.Fatalf("status read sends cookies: %q", cr)
				}
			}
			if c.hidden != "0" && got.Reads != 2 {
				t.Fatalf("hidden tab read %d times", got.Reads)
			}
		})
	}
}
