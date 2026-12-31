package gate

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Choffolo/spikes402/pow"
)

const testPausedDifficulty = 12 // above testDifficulty, still fast to solve

// pausedFixture is a fixture whose gate uses a small paused difficulty.
func pausedFixture(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	opt := f.gate.opt
	opt.PausedPoWDifficulty = testPausedDifficulty
	f.gate = New(opt)
	f.gate.now = func() time.Time { return f.now }
	return f
}

func (f *fixture) setPaused(t *testing.T, on bool) {
	t.Helper()
	s := f.gate.Settings()
	s.Paused = on
	if err := f.gate.UpdateSettings(s); err != nil {
		t.Fatal(err)
	}
}

// Pause is neither free nor blocked: everyone still gets a 402, with the
// same raised difficulty, and no new invoice.
func TestPauseIsSlowModeForEveryone(t *testing.T) {
	f := pausedFixture(t)
	before := f.challenge(t, "/premium/a")
	if before.PoW.Difficulty != testDifficulty || before.L402 == nil {
		t.Fatalf("before pause: difficulty %d, invoice %v", before.PoW.Difficulty, before.L402)
	}
	nodes := f.countInvoices()
	f.setPaused(t, true)
	for _, from := range []string{"198.51.100.1:1000", "203.0.113.9:2000"} {
		for _, path := range []string{"/premium/a", "/report.pdf"} {
			rec := f.getFrom(from, path)
			if rec.Code != http.StatusPaymentRequired {
				t.Fatalf("%s %s paused: got %d, want 402 (not free, not blocked)", from, path, rec.Code)
			}
			if strings.Contains(rec.Body.String(), "content of") || strings.Contains(rec.Body.String(), `"l402"`) {
				t.Fatalf("%s %s paused: body %q", from, path, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), `"difficulty": `+strconv.Itoa(testPausedDifficulty)) {
				t.Fatalf("%s %s paused: want difficulty %d: %q", from, path, testPausedDifficulty, rec.Body.String())
			}
		}
	}
	if nodes.n.Load() != 0 {
		t.Fatalf("paused created %d invoices", nodes.n.Load())
	}
	f.setPaused(t, false)
	after := f.challenge(t, "/premium/a")
	if after.PoW.Difficulty != testDifficulty || after.L402 == nil {
		t.Fatalf("after unpause: difficulty %d, invoice %v", after.PoW.Difficulty, after.L402)
	}
}

// Pause never makes a puzzle easier than it already is.
func TestPauseNeverLowersDifficulty(t *testing.T) {
	f := pausedFixture(t)
	f.pow = pow.Params{Algorithm: pow.SHA256d, Difficulty: testPausedDifficulty + 2}
	f.setPaused(t, true)
	if b := f.challenge(t, "/premium/a"); b.PoW.Difficulty != testPausedDifficulty+2 {
		t.Fatalf("difficulty %d", b.PoW.Difficulty)
	}
}

func TestPausedParamsCapsAtAlgorithmMax(t *testing.T) {
	set := &Settings{}
	if p := pausedParams(set, pow.Params{Algorithm: pow.SHA256d, Difficulty: 20}); p.Difficulty != DefaultPausedPoWDifficulty {
		t.Fatalf("sha256d default: %d", p.Difficulty)
	}
	set.PausedPoWDifficulty = pow.MaxDifficulty
	if p := pausedParams(set, pow.Params{Algorithm: pow.SHA256d, Difficulty: 20}); p.Difficulty != pow.MaxDifficulty {
		t.Fatalf("sha256d max: %d", p.Difficulty)
	}
	a := pausedParams(set, pow.Params{Algorithm: pow.Argon2id, Difficulty: 10, MemoryMiB: 16})
	if a.Difficulty != pow.MaxArgonDifficulty || a.MemoryMiB != 16 || a.Validate() != nil {
		t.Fatalf("argon2id: %+v", a)
	}
}

// A puzzle issued before the pause is too easy while paused: it is
// refused before any work is checked, and the new one is the hard one.
func TestPausedRefusesOlderPuzzle(t *testing.T) {
	f := pausedFixture(t)
	old := f.challenge(t, "/premium/a")
	f.setPaused(t, true)
	rec := f.get("/premium/a", solve(t, old), "")
	if rec.Code != http.StatusPaymentRequired || !strings.Contains(rec.Body.String(), errPausedPuzzle.Error()) {
		t.Fatalf("old puzzle while paused: %d %q", rec.Code, rec.Body.String())
	}
	fresh := f.challenge(t, "/premium/a")
	if fresh.PoW.Difficulty != testPausedDifficulty {
		t.Fatalf("fresh difficulty %d", fresh.PoW.Difficulty)
	}
	if rec := f.get("/premium/a", solve(t, fresh), ""); rec.Code != http.StatusOK {
		t.Fatalf("hard puzzle solved while paused: %d", rec.Code)
	}
}

// A payment already made is never refused because of a pause.
func TestPausedStillRedeemsInvoicePaidBefore(t *testing.T) {
	f := pausedFixture(t)
	b := f.challenge(t, "/premium/a")
	auth := f.pay(t, b)
	f.setPaused(t, true)
	if rec := f.get("/premium/a", auth, ""); rec.Code != http.StatusOK {
		t.Fatalf("paid before pause: %d %q", rec.Code, rec.Body.String())
	}
}

// Bot policies keep their say: a free policy is still free.
func TestPausedKeepsBotPolicies(t *testing.T) {
	f := pausedFixture(t)
	f.setPolicies(map[string]Policy{"unknown": {Action: ActionFree}})
	f.setPaused(t, true)
	if rec := f.get("/premium/a", "", ""); rec.Code != http.StatusOK {
		t.Fatalf("free policy while paused: %d", rec.Code)
	}
	f.setPolicies(map[string]Policy{"unknown": {Action: ActionBlock}})
	if rec := f.get("/premium/a", "", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("block policy while paused: %d", rec.Code)
	}
}

// An offer made before a pause is not handed out during it, or back.
func TestPendingKeyIncludesPause(t *testing.T) {
	g := newFixture(t).gate
	r := httptest.NewRequest(http.MethodGet, "/premium/a", nil)
	if g.pendingKey(r, 10, ActionPay, "s", false) == g.pendingKey(r, 10, ActionPay, "s", true) {
		t.Fatal("pause state is not part of the offer key")
	}
}

// The page tells visitors why it is slow, only while paused.
func TestPausedPageExplainsTheDelay(t *testing.T) {
	f := pausedFixture(t)
	const notice = "This page takes more energy to open right now."
	if rec := f.get("/premium/a", "", "text/html"); strings.Contains(rec.Body.String(), notice) {
		t.Fatal("notice shown while not paused")
	}
	f.setPaused(t, true)
	rec := f.get("/premium/a", "", "text/html")
	body := rec.Body.String()
	if rec.Code != http.StatusPaymentRequired || !strings.Contains(body, notice) || !strings.Contains(body, "access costs computing work, not permission") ||
		!strings.Contains(body, "Lightning payments are unavailable right now.") {
		t.Fatalf("paused page: %d %q", rec.Code, body)
	}
	// Machine clients get the same JSON shape; the notice is for people.
	if j := f.get("/premium/a", "", ""); strings.Contains(j.Body.String(), "more energy") || strings.Contains(j.Body.String(), `"slow"`) {
		t.Fatalf("notice leaked into JSON: %q", j.Body.String())
	}
}

// In pause the puzzle never starts by itself: the visitor presses the button.
func TestPausedDoesNotAutostart(t *testing.T) {
	f := pausedFixture(t)
	f.gate.opt.WallMode = WallModePowFirst
	if body := f.get("/premium/a", "", "text/html").Body.String(); !strings.Contains(body, `data-autostart="1"`) {
		t.Fatal("setup: pow_first should autostart when not paused")
	}
	f.setPaused(t, true)
	body := f.get("/premium/a", "", "text/html").Body.String()
	if strings.Contains(body, `data-autostart="1"`) || !strings.Contains(body, `id="pow-go"`) {
		t.Fatalf("paused page autostarts or has no button: %q", body)
	}
}

// The difficulty can be changed while running, up to the maximum, and the
// puzzle outlives the normal challenge lifetime or nobody could finish it.
func TestPausedDifficultyIsLiveAndPuzzleLivesLonger(t *testing.T) {
	f := pausedFixture(t)
	normal := f.challenge(t, "/premium/a")
	if got := normal.ExpiresAt.Sub(f.now); got > time.Minute {
		t.Fatalf("normal puzzle lives %v", got)
	}
	s := f.gate.Settings()
	s.Paused = true
	for _, bits := range []int{14, pow.MaxDifficulty} {
		s.PausedPoWDifficulty = bits
		if err := f.gate.UpdateSettings(s); err != nil {
			t.Fatal(err)
		}
		b := f.challenge(t, "/premium/a")
		if b.PoW.Difficulty != bits || b.L402 != nil || b.ExpiresAt.Sub(f.now) < 23*time.Hour {
			t.Fatalf("%d bits: difficulty %d, invoice %v, lives %v", bits, b.PoW.Difficulty, b.L402, b.ExpiresAt.Sub(f.now))
		}
	}
	s.PausedPoWDifficulty = 0 // default
	if err := f.gate.UpdateSettings(s); err != nil {
		t.Fatal(err)
	}
	if b := f.challenge(t, "/premium/a"); b.PoW.Difficulty != DefaultPausedPoWDifficulty {
		t.Fatalf("default: %d", b.PoW.Difficulty)
	}
	for _, bad := range []int{-1, pow.MaxDifficulty + 1} {
		s.PausedPoWDifficulty = bad
		if f.gate.UpdateSettings(s) == nil {
			t.Fatalf("%d accepted", bad)
		}
	}
}
