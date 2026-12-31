package client

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Choffolo/spikes402/internal/gate"
	"github.com/Choffolo/spikes402/internal/lightning"
	"github.com/Choffolo/spikes402/pow"
)

func TestInvoiceSats(t *testing.T) {
	ok := []struct {
		in   string
		sats int64
	}{
		{"lnbc10n1pxyz", 1},
		{"lnbc210n1test", 21},
		{"lnbc2500u1pvjluez", 250_000},
		{"lnbc1u1x", 100},
		{"lnbc10m1x", 1_000_000},
		{"LNfake10sat1" + strings.Repeat("ab", 32), 10},
		{"lightning:lnbc10n1p", 1},
	}
	for _, c := range ok {
		got, err := InvoiceSats(c.in)
		if err != nil || got != c.sats {
			t.Errorf("%s: %d %v", c.in, got, err)
		}
	}
	for _, bad := range []string{"", "lnbc1p", "lnbc1n1p", "lnfake", "lnfakesat1aa", "not-an-invoice"} {
		if _, err := InvoiceSats(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestPostRetriesWithSameBody(t *testing.T) {
	srv, seen := mcpProxyServer(t)
	c := &Client{Mode: ModePoW, HTTP: srv.Client()}
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}`)
	resp, err := c.Post(context.Background(), srv.URL+"/mcp", "application/json", body, http.Header{
		"Authorization": {"Bearer secret-token"},
		"Accept":        {"application/json, text/event-stream"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(got) != "from-origin" {
		t.Fatalf("%d %s", resp.StatusCode, got)
	}
	bodySeen, auth, proof := seen.snapshot()
	if bodySeen != string(body) || auth != "Bearer secret-token" || proof != "" {
		t.Fatalf("origin saw body %q auth %q proof %q", bodySeen, auth, proof)
	}
}

func TestPayBudgetBeforePay(t *testing.T) {
	srv, _ := mcpProxyServer(t)
	var pays atomic.Int32
	c := &Client{
		Mode: ModePay, HTTP: srv.Client(),
		MaxSatsPerCall: 5, MaxSessionSats: 5,
		Payer: payerFunc(func(invoice string) (string, error) {
			pays.Add(1)
			return "", errPaid
		}),
	}
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}`)
	_, err := c.Post(context.Background(), srv.URL+"/mcp", "application/json", body, nil)
	if err == nil || !strings.Contains(err.Error(), "per-call") {
		t.Fatalf("err %v", err)
	}
	if pays.Load() != 0 {
		t.Fatalf("payer was called %d times", pays.Load())
	}
	if c.spentSat != 0 {
		t.Fatalf("spent %d", c.spentSat)
	}

	// Under the per-call cap, the session cap still stops the second pay.
	c.MaxSatsPerCall = 100
	c.MaxSessionSats = 15
	c.Payer = FakePayer{ProxyURL: srv.URL, HTTP: srv.Client()}
	resp, err := c.Post(context.Background(), srv.URL+"/mcp", "application/json", body, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first pay: %d", resp.StatusCode)
	}
	if c.spentSat != 10 {
		t.Fatalf("spent %d, want 10", c.spentSat)
	}
	_, err = c.Post(context.Background(), srv.URL+"/mcp", "application/json", body, nil)
	if err == nil || !strings.Contains(err.Error(), "session") {
		t.Fatalf("second pay: %v", err)
	}
	if c.spentSat != 10 {
		t.Fatalf("spent after refusal %d", c.spentSat)
	}
}

var errPaid = errString("should not be called")

type errString string

func (e errString) Error() string { return string(e) }

type payerFunc func(invoice string) (string, error)

func (f payerFunc) Pay(ctx context.Context, invoice string) (string, error) {
	return f(invoice)
}

type originSeen struct {
	mu                sync.Mutex
	body, auth, proof string
}

func (s *originSeen) snapshot() (body, auth, proof string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.body, s.auth, s.proof
}

func mcpProxyServer(t *testing.T) (*httptest.Server, *originSeen) {
	t.Helper()
	fake := lightning.NewFake()
	seen := &originSeen{}
	routes := []gate.MCPRoute{{Path: "/mcp", ToolPrices: map[string]int{"echo": 10}}}
	if err := gate.CheckMCPRoutes(routes, nil); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(FakePayPath, fake.PayHandler())
	mux.Handle("/", gate.New(gate.Options{
		PriceSats: 10, Protect: []string{"/premium/**"},
		PoW:          func(int64) pow.Params { return pow.Params{Algorithm: pow.SHA256d, Difficulty: 8} },
		ChallengeTTL: time.Minute, PassTTL: gate.DefaultPassTTL,
		SecretKey: []byte(strings.Repeat("s", 32)), Lightning: fake,
		Next: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			seen.mu.Lock()
			seen.body, seen.auth, seen.proof = string(b), r.Header.Get("Authorization"), r.Header.Get(ProofHeader)
			seen.mu.Unlock()
			_, _ = io.WriteString(w, "from-origin")
		}),
		ChallengesPerMinute: 100, MaxInvoicesPerMinute: 100, MaxPendingInvoices: 100,
		MCPRoutes: routes,
	}))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, seen
}
