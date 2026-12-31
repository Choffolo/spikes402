package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Choffolo/spikes402/client"
	"github.com/Choffolo/spikes402/internal/gate"
	"github.com/Choffolo/spikes402/internal/lightning"
	"github.com/Choffolo/spikes402/pow"
)

type hit struct {
	method, body, session, auth, proof, accept string
}

type recorder struct {
	mu   sync.Mutex
	hits []hit
}

func (r *recorder) add(h hit) {
	r.mu.Lock()
	r.hits = append(r.hits, h)
	r.mu.Unlock()
}

func (r *recorder) all() []hit {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]hit, len(r.hits))
	copy(out, r.hits)
	return out
}

func testUpstream(t *testing.T, sse bool) (*httptest.Server, *recorder, *lightning.Fake) {
	t.Helper()
	fake := lightning.NewFake()
	rec := &recorder{}
	routes := []gate.MCPRoute{{Path: "/mcp", ToolPrices: map[string]int{"echo": 10, "premium": 40}}}
	if err := gate.CheckMCPRoutes(routes, nil); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(client.FakePayPath, fake.PayHandler())
	mux.Handle("/", gate.New(gate.Options{
		PriceSats: 10, Protect: []string{"/x"},
		PoW:          func(int64) pow.Params { return pow.Params{Algorithm: pow.SHA256d, Difficulty: 8} },
		ChallengeTTL: time.Minute,
		SecretKey:    []byte(strings.Repeat("s", 32)), Lightning: fake,
		Next: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			rec.add(hit{
				method: r.Method, body: string(b),
				session: r.Header.Get("Mcp-Session-Id"),
				auth:    r.Header.Get("Authorization"),
				proof:   r.Header.Get(client.ProofHeader),
				accept:  r.Header.Get("Accept"),
			})
			w.Header().Set("Mcp-Session-Id", "sess-1")
			if sse && r.Method == http.MethodPost {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n")
				_, _ = io.WriteString(w, ": comment\n\n")
				_, _ = io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/pong\"}\n\n")
				return
			}
			if r.Method == http.MethodGet {
				w.Header().Set("Allow", "POST")
				http.Error(w, "no listen", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)
		}),
		ChallengesPerMinute: 100, MaxInvoicesPerMinute: 100, MaxPendingInvoices: 100,
		MCPRoutes: routes,
	}))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, rec, fake
}

func newTestClient(srv *httptest.Server, mode client.Mode, payer client.Payer, per, session int64) *mcpClient {
	hc := srv.Client()
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c := &client.Client{HTTP: hc, Mode: mode, Payer: payer, MaxSatsPerCall: per, MaxSessionSats: session}
	if mode == client.ModePay && payer == nil {
		c.Payer = client.FakePayer{ProxyURL: srv.URL, HTTP: hc}
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &mcpClient{
		upstream: srv.URL + "/mcp", c: c, out: &bytes.Buffer{}, bearer: "oauth-token",
		ctx: context.WithValue(ctx, cancelKey{}, cancel),
	}
}

type cancelKey struct{}

func (p *mcpClient) stop() {
	if c, ok := p.ctx.Value(cancelKey{}).(context.CancelFunc); ok {
		c()
	}
}

func TestClientProxySessionAndRetry(t *testing.T) {
	srv, rec, _ := testUpstream(t, false)
	var out bytes.Buffer
	p := newTestClient(srv, client.ModePoW, nil, 0, 0)
	p.out = &out
	defer p.stop()
	ctx := context.Background()
	init := []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`)
	if err := p.round(ctx, init); err != nil {
		t.Fatal(err)
	}
	call := []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo"}}`)
	if err := p.round(ctx, call); err != nil {
		t.Fatal(err)
	}
	var posts []hit
	for _, h := range rec.all() {
		if h.method == http.MethodPost {
			posts = append(posts, h)
		}
	}
	if len(posts) != 2 {
		t.Fatalf("posts %+v", posts)
	}
	if posts[0].session != "" || posts[0].body != string(init) || posts[0].auth != "Bearer oauth-token" || posts[0].proof != "" {
		t.Fatalf("initialize: %+v", posts[0])
	}
	if posts[1].session != "sess-1" || posts[1].body != string(call) || posts[1].auth != "Bearer oauth-token" || posts[1].proof != "" {
		t.Fatalf("tools/call: %+v", posts[1])
	}
	if !strings.Contains(out.String(), `"ok":true`) {
		t.Fatalf("stdout %s", out.String())
	}
}

func TestClientProxySSE(t *testing.T) {
	srv, _, _ := testUpstream(t, true)
	var out bytes.Buffer
	p := newTestClient(srv, client.ModePoW, nil, 0, 0)
	p.out = &out
	defer p.stop()
	line := []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	if err := p.round(context.Background(), line); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.Contains(got, `"result":{}`) || !strings.Contains(got, "notifications/pong") || strings.Contains(got, "comment") {
		t.Fatalf("stdout %s", got)
	}
}

func TestClientProxyBudget(t *testing.T) {
	srv, rec, _ := testUpstream(t, false)
	var pays atomic.Int32
	payer := payerFunc(func(string) (string, error) {
		pays.Add(1)
		return "", errNo
	})
	var out bytes.Buffer
	p := newTestClient(srv, client.ModePay, payer, 1, 1)
	p.out = &out
	defer p.stop()
	line := []byte(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"premium"}}`)
	err := p.round(context.Background(), line)
	if err == nil || !strings.Contains(err.Error(), "per-call") {
		t.Fatalf("err %v", err)
	}
	if pays.Load() != 0 {
		t.Fatal("payer was called")
	}
	for _, h := range rec.all() {
		if h.method == http.MethodPost {
			t.Fatalf("origin saw a gated call: %+v", h)
		}
	}
	if !strings.Contains(out.String(), `"id":7`) || !strings.Contains(out.String(), "per-call") {
		t.Fatalf("stdout %s", out.String())
	}
}

var errNo = errString("no")

type errString string

func (e errString) Error() string { return string(e) }

type payerFunc func(string) (string, error)

func (f payerFunc) Pay(ctx context.Context, invoice string) (string, error) { return f(invoice) }
