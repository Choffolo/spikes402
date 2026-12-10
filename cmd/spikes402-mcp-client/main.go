// Command spikes402-mcp-client is a stdio bridge to a Streamable HTTP MCP
// server that sits behind Spikes402. One gated call (for example
// tools/call) is one proof-of-work or one Lightning payment, then the
// same body is sent again with Spikes402-Authorization.
//
// This is not spikes402-mcp. That program is the admin server for a
// Spikes402 proxy. This one is a client a person runs next to their own
// wallet: it never sees keys, and it will not pay unless a per-call cap
// and a session cap were set first.
//
//	spikes402-mcp-client -upstream https://example.com/mcp -mode pow
//	spikes402-mcp-client -upstream https://example.com/mcp -mode pay \
//	  -max-sats 50 -max-session-sats 500 -pay-command /usr/local/bin/pay-invoice
//
// -pay-command reads the BOLT11 invoice on stdin and prints the preimage
// hex on stdout. SPIKES402_MCP_BEARER, when set, is sent as
// Authorization: Bearer so the upstream can keep using OAuth.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Choffolo/spikes402/client"
)

func main() {
	log.SetOutput(os.Stderr)
	upstream := flag.String("upstream", "", "MCP server URL, for example https://example.com/mcp")
	mode := flag.String("mode", "pow", `how to answer a 402: "pow" or "pay"`)
	maxSats := flag.Int64("max-sats", 0, "most one payment may spend, in sats (required for -mode pay)")
	maxSession := flag.Int64("max-session-sats", 0, "most this process may spend, in sats (required for -mode pay)")
	payCommand := flag.String("pay-command", "", "program that reads a BOLT11 invoice on stdin and prints the preimage hex")
	fakePayURL := flag.String("fake-pay-url", "", "development only: base URL of a Spikes402 proxy with the fake Lightning backend")
	maxDiff := flag.Int("max-difficulty", 0, "refuse a harder sha256d puzzle (0 means 28)")
	flag.Parse()

	u, err := url.Parse(*upstream)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		log.Fatal("-upstream must be an http(s) URL")
	}
	c, err := newClient(*mode, *maxSats, *maxSession, *payCommand, *fakePayURL, *maxDiff)
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	p := &mcpClient{upstream: u.String(), c: c, bearer: os.Getenv("SPIKES402_MCP_BEARER"), out: os.Stdout, ctx: ctx}
	if err := p.serve(ctx, os.Stdin); err != nil {
		log.Fatal(err)
	}
}

func newClient(mode string, maxSats, maxSession int64, payCommand, fakePayURL string, maxDiff int) (*client.Client, error) {
	hc := &http.Client{
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			ResponseHeaderTimeout: 60 * time.Second,
			IdleConnTimeout:       90 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	c := &client.Client{HTTP: hc, MaxDifficulty: maxDiff, MaxSatsPerCall: maxSats, MaxSessionSats: maxSession}
	switch mode {
	case "pow":
		c.Mode = client.ModePoW
		if payCommand != "" || fakePayURL != "" {
			return nil, errors.New("-pay-command and -fake-pay-url are only used with -mode pay")
		}
	case "pay":
		c.Mode = client.ModePay
		if maxSats < 1 || maxSession < 1 {
			return nil, errors.New("-mode pay needs -max-sats and -max-session-sats, both at least 1")
		}
		switch {
		case payCommand != "" && fakePayURL != "":
			return nil, errors.New("set only one of -pay-command and -fake-pay-url")
		case payCommand != "":
			c.Payer = commandPayer{path: payCommand}
		case fakePayURL != "":
			c.Payer = client.FakePayer{ProxyURL: fakePayURL, HTTP: hc}
		default:
			return nil, errors.New("-mode pay needs -pay-command or -fake-pay-url")
		}
	default:
		return nil, fmt.Errorf("-mode must be pow or pay, not %q", mode)
	}
	return c, nil
}

// commandPayer runs the user's wallet. The invoice is on stdin, never on
// the command line, and the preimage is one line of hex on stdout.
type commandPayer struct{ path string }

func (p commandPayer) Pay(ctx context.Context, invoice string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, p.path)
	cmd.Stdin = strings.NewReader(invoice + "\n")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return "", err
	}
	pre := strings.TrimSpace(out.String())
	if len(pre) != 64 {
		return "", errors.New("payer did not return a 32-byte preimage")
	}
	if _, err := hex.DecodeString(pre); err != nil {
		return "", errors.New("payer did not return a 32-byte preimage")
	}
	return pre, nil
}

// mcpClient copies newline-delimited JSON-RPC from stdin to the upstream
// POST, and copies JSON (or SSE data lines) back to stdout.
type mcpClient struct {
	upstream string
	c        *client.Client
	bearer   string
	out      io.Writer
	ctx      context.Context

	mu       sync.Mutex
	session  string
	protoVer string
	listen   sync.Once
}

func (p *mcpClient) serve(ctx context.Context, in io.Reader) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		line = append([]byte(nil), line...)
		if err := p.round(ctx, line); err != nil {
			log.Printf("mcp-client: %v", err)
		}
	}
	return sc.Err()
}

func (p *mcpClient) round(ctx context.Context, line []byte) error {
	hdr := make(http.Header)
	hdr.Set("Accept", "application/json, text/event-stream")
	p.mu.Lock()
	if p.session != "" {
		hdr.Set("Mcp-Session-Id", p.session)
	}
	if p.protoVer != "" {
		hdr.Set("MCP-Protocol-Version", p.protoVer)
	}
	bearer := p.bearer
	p.mu.Unlock()
	if bearer != "" {
		hdr.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := p.c.Post(ctx, p.upstream, "application/json", line, hdr)
	if err != nil {
		p.writeRPCError(line, err)
		return err
	}
	defer resp.Body.Close()
	p.note(resp, line)
	if resp.StatusCode == http.StatusPaymentRequired {
		err := errors.New("upstream still requires payment")
		p.writeRPCError(line, err)
		return err
	}
	if err := p.writeUpstream(resp); err != nil {
		p.writeRPCError(line, err)
		return err
	}
	p.maybeListen()
	return nil
}

func (p *mcpClient) note(resp *http.Response, line []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if sid := resp.Header.Get("Mcp-Session-Id"); safeHeader(sid) {
		p.session = sid
	}
	if p.protoVer == "" {
		if v := protocolVersion(line); v != "" {
			p.protoVer = v
		}
	}
}

func (p *mcpClient) maybeListen() {
	p.mu.Lock()
	sid := p.session
	p.mu.Unlock()
	if sid == "" || p.ctx == nil {
		return
	}
	p.listen.Do(func() { go p.listenSSE(sid) })
}

// listenSSE opens the optional server-to-client stream. A 402 is not
// paid: listening is not a tool call. One attempt, no reconnect loop.
func (p *mcpClient) listenSSE(sid string) {
	req, err := http.NewRequestWithContext(p.ctx, http.MethodGet, p.upstream, nil)
	if err != nil {
		return
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Mcp-Session-Id", sid)
	if p.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+p.bearer)
	}
	hc := p.c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}
	_ = writeSSE(p.writeLine, resp.Body)
}

func (p *mcpClient) writeUpstream(resp *http.Response) error {
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if ct == "text/event-stream" {
		return writeSSE(p.writeLine, resp.Body)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return nil
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, b); err != nil {
		return fmt.Errorf("upstream HTTP %d was not JSON", resp.StatusCode)
	}
	return p.writeLine(buf.Bytes())
}

func writeSSE(write func([]byte) error, r io.Reader) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		payload, ok := strings.CutPrefix(line, "data:")
		if !ok {
			continue
		}
		payload = strings.TrimSpace(payload)
		if payload == "" || payload == "[DONE]" || !json.Valid([]byte(payload)) {
			continue
		}
		if err := write([]byte(payload)); err != nil {
			return err
		}
	}
	return sc.Err()
}

func (p *mcpClient) writeLine(b []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, err := p.out.Write(b); err != nil {
		return err
	}
	_, err := p.out.Write([]byte("\n"))
	return err
}

func (p *mcpClient) writeRPCError(line []byte, err error) {
	msg := err.Error()
	if len(msg) > 300 {
		msg = msg[:300]
	}
	id := json.RawMessage("null")
	var req struct {
		ID json.RawMessage `json:"id"`
	}
	if json.Unmarshal(line, &req) == nil && len(bytes.TrimSpace(req.ID)) > 0 {
		id = req.ID
	}
	b, merr := json.Marshal(struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}{
		JSONRPC: "2.0",
		ID:      id,
		Error: struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		}{-32002, msg},
	})
	if merr != nil {
		return
	}
	_ = p.writeLine(b)
}

func protocolVersion(line []byte) string {
	var req struct {
		Method string `json:"method"`
		Params struct {
			ProtocolVersion string `json:"protocolVersion"`
		} `json:"params"`
	}
	if json.Unmarshal(line, &req) != nil || req.Method != "initialize" {
		return ""
	}
	if !safeHeader(req.Params.ProtocolVersion) {
		return ""
	}
	return req.Params.ProtocolVersion
}

func safeHeader(s string) bool {
	if len(s) < 1 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= ' ' || c >= 0x7f || c == ',' || c == ';' {
			return false
		}
	}
	return true
}
