package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func demoPost(t *testing.T, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	serveDemoMCP(rec, req)
	return rec
}

func TestDemoMCP(t *testing.T) {
	rec := demoPost(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`)
	if rec.Code != http.StatusOK || rec.Header().Get("Mcp-Session-Id") != demoSession {
		t.Fatalf("initialize: %d %q", rec.Code, rec.Header().Get("Mcp-Session-Id"))
	}
	if !strings.Contains(rec.Body.String(), `"protocolVersion":"2025-03-26"`) || !strings.Contains(rec.Body.String(), "spikes402-demo") {
		t.Fatalf("initialize body %s", rec.Body.String())
	}

	rec = demoPost(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if rec.Code != http.StatusAccepted || rec.Body.Len() != 0 {
		t.Fatalf("notification: %d %q", rec.Code, rec.Body.String())
	}

	rec = demoPost(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	var listed struct {
		Result struct {
			Tools []struct{ Name string } `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil || len(listed.Result.Tools) != 2 ||
		listed.Result.Tools[0].Name != "demo_echo" || listed.Result.Tools[1].Name != "demo_premium" {
		t.Fatalf("tools/list: %v %s", err, rec.Body.String())
	}

	rec = demoPost(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"demo_echo","arguments":{"text":"hi"}}}`)
	if !strings.Contains(rec.Body.String(), `"text":"hi"`) {
		t.Fatalf("echo: %s", rec.Body.String())
	}
	rec = demoPost(t, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"demo_echo"}}`)
	if !strings.Contains(rec.Body.String(), `"text":"echo"`) {
		t.Fatalf("echo default: %s", rec.Body.String())
	}
	rec = demoPost(t, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"demo_premium"}}`)
	if !strings.Contains(rec.Body.String(), `"text":"premium demo"`) {
		t.Fatalf("premium: %s", rec.Body.String())
	}
	long := strings.Repeat("a", 201)
	rec = demoPost(t, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"demo_echo","arguments":{"text":"`+long+`"}}}`)
	if !strings.Contains(rec.Body.String(), "longer than 200") {
		t.Fatalf("long text: %s", rec.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	rec = httptest.NewRecorder()
	serveDemoMCP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET %d", rec.Code)
	}
	rec = demoPost(t, `{"jsonrpc":"2.0","id":7,"method":"ping"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"result":{}`) {
		t.Fatalf("ping: %d %s", rec.Code, rec.Body.String())
	}
}
