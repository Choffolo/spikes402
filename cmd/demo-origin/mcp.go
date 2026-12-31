package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
)

// demoMCP is a tiny read-only Streamable HTTP endpoint. It has no
// network calls and no secrets. spikes402.dev can put it behind
// mcp_routes so a tools/call is a paid (or worked) demo, and listing
// tools stays free.
//
// demo_echo is the ordinary tool. demo_premium is the one an operator
// prices higher with tool_prices.

const demoSession = "demo"

func serveDemoMCP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Mcp-Session-Id", demoSession)
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20+1))
	if err != nil || len(body) > 1<<20 {
		http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
		return
	}
	body = bytes.TrimSpace(body)
	if len(body) == 0 || body[0] != '{' {
		writeRPC(w, nil, nil, &rpcError{-32600, "expected one JSON-RPC object"})
		return
	}
	var req struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
	}
	if json.Unmarshal(body, &req) != nil || req.Method == "" {
		writeRPC(w, nil, nil, &rpcError{-32700, "parse error"})
		return
	}
	// A notification has no id. Nothing is sent back.
	if len(bytes.TrimSpace(req.ID)) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		ver := "2025-03-26"
		switch p.ProtocolVersion {
		case "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05":
			ver = p.ProtocolVersion
		}
		writeRPC(w, req.ID, map[string]any{
			"protocolVersion": ver,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "spikes402-demo", "version": "dev"},
		}, nil)
	case "ping":
		writeRPC(w, req.ID, map[string]any{}, nil)
	case "tools/list":
		writeRPC(w, req.ID, map[string]any{"tools": demoTools()}, nil)
	case "tools/call":
		result, rpcErr := demoCall(req.Params)
		writeRPC(w, req.ID, result, rpcErr)
	default:
		writeRPC(w, req.ID, nil, &rpcError{-32601, "method not found"})
	}
}

func demoTools() []map[string]any {
	schema := map[string]any{"type": "object", "properties": map[string]any{
		"text": map[string]any{"type": "string", "maxLength": 200},
	}}
	return []map[string]any{
		{"name": "demo_echo", "description": "Returns the text you pass, or \"echo\".", "inputSchema": schema},
		{"name": "demo_premium", "description": "Returns a fixed line. Price this higher than demo_echo.", "inputSchema": map[string]any{"type": "object"}},
	}
}

func demoCall(params json.RawMessage) (any, *rpcError) {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if len(params) > 0 && json.Unmarshal(params, &p) != nil {
		return nil, &rpcError{-32602, "bad params"}
	}
	var text string
	switch p.Name {
	case "demo_echo":
		text = "echo"
		if len(p.Arguments) > 0 {
			var args struct {
				Text string `json:"text"`
			}
			if json.Unmarshal(p.Arguments, &args) != nil {
				return nil, &rpcError{-32602, "bad arguments"}
			}
			if len(args.Text) > 200 {
				return nil, &rpcError{-32602, "text is longer than 200 bytes"}
			}
			if args.Text != "" {
				text = args.Text
			}
		}
	case "demo_premium":
		text = "premium demo"
	default:
		return nil, &rpcError{-32602, "unknown tool"}
	}
	// The text is JSON-escaped below. It is not passed to a shell or to
	// the network.
	return map[string]any{
		"content": []map[string]string{{"type": "text", "text": text}},
		"isError": false,
	}, nil
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func writeRPC(w http.ResponseWriter, id json.RawMessage, result any, err *rpcError) {
	if id == nil {
		id = json.RawMessage("null")
	}
	w.Header().Set("Content-Type", "application/json")
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	body := struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  any             `json:"result,omitempty"`
		Error   *rpcError       `json:"error,omitempty"`
	}{JSONRPC: "2.0", ID: id, Result: result, Error: err}
	if enc.Encode(body) != nil {
		http.Error(w, "encode", http.StatusInternalServerError)
		return
	}
	// Drop the trailing newline Encode adds so a stdio proxy can compact it.
	_, _ = w.Write(bytes.TrimRight(buf.Bytes(), "\n"))
}
