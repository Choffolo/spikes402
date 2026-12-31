package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Choffolo/spikes402/internal/persist"
)

// MCP routes are Streamable HTTP (JSON-RPC) endpoints. One gated call
// costs one payment or one proof-of-work, bound to that call, so a token
// bought for a cheap tool cannot unlock an expensive one. Discovery
// methods stay free only for a JSON-RPC object whose keys are exactly
// the usual lowercase members, each once. A body a case-insensitive
// parser could read differently is never free. Free calls still count
// against the per-client rate limit; they never create an invoice.
//
// Web, login and SSH tokens are unchanged. Only requests on an MCP route
// use the resource string below.

const (
	// MCPAuthHeader carries a Spikes402 proof when Authorization is already
	// an OAuth bearer token for the upstream MCP server. The bearer is
	// forwarded untouched; this header is stripped before the origin.
	MCPAuthHeader = "Spikes402-Authorization"

	maxMCPRoutes    = 20
	maxMCPMethods   = 32
	maxMCPTools     = 100
	maxMCPNameBytes = 128
	defaultMCPBody  = 64 << 10 // 65536
	maxMCPBody      = 1 << 20
	maxMCPToolPrice = 1_000_000

	// mcpBatchMethod is the resource label for a JSON-RPC batch. Batches
	// are never free and are not priced by looking inside them.
	mcpBatchMethod = "batch"
)

// defaultMCPFreeMethods are JSON-RPC methods that do not run a tool.
// notifications/* matches any method under that prefix. tools/call is
// not here: it is gated, at tool_prices or price_sats.
var defaultMCPFreeMethods = []string{
	"initialize",
	"notifications/*",
	"ping",
	"tools/list",
	"resources/list",
	"resources/templates/list",
	"prompts/list",
}

// MCPRoute is one Streamable HTTP endpoint. Path is exact, like a login
// route. FreeMethods replaces the default list when set (an empty list
// gates every call). ToolPrices prices tools/call by params.name. A case
// or surrounding-whitespace variant of a configured name costs that
// tool's price, not price_sats; other unlisted tools use price_sats.
// MaxBodyBytes is how much of a POST body is inspected (default 65536);
// a larger body is still forwarded whole, and is gated at the ceiling
// price.
type MCPRoute struct {
	Path         string         `json:"path"`
	FreeMethods  []string       `json:"free_methods,omitempty"`
	ToolPrices   map[string]int `json:"tool_prices,omitempty"`
	MaxBodyBytes int            `json:"max_body_bytes,omitempty"`
}

type mcpKind int

const (
	mcpSingle mcpKind = iota
	mcpBatch
	mcpOpaque
	mcpKindPlumbing // GET/HEAD/OPTIONS/DELETE with no body: session listen or close
)

// mcpCall is what a strict peek of one request could prove.
type mcpCall struct {
	kind   mcpKind
	method string
	tool   string
	named  bool // params.name was present once and was a string
	free   bool
}

type mcpCtxKey int

const (
	mcpCtxResource mcpCtxKey = iota + 1
	mcpCtxJSON
)

// CheckMCPRoutes validates routes, fills defaults, and rejects a path
// that overlaps another MCP route, a login route, or an ssh_gate path
// (those live under ReservedPrefix). logins may be nil.
func CheckMCPRoutes(routes []MCPRoute, logins []LoginRoute) error {
	if len(routes) > maxMCPRoutes {
		return errors.New(`"mcp_routes" can list at most 20 routes`)
	}
	for i := range routes {
		r := &routes[i]
		if !mcpPathOK(r.Path) {
			return fmt.Errorf("mcp_routes[%d].path %q must be an exact canonical path outside %s (login routes and ssh_gate)", i, r.Path, ReservedPrefix)
		}
		for j := range logins {
			if pathsOverlap(r.Path, logins[j].Path) {
				return fmt.Errorf("mcp_routes[%d].path %q overlaps login route %q", i, r.Path, logins[j].Path)
			}
		}
		for j := 0; j < i; j++ {
			if pathsOverlap(r.Path, routes[j].Path) {
				return fmt.Errorf("mcp_routes[%d].path %q overlaps mcp_routes[%d].path %q", i, r.Path, j, routes[j].Path)
			}
		}
		if r.FreeMethods == nil {
			r.FreeMethods = append([]string(nil), defaultMCPFreeMethods...)
		}
		if len(r.FreeMethods) > maxMCPMethods {
			return fmt.Errorf("mcp_routes[%d].free_methods can list at most %d entries", i, maxMCPMethods)
		}
		for j, m := range r.FreeMethods {
			if !validFreeMethod(m) {
				return fmt.Errorf("mcp_routes[%d].free_methods[%d] %q is not a method or a method/* prefix", i, j, m)
			}
		}
		if len(r.ToolPrices) > maxMCPTools {
			return fmt.Errorf("mcp_routes[%d].tool_prices can list at most %d tools", i, maxMCPTools)
		}
		for name, price := range r.ToolPrices {
			if !validConfigName(name) {
				return fmt.Errorf("mcp_routes[%d].tool_prices key %q is not a tool name", i, name)
			}
			if price < 1 || price > maxMCPToolPrice {
				return fmt.Errorf("mcp_routes[%d].tool_prices[%q] must be between 1 and %d", i, name, maxMCPToolPrice)
			}
		}
		if r.MaxBodyBytes == 0 {
			r.MaxBodyBytes = defaultMCPBody
		}
		if r.MaxBodyBytes < 1 || r.MaxBodyBytes > maxMCPBody {
			return fmt.Errorf("mcp_routes[%d].max_body_bytes must be between 1 and %d", i, maxMCPBody)
		}
	}
	return nil
}

func mcpPathOK(p string) bool {
	if !strings.HasPrefix(p, "/") || p == "/" || p == "/.spikes402" || strings.HasPrefix(p, ReservedPrefix) || strings.ContainsAny(p, "*?#[]\\") {
		return false
	}
	if checkPath(&url.URL{Path: p}, nil, nil) != "" {
		return false
	}
	// The stored path is the resource string. It has to already be the
	// form matchKey produces, or /MCP and /mcp would be two prices.
	return matchKey(p, false) == p
}

func pathsOverlap(a, b string) bool {
	ka, kb := matchKey(a, false), matchKey(b, false)
	if ka == "" || kb == "" {
		return false
	}
	return ka == kb || strings.HasPrefix(ka, kb+"/") || strings.HasPrefix(ka, kb+".") ||
		strings.HasPrefix(kb, ka+"/") || strings.HasPrefix(kb, ka+".")
}

func validFreeMethod(p string) bool {
	if strings.HasSuffix(p, "/*") {
		return validConfigName(strings.TrimSuffix(p, "/*"))
	}
	if strings.Contains(p, "*") {
		return false
	}
	return validConfigName(p)
}

func validConfigName(s string) bool {
	if s == "" || len(s) > maxMCPNameBytes {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '_' || c == '-' || c == '.' || c == '/':
		default:
			return false
		}
	}
	return true
}

// safeMCPText is a request method or tool name we will put in a resource
// string: short, one line, no controls.
func safeMCPText(s string) bool {
	if s == "" || len(s) > maxMCPNameBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

func (route *MCPRoute) allows(method string) bool {
	if !safeMCPText(method) {
		return false
	}
	list := route.FreeMethods
	if list == nil {
		list = defaultMCPFreeMethods
	}
	for _, p := range list {
		if strings.HasSuffix(p, "/*") {
			pre := strings.TrimSuffix(p, "*")
			if strings.HasPrefix(method, pre) && len(method) > len(pre) {
				return true
			}
			continue
		}
		if p == method {
			return true
		}
	}
	return false
}

// ceiling is the most one call on this route can cost: price_sats or the
// highest tool price. Batches and bodies we cannot read are charged this,
// so a hidden expensive tool cannot ride a cheap price.
func (route *MCPRoute) ceiling(base int64) int64 {
	m := base
	for _, p := range route.ToolPrices {
		if int64(p) > m {
			m = int64(p)
		}
	}
	if m < 1 {
		m = 1
	}
	return m
}

// lookupTool matches name to a configured tool.
//
// A byte-identical key keeps that tool's price and spelling. Any other
// name that matches after trimming surrounding whitespace, or that
// matches case-insensitively, uses the configured key and its price, so
// it cannot fall back to the base price. When several configured names
// fold together, the highest price wins and the binding uses that key
// (the lexicographically smaller key when the prices are equal).
func (route *MCPRoute) lookupTool(name string) (canon string, price int64, ok bool) {
	if route == nil {
		return name, 0, false
	}
	if p, hit := route.ToolPrices[name]; hit {
		return name, int64(p), true
	}
	folded := strings.TrimSpace(name)
	bestKey := ""
	var bestPrice int64
	for k, p := range route.ToolPrices {
		if !strings.EqualFold(k, folded) {
			continue
		}
		kp := int64(p)
		if bestKey == "" || kp > bestPrice || (kp == bestPrice && k < bestKey) {
			bestKey = k
			bestPrice = kp
		}
	}
	if bestKey == "" {
		return name, 0, false
	}
	return bestKey, bestPrice, true
}

// charge is the price of one inspected call. base is the live price_sats.
// The returned call is what the token is bound to: a variant of a priced
// tool has been rewritten to that tool's configured name.
func (route *MCPRoute) charge(call mcpCall, base int64) (mcpCall, int64) {
	if base < 1 {
		base = 1
	}
	ceil := route.ceiling(base)
	if call.kind != mcpSingle {
		return call, ceil
	}
	if call.method != "tools/call" {
		// A case or surrounding-whitespace variant is not priced as
		// tools/call. It is opaque, at the ceiling.
		if strings.EqualFold(strings.TrimSpace(call.method), "tools/call") {
			return mcpCall{kind: mcpOpaque}, ceil
		}
		return call, base
	}
	if call.named {
		if canon, p, ok := route.lookupTool(call.tool); ok {
			call.tool = canon
			return call, p
		}
	}
	if !call.named || !safeMCPText(call.tool) {
		return call, ceil
	}
	return call, base
}

// mcpResource is the token binding: "POST /mcp | tools/call | name".
// The configured path is used, not the request spelling, so /MCP and
// /mcp share one token. For a variant of a priced tool, call.tool is
// already that tool's configured name, so the token cannot be redeemed
// as a different tool. The query string is not part of the binding.
func mcpResource(route *MCPRoute, httpMethod string, call mcpCall) string {
	httpMethod = strings.ToUpper(httpMethod)
	if httpMethod == "" {
		httpMethod = http.MethodPost
	}
	rpc, tool := "", ""
	switch call.kind {
	case mcpSingle:
		rpc, tool = call.method, call.tool
	case mcpBatch:
		rpc = mcpBatchMethod
	}
	return httpMethod + " " + route.Path + " | " + rpc + " | " + tool
}

func (g *Gate) mcpRoute(p string) *MCPRoute {
	key := matchKey(p, false)
	routes := g.mcpRoutes()
	for i := range routes {
		if matchKey(routes[i].Path, false) == key {
			return &routes[i]
		}
	}
	return nil
}

// nearMCPRoutes matches the login rule: the path itself, a format suffix
// (/mcp.json) or anything below it (/mcp/x).
func (g *Gate) nearMCPRoutes(p string) []*MCPRoute {
	key := matchKey(p, false)
	routes := g.mcpRoutes()
	var near []*MCPRoute
	for i := range routes {
		rk := matchKey(routes[i].Path, false)
		if key == rk || strings.HasPrefix(key, rk+".") || strings.HasPrefix(key, rk+"/") {
			near = append(near, &routes[i])
		}
	}
	return near
}

// mcpSnap is the MCP routes new requests read. It is never mutated
// after it is published.
type mcpSnap struct {
	routes []MCPRoute
}

func (g *Gate) mcpRoutes() []MCPRoute {
	if s := g.mcp.Load(); s != nil {
		return s.routes
	}
	return nil
}

// cloneStrings copies s. Nil stays nil (built-in free methods); an
// empty slice stays empty (every JSON-RPC method gated).
func cloneStrings(s []string) []string {
	if s == nil {
		return nil
	}
	return append([]string{}, s...)
}

func cloneMCPRoutes(in []MCPRoute) []MCPRoute {
	if len(in) == 0 {
		return nil
	}
	out := make([]MCPRoute, len(in))
	for i := range in {
		out[i] = in[i]
		out[i].FreeMethods = cloneStrings(in[i].FreeMethods)
		if in[i].ToolPrices != nil {
			out[i].ToolPrices = maps.Clone(in[i].ToolPrices)
		}
	}
	return out
}

// ApplyMCP sets the live MCP routes from the wall's configured routes
// plus one signed overlay. A gate with no MCP routes does nothing.
//
// The overlay is not stacked on the previous one. free == nil or true
// keeps each route's configured free methods (the built-in defaults when
// the route listed none). false gates every JSON-RPC method; session
// listen and close stay free. prices == nil keeps each route's configured
// tool prices. Any other map replaces tool_prices on every route, and an
// empty map clears them so each call costs the site price.
//
// Each price must be between 1 and the maximum CheckMCPRoutes allows,
// and each name must be a tool name. A bad map changes nothing.
func (g *Gate) ApplyMCP(free *bool, prices map[string]int) error {
	if len(g.mcpBase) == 0 {
		return nil
	}
	if prices != nil {
		if err := checkMCPToolPrices(prices); err != nil {
			return err
		}
	}
	g.mcpMu.Lock()
	defer g.mcpMu.Unlock()
	next := cloneMCPRoutes(g.mcpBase)
	if free != nil && !*free {
		for i := range next {
			// Empty, not nil: a nil list means the built-in defaults.
			next[i].FreeMethods = []string{}
		}
	}
	if prices != nil {
		for i := range next {
			next[i].ToolPrices = maps.Clone(prices)
		}
	}
	g.mcp.Store(&mcpSnap{routes: next})
	return nil
}

func checkMCPToolPrices(prices map[string]int) error {
	if len(prices) > maxMCPTools {
		return fmt.Errorf("mcp tool_prices can list at most %d tools", maxMCPTools)
	}
	for name, price := range prices {
		if !validConfigName(name) {
			return fmt.Errorf("mcp tool_prices key %q is not a tool name", name)
		}
		if price < 1 || price > maxMCPToolPrice {
			return fmt.Errorf("mcp tool_prices[%q] must be between 1 and %d", name, maxMCPToolPrice)
		}
	}
	return nil
}

func mcpJSONChallenge(r *http.Request) bool {
	v, _ := r.Context().Value(mcpCtxJSON).(bool)
	return v
}

// serveMCP guards one request on an MCP route.
func (g *Gate) serveMCP(w http.ResponseWriter, r *http.Request, route *MCPRoute, set *Settings, session string) {
	w = noStore(w)
	// The server's WriteTimeout would otherwise cut a long-lived SSE
	// stream (default 300s). Clearing the deadline is per response.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})

	class := g.classify(r)
	w.Header().Set(ClassHeader, class.String())
	pol := g.policyFor(set, class)
	if pol.Action == ActionBlock {
		g.observe(r, class, OutcomeBlocked, 0)
		writeMCPError(w, http.StatusForbidden, "forbidden")
		return
	}
	if pol.Action == ActionFree {
		g.observe(r, class, OutcomeFree, 0)
		stripMCPProof(r)
		g.opt.Next.ServeHTTP(w, r)
		return
	}

	call, err := inspectMCP(r, route)
	if err != nil {
		writeMCPError(w, http.StatusBadRequest, "unreadable body")
		return
	}
	if call.free {
		// Free discovery still spends the per-client budget, and never
		// asks the Lightning node for an invoice.
		if ok, wait := g.limiter.allow(g.client(r), g.clientCoarse(r), g.now()); !ok {
			g.observe(r, class, OutcomeRateLimited, 0)
			writeMCPRetry(w, http.StatusTooManyRequests, "too many requests", wait)
			return
		}
		stripMCPProof(r)
		g.opt.Next.ServeHTTP(w, r)
		return
	}

	call, price := route.charge(call, set.PriceSats)
	price = pol.price(price)
	ctx := context.WithValue(r.Context(), mcpCtxResource, mcpResource(route, r.Method, call))
	ctx = context.WithValue(ctx, mcpCtxJSON, true)
	r = r.WithContext(ctx)

	proof := mcpCredential(r)
	if session == "" {
		session = newSession(w, g.scheme(r) == "https")
	}
	key := g.pendingKey(r, price, pol.Action, session, set.Paused)

	var problem string
	if proof != "" {
		c, err := g.redeem(r, proof, price)
		if err == nil {
			outcome := OutcomePaid
			sats := c.PriceSats
			scheme, _, _ := strings.Cut(proof, " ")
			if strings.EqualFold(scheme, "PoW") {
				outcome = OutcomePoW
				sats = 0
			}
			g.observe(r, class, outcome, sats)
			g.pending.drop(c.ID)
			stripMCPProof(r)
			g.deliver(w, r, c.ID, c.PaymentHash, scheme)
			return
		}
		var busy *busyError
		if errors.As(err, &busy) {
			if busy.status == http.StatusTooManyRequests {
				g.observe(r, class, OutcomeRateLimited, 0)
			} else {
				g.observe(r, class, OutcomeBusy, 0)
			}
			writeMCPRetry(w, busy.status, busy.msg, busy.wait)
			return
		}
		if errors.Is(err, persist.ErrSharedUnreachable) {
			g.observe(r, class, OutcomeBusy, 0)
			w.Header().Set("Retry-After", "15")
			writeMCPError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		problem = err.Error()
	}
	g.challenge(w, r, set, class, problem, key, price, pol.Action == ActionPoWOnly)
}

// inspectMCP classifies the request and leaves the body readable in full.
// A non-nil error means the body could not be read; the caller does not
// forward it and does not create an invoice.
func inspectMCP(r *http.Request, route *MCPRoute) (mcpCall, error) {
	if mcpPlumbing(r) {
		return mcpCall{kind: mcpKindPlumbing, free: true}, nil
	}
	// Anything we cannot prove is a single free method is gated. An
	// encoded or non-JSON body is not read: it is already intact.
	if !mcpPostJSON(r) {
		return mcpCall{kind: mcpOpaque}, nil
	}
	max := route.MaxBodyBytes
	if max <= 0 {
		max = defaultMCPBody
	}
	if r.ContentLength > int64(max) {
		return mcpCall{kind: mcpOpaque}, nil
	}
	buf, oversized, err := peekBody(r, max)
	if err != nil {
		return mcpCall{}, err
	}
	if oversized {
		return mcpCall{kind: mcpOpaque}, nil
	}
	call := parseMCP(buf)
	if call.kind == mcpSingle && route.allows(call.method) {
		call.free = true
	}
	return call, nil
}

// mcpPlumbing is a session listen (GET) or close (DELETE), or a
// header-only HEAD/OPTIONS. A body or a method-override header is not
// plumbing: some frameworks would treat it as the real call.
func mcpPlumbing(r *http.Request) bool {
	switch strings.ToUpper(r.Method) {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodDelete:
	default:
		return false
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		return false
	}
	for _, h := range methodOverrideHeaders {
		if len(r.Header.Values(h)) > 0 {
			return false
		}
	}
	return identityEncoding(r)
}

// mcpPostJSON reports whether this POST is a single JSON document we can
// try to read. Method override, a non-identity encoding, or a content
// type other than application/json (optionally charset=utf-8) is not.
func mcpPostJSON(r *http.Request) bool {
	if strings.ToUpper(r.Method) != http.MethodPost || !identityEncoding(r) {
		return false
	}
	for _, h := range methodOverrideHeaders {
		if len(r.Header.Values(h)) > 0 {
			return false
		}
	}
	cts := r.Header.Values("Content-Type")
	if len(cts) != 1 {
		return false
	}
	mt, params, err := mime.ParseMediaType(cts[0])
	if err != nil || !strings.EqualFold(mt, "application/json") {
		return false
	}
	if cs, ok := params["charset"]; ok && !strings.EqualFold(cs, "utf-8") {
		return false
	}
	return true
}

func identityEncoding(r *http.Request) bool {
	for _, ce := range r.Header.Values("Content-Encoding") {
		for _, p := range strings.Split(ce, ",") {
			p = strings.TrimSpace(p)
			if p != "" && !strings.EqualFold(p, "identity") {
				return false
			}
		}
	}
	return true
}

// bodyRestore yields the peeked prefix and then the unread rest, and
// closes the original body. The forwarded request is never a prefix of
// what the client sent.
type bodyRestore struct {
	io.Reader
	io.Closer
}

// peekBody reads at most max+1 bytes and puts the whole body back.
// oversized means the body is longer than max; buf is then unused.
func peekBody(r *http.Request, max int) (buf []byte, oversized bool, err error) {
	orig := r.Body
	if orig == nil {
		orig = http.NoBody
	}
	buf, err = io.ReadAll(io.LimitReader(orig, int64(max)+1))
	r.Body = bodyRestore{Reader: io.MultiReader(bytes.NewReader(buf), orig), Closer: orig}
	if err != nil {
		return nil, false, err
	}
	if len(buf) > max {
		return nil, true, nil
	}
	return buf, false, nil
}

// parseMCP reads one JSON-RPC message with a streaming decoder, so a
// repeated key is visible. Decoding into a map or a struct would drop it.
//
// A top-level array is a batch even when the rest is garbage. Batches
// are never free; charge prices them at the route ceiling.
//
// An object is one call only when every top-level key is exactly
// jsonrpc, id, method, or params, each at most once, and method is a
// non-empty string. A different case (Method), a repeated key, or any
// other key is opaque. Inside params, a key that folds to name or
// arguments may occur once; a second one, in any case, is opaque.
// Opaque uses the same ceiling price as a batch, with an empty method
// and tool in the token binding, and it is never a free method. The
// answer is the normal 402. HTTP 400 is only for a body that could not
// be read. No trailing bytes are accepted.
func parseMCP(body []byte) mcpCall {
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return mcpCall{kind: mcpOpaque}
	}
	if body[0] == '[' {
		return mcpCall{kind: mcpBatch}
	}
	if body[0] != '{' {
		return mcpCall{kind: mcpOpaque}
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return mcpCall{kind: mcpOpaque}
	}
	var method string
	var params json.RawMessage
	var hasParams bool
	var seenJSONRPC, seenID, seenMethod, seenParams bool
	for dec.More() {
		kt, err := dec.Token()
		key, ok := kt.(string)
		if err != nil || !ok {
			return mcpCall{kind: mcpOpaque}
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return mcpCall{kind: mcpOpaque}
		}
		switch key {
		case "jsonrpc":
			if seenJSONRPC {
				return mcpCall{kind: mcpOpaque}
			}
			seenJSONRPC = true
		case "id":
			if seenID {
				return mcpCall{kind: mcpOpaque}
			}
			seenID = true
		case "method":
			if seenMethod {
				return mcpCall{kind: mcpOpaque}
			}
			seenMethod = true
			if json.Unmarshal(raw, &method) != nil || method == "" {
				return mcpCall{kind: mcpOpaque}
			}
		case "params":
			if seenParams {
				return mcpCall{kind: mcpOpaque}
			}
			seenParams = true
			// RawMessage is only valid until the next Decode.
			params = append(json.RawMessage(nil), raw...)
			hasParams = true
		default:
			// Not the exact lowercase key. A case variant such as Method,
			// or an extra member, must not be priced as the exact method
			// that may also be present.
			return mcpCall{kind: mcpOpaque}
		}
	}
	tok, err = dec.Token()
	if err != nil || tok != json.Delim('}') || !seenMethod {
		return mcpCall{kind: mcpOpaque}
	}
	var extra json.RawMessage
	if dec.Decode(&extra) != io.EOF {
		return mcpCall{kind: mcpOpaque}
	}
	call := mcpCall{kind: mcpSingle, method: method}
	if !hasParams {
		return call
	}
	name, n, ok := toolName(params)
	if !ok || n > 1 {
		return mcpCall{kind: mcpOpaque}
	}
	call.tool = name
	call.named = n == 1
	return call
}

// toolName reads params.name from a JSON value. A non-object has no name
// and is well formed. n is how many exact "name" keys were seen. ok is
// false when the object is malformed, name is not a string, bytes follow
// it, or name or arguments occurs more than once under case-insensitive
// comparison. A single non-canonical spelling (Name, Arguments) is not
// that field: the caller then sees no tool name.
func toolName(raw json.RawMessage) (name string, n int, ok bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' {
		return "", 0, len(raw) > 0
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return "", 0, false
	}
	var nameKeys, argKeys int
	for dec.More() {
		kt, err := dec.Token()
		key, isStr := kt.(string)
		if err != nil || !isStr {
			return "", 0, false
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return "", 0, false
		}
		switch {
		case strings.EqualFold(key, "name"):
			nameKeys++
			if nameKeys > 1 {
				return "", nameKeys, false
			}
			if key != "name" {
				continue
			}
			n++
			if json.Unmarshal(v, &name) != nil {
				return "", n, false
			}
		case strings.EqualFold(key, "arguments"):
			argKeys++
			if argKeys > 1 {
				return "", n, false
			}
		}
	}
	tok, err = dec.Token()
	if err != nil || tok != json.Delim('}') {
		return "", 0, false
	}
	var extra json.RawMessage
	if dec.Decode(&extra) != io.EOF {
		return "", 0, false
	}
	if nameKeys > 1 || argKeys > 1 {
		return "", nameKeys, false
	}
	return name, n, true
}

// mcpProofScheme reports whether v is a Spikes402 credential rather than
// a header the upstream MCP server should see (an OAuth bearer).
func mcpProofScheme(v string) bool {
	scheme, _, _ := strings.Cut(strings.TrimSpace(v), " ")
	switch strings.ToUpper(scheme) {
	case "L402", "LSAT", "POW":
		return true
	default:
		return false
	}
}

// mcpCredential is the Spikes402 proof. A Bearer token stays in
// Authorization for the upstream server and the proof is then
// MCPAuthHeader. An L402 or PoW value in Authorization is the proof when
// that header is not carrying a bearer token; every such value is removed
// before the origin, including a second Authorization header.
func mcpCredential(r *http.Request) string {
	var proof string
	bearer := false
	for _, v := range r.Header.Values("Authorization") {
		if mcpProofScheme(v) {
			if proof == "" {
				proof = v
			}
			continue
		}
		scheme, _, _ := strings.Cut(strings.TrimSpace(v), " ")
		if strings.EqualFold(scheme, "BEARER") {
			bearer = true
		}
	}
	if proof != "" && !bearer {
		return proof
	}
	if custom := r.Header.Get(MCPAuthHeader); custom != "" {
		return custom
	}
	return proof
}

// stripMCPProof removes our credential before the origin sees the request.
// An Authorization bearer is left as the client sent it.
func stripMCPProof(r *http.Request) {
	r.Header.Del(MCPAuthHeader)
	r.Header.Del(RedeemHeader)
	var keep []string
	for _, v := range r.Header.Values("Authorization") {
		if !mcpProofScheme(v) {
			keep = append(keep, v)
		}
	}
	r.Header.Del("Authorization")
	for _, v := range keep {
		r.Header.Add("Authorization", v)
	}
}

func writeMCPError(w http.ResponseWriter, status int, msg string) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", protectedCacheControl)
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(map[string]string{"error": msg})
}

func writeMCPRetry(w http.ResponseWriter, status int, msg string, wait time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
	writeMCPError(w, status, msg)
}
