// Package gate is the heart of Spikes402: an http.Handler that sits in
// front of a website and asks for "pay or PoW" on protected paths.
package gate

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Choffolo/spikes402/internal/botid"
	"github.com/Choffolo/spikes402/internal/lightning"
	"github.com/Choffolo/spikes402/internal/persist"
	"github.com/Choffolo/spikes402/pow"
)

// Options configure a Gate.
type Options struct {
	PriceSats int64                            // default price of one request, in satoshis
	Protect   []string                         // path patterns that require payment
	Prices    []PriceRule                      // optional per-path prices; first match wins
	Paused    bool                             // slow mode: proof-of-work only, at PausedPoWDifficulty, for everyone
	PoW       func(priceSats int64) pow.Params // the puzzle for a price
	// PausedPoWDifficulty is the difficulty (leading zero bits) every puzzle
	// has at least while Paused, 0 to MaxDifficulty. 0 means
	// DefaultPausedPoWDifficulty. It is capped at the algorithm's maximum.
	// Settings.PausedPoWDifficulty changes it while the gate runs.
	PausedPoWDifficulty int
	// Autopilot is what the wall does on its own if the Drover link is lost.
	Autopilot    Autopilot
	ChallengeTTL time.Duration // how long a 402 challenge stays valid
	PassTTL      time.Duration // how long a post-unlock pass lasts; 0 means no pass; cap MaxPassTTL
	SecretKey    []byte        // signs tokens; keep it secret
	Lightning    lightning.Backend
	Next         http.Handler // where paid/free requests go (the origin)

	// Abuse protection for unpaid requests.
	ChallengesPerMinute  int          // 402 answers per client per minute
	MaxInvoicesPerMinute int          // invoices created per minute, all clients together
	MaxPendingInvoices   int          // open invoices at once; beyond this, PoW only
	ClientIPHeader       string       // header with the client IP set by a trusted proxy, or ""
	TrustedProxies       []*net.IPNet // ClientIPHeader is only believed from these addresses

	// CaseSensitive makes Protect patterns match letter case exactly. Off
	// by default, because many websites serve /Premium and /premium alike.
	CaseSensitive bool

	// Bot identification (optional). Classifier nil: everyone is "unknown".
	// Policies empty (the default): everyone pays the same.
	Classifier *botid.Classifier
	Policies   map[string]Policy
	Surge      SurgeConfig

	// Observer, if set, is told about every request to a protected path.
	// It is called synchronously and must be fast.
	Observer func(Event)

	// PublicStats, if set, records aggregate counters and serves
	// GET /.spikes402/stats. It is independent of the admin dashboard.
	PublicStats *PublicStats

	// PublicSiege, if set, records a delayed, anonymised per-second view
	// of the siege and serves GET /.spikes402/siege (page) and
	// /.spikes402/siege.json. The 402 page then links to it.
	PublicSiege *PublicSiege

	// Argon2MaxMemoryMiB is the most memory concurrent Argon2id checks may
	// use together. 0 means DefaultArgonMaxMemoryMiB (256). A single check
	// that needs more than this is refused (see config).
	Argon2MaxMemoryMiB int

	// Previews show a teaser of the protected page on the 402 page. The
	// first matching rule wins; no match (or mode "none") shows no teaser.
	Previews []PreviewRule

	// WallMode selects the 402 page layout. Empty is the default two-door
	// page (pay and puzzle side by side). WallModePowFirst starts the
	// puzzle automatically and offers Lightning as a fallback. Invoices
	// are still created when the page is served.
	WallMode string

	// SpentStore, if set, records spent tokens on disk. SpentRecords is
	// the already-loaded contents (so New does not fail on a bad store).
	SpentStore   SpentStore
	SpentRecords []persist.SpentRecord

	// LoginRoutes are login endpoints where every attempt costs an
	// Argon2id proof-of-work that grows with each failure (see login.go).
	// They are checked before Protect, ignore Paused and bot policies,
	// and fail closed. Validate them with CheckLoginRoutes.
	LoginRoutes []LoginRoute
	// LoginState holds the failure counters; nil starts empty.
	LoginState *LoginState
	// LoginSurge are the site-wide failed logins per minute that add one
	// and two levels for everyone. Zero means DefaultLoginSurge.
	LoginSurge [2]int
	// LoginHosts are this site's host names (public_hosts) and
	// LoginOriginHost the origin URL's host: a login redirect to one of
	// them is not a redirect to another host. The request's own Host is
	// never trusted for this.
	LoginHosts      []string
	LoginOriginHost string
	// LoginPrice lets a login attempt be paid for instead of worked for
	// (nil: no paying, unless a route sets its own price), within
	// LoginInvoiceLimits (0: the default for that limit).
	LoginPrice         *LoginPrice
	LoginInvoiceLimits LoginInvoiceLimits

	// SSHGate, if set, enables SSH gating (see ssh.go). Off by default.
	// Validate with CheckSSHGate. SSHState holds the failure counters
	// (nil starts empty). SSHAllow, if set, is called instead of exec'ing
	// the helper (for tests).
	SSHGate  *SSHGate
	SSHState *LoginState
	SSHAllow func(ip string, seconds int) error

	// MCPRoutes are Streamable HTTP MCP endpoints (see mcp.go). A listed
	// path is gated even when it is not in Protect. Validate with
	// CheckMCPRoutes. Empty means the feature is off.
	MCPRoutes []MCPRoute

	// PowDisabled turns proof-of-work off: Lightning is the only way
	// through. The zero value keeps pay-or-PoW, matching existing installs.
	PowDisabled bool
}

// PriceRule maps a path pattern (same syntax as Protect) to a price.
// Patterns are matched against the canonical path, like Protect.
type PriceRule struct {
	Pattern   string `json:"pattern"`
	PriceSats int64  `json:"price_sats"`
}

// ClassHeader is the response header that tells the client how it was
// classified, e.g. `verified; name="Googlebot"; method=ip-list`.
const ClassHeader = "Spikes402-Class"

// Gate is the pay-or-PoW http.Handler.
type Gate struct {
	opt        Options
	challenges atomic.Uint64 // 402 offers handed out, for the autopilot
	sign       signer
	spent      *spentSet
	limiter    *rateLimiter
	pending    *pendingOffers
	node       *nodeGuard
	now        func() time.Time // replaceable in tests
	live       atomic.Pointer[Settings]

	// mcpBase is the MCP routes from startup. ApplyMCP publishes a copy
	// that new requests read; the base is never mutated, so free
	// discovery can be restored after a signed config turns it off.
	mcpBase []MCPRoute
	mcpMu   sync.Mutex
	mcp     atomic.Pointer[mcpSnap]

	// argon limits memory used by concurrent Argon2id checks.
	argon *argonBudget

	preview *previewer // nil: no teasers

	invoices *invoiceCache // looks up whether a 402 invoice has been paid
	claimLim *rateLimiter  // polls of /.spikes402/claim, per client
	surge    *surger       // optional per-group demand / price multiplier

	login          *LoginState                // failure counters of login routes
	loginParams    func(level int) pow.Params // the puzzle for a level (smaller in tests)
	loginPre       int                        // sha256d pre-check bits (smaller in tests)
	loginLim       *rateLimiter               // login challenges and checks, per client
	loginPrefixLim *rateLimiter               // the same, per /24 or /48
	loginWideLim   *rateLimiter               // the same, per /16 or /40
	loginSlots     *prefixSlots               // Argon2id checks in progress per /24 or /48
	loginArgon     *argonBudget               // Argon2id memory for login and SSH checks
	loginHosts     []string                   // LoginHosts and LoginOriginHost
	loginPay       *loginInvoices             // open and recent login invoices
	loginBusyUntil atomic.Int64               // unix seconds: until then, new challenges get a harder pre-check

	ssh          *LoginState
	sshParams    func(level int) pow.Params
	sshPre       int
	sshLim       *rateLimiter
	sshPrefixLim *rateLimiter
	sshWideLim   *rateLimiter
	sshSlots     *prefixSlots
	sshPay       *loginInvoices
	sshBusyUntil atomic.Int64
	// localSSHHelper is the helper path from startup. A signed Drover
	// config cannot change it; SetSSHGate may turn the gate off or
	// change price and allow_seconds, but the binary stays this path.
	localSSHHelper string
	sshGateMu      sync.Mutex

	nodeLog  rateLog // why no invoice was offered
	classLog rateLog // bot classifications

	floorMu        sync.Mutex
	floorOn        bool
	floorClamps    uint64
	lastFloorClamp []string
}

// New returns a Gate. It panics on programmer errors; validate user
// input with the config package first.
func New(opt Options) *Gate {
	if len(opt.SecretKey) < 32 || opt.Lightning == nil || opt.Next == nil || opt.PriceSats < 1 ||
		opt.ChallengeTTL <= 0 || opt.PassTTL < 0 || opt.PassTTL > MaxPassTTL || opt.PoW == nil || opt.ChallengesPerMinute < 1 || opt.MaxPendingInvoices < 1 || opt.MaxInvoicesPerMinute < 1 {
		panic("gate: invalid options")
	}
	if opt.PausedPoWDifficulty < 0 || opt.PausedPoWDifficulty > pow.MaxDifficulty {
		panic("gate: invalid paused proof-of-work difficulty")
	}
	spent := newSpentSet()
	spent.store = opt.SpentStore
	spent.load(opt.SpentRecords)
	g := &Gate{
		opt:     opt,
		sign:    signer{opt.SecretKey},
		spent:   spent,
		limiter: newRateLimiter(opt.ChallengesPerMinute),
		pending: newPendingOffers(opt.MaxPendingInvoices),
		node:    newNodeGuard(opt.Lightning, opt.MaxInvoicesPerMinute),
		now:     time.Now,

		preview:  newPreviewer(opt),
		argon:    newArgonBudget(opt.Argon2MaxMemoryMiB),
		invoices: newInvoiceCache(opt.Lightning),
		claimLim: newRateLimiter(claimPerMinute),
		nodeLog:  rateLog{perMinute: 1},
		classLog: rateLog{perMinute: 60},
		surge:    newSurger(opt.Surge),
	}
	g.invoices.now = func() time.Time { return g.now() }
	if len(opt.LoginRoutes) > 0 {
		g.login = opt.LoginState
		if g.login == nil {
			g.login = NewLoginState()
		}
		if opt.LoginSurge != [2]int{} {
			if CheckLoginSurge(opt.LoginSurge) != nil {
				panic("gate: invalid LoginSurge")
			}
			g.login.mu.Lock()
			g.login.surge = opt.LoginSurge
			g.login.mu.Unlock()
		}
		g.loginLim = newRateLimiter(opt.ChallengesPerMinute)
		g.loginPrefixLim = newRateLimiter(loginPrefixFactor * opt.ChallengesPerMinute)
		g.loginWideLim = newRateLimiter(loginWideFactor * opt.ChallengesPerMinute)
		g.loginHosts = slices.DeleteFunc(append(slices.Clone(opt.LoginHosts), opt.LoginOriginHost), func(h string) bool { return h == "" })
		g.loginSlots = newPrefixSlots(loginPrefixSlots)
		lim, err := opt.LoginInvoiceLimits.WithDefaults()
		if err != nil || CheckLoginPrice(opt.LoginPrice) != nil {
			panic("gate: invalid LoginPrice or LoginInvoiceLimits")
		}
		g.loginPay = newLoginInvoices(lim)
		g.loginArgon = newArgonBudget(loginArgonMaxMiB)
		g.loginParams = loginPoW
		g.loginPre = LoginPreBits
	}
	if opt.SSHGate != nil {
		if CheckSSHGate(opt.SSHGate) != nil {
			panic("gate: invalid SSHGate")
		}
		g.localSSHHelper = opt.SSHGate.Helper
		g.ssh = opt.SSHState
		if g.ssh == nil {
			g.ssh = NewSSHState()
		}
		g.sshLim = newRateLimiter(opt.ChallengesPerMinute)
		g.sshPrefixLim = newRateLimiter(loginPrefixFactor * opt.ChallengesPerMinute)
		g.sshWideLim = newRateLimiter(loginWideFactor * opt.ChallengesPerMinute)
		g.sshSlots = newPrefixSlots(sshPrefixSlots)
		lim, err := opt.LoginInvoiceLimits.WithDefaults()
		if err != nil {
			panic("gate: invalid LoginInvoiceLimits")
		}
		g.sshPay = newLoginInvoices(lim)
		if g.loginArgon == nil {
			g.loginArgon = newArgonBudget(loginArgonMaxMiB)
		}
		g.sshParams = loginPoW
		g.sshPre = LoginPreBits
	}
	g.mcpBase = cloneMCPRoutes(opt.MCPRoutes)
	g.mcp.Store(&mcpSnap{routes: cloneMCPRoutes(g.mcpBase)})
	g.live.Store(&Settings{
		PriceSats: opt.PriceSats, Prices: append([]PriceRule(nil), opt.Prices...),
		Protect: append([]string(nil), opt.Protect...), Paused: opt.Paused,
		PoW: opt.PoW, Policies: opt.Policies, ChallengesPerMinute: opt.ChallengesPerMinute,
		Surge: cloneSurge(opt.Surge), PausedPoWDifficulty: opt.PausedPoWDifficulty,
		Autopilot: opt.Autopilot,
	})
	return g
}

// ServeHTTP implements http.Handler.
func (g *Gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if len(r.URL.RequestURI()) > MaxURIBytes {
		http.Error(w, "URI too long", http.StatusRequestURITooLong)
		return
	}
	if strings.HasPrefix(r.URL.Path, ReservedPrefix) {
		g.serveReserved(w, r)
		return
	}
	passes := takePassCookies(r) // read before session() removes them
	session := g.session(r)      // our cookies: not the origin's business
	set := g.live.Load()         // one consistent snapshot for this request
	// Refuse paths like "/free/../paid" or "/free%2f..%2fpaid": the origin
	// could normalise them into a protected path we did not recognise.
	if why := checkPath(r.URL, func(p string) bool { return g.protected(p, set) || g.priced(p, set) }, func(p string) bool {
		return len(g.nearLoginRoutes(p)) > 0 || len(g.nearMCPRoutes(p)) > 0
	}); why != "" {
		http.Error(w, "bad path: "+why, http.StatusBadRequest)
		return
	}
	if near := g.nearLoginRoutes(r.URL.Path); len(near) > 0 {
		if route := g.loginRoute(r.Method, r.URL.Path); route != nil {
			g.serveLogin(w, r, route, passes)
			return
		}
		if !loginPathPassThrough(r, near) {
			http.Error(noStore(w), "not allowed on a login route", http.StatusMethodNotAllowed)
			return
		}
	}
	if near := g.nearMCPRoutes(r.URL.Path); len(near) > 0 {
		if route := g.mcpRoute(r.URL.Path); route != nil {
			g.serveMCP(w, r, route, set, session)
			return
		}
		http.Error(noStore(w), "not allowed on an MCP route", http.StatusMethodNotAllowed)
		return
	}
	if !g.protected(r.URL.Path, set) {
		g.opt.Next.ServeHTTP(w, r)
		return
	}
	// A shared cache or CDN must not store a 402, a paid page, or a
	// protected answer served on a free policy.
	w = noStore(w)

	class := g.classify(r)
	w.Header().Set(ClassHeader, class.String())
	pol := g.policyFor(set, class)
	switch pol.Action {
	case ActionBlock:
		g.observe(r, class, OutcomeBlocked, 0)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	case ActionFree:
		g.observe(r, class, OutcomeFree, 0)
		r.Header.Del("Authorization")
		g.opt.Next.ServeHTTP(w, r)
		return
	}
	// A pass (see pass.go) is a payment already made for this very page.
	if resHash := hashResource(resource(r)); r.Header.Get("Authorization") == "" && g.validPass(passes[passName(resHash)], resHash) {
		g.opt.Next.ServeHTTP(w, r)
		return
	}
	price := pol.price(g.offerPrice(r.URL.Path, set))
	if session == "" {
		session = newSession(w, g.scheme(r) == "https")
	}
	key := g.pendingKey(r, price, pol.Action, session, set.Paused)

	var problem string
	if auth := r.Header.Get("Authorization"); auth != "" {
		c, err := g.redeem(r, auth, price)
		if err == nil {
			outcome := OutcomePaid
			sats := c.PriceSats
			scheme, _, _ := strings.Cut(auth, " ")
			if strings.EqualFold(scheme, "PoW") {
				outcome = OutcomePoW
				sats = 0
			}
			g.observe(r, class, outcome, sats)
			g.pending.drop(c.ID)
			r.Header.Del("Authorization") // our credential, not the origin's business
			redeem := r.Header.Get(RedeemHeader)
			r.Header.Del(RedeemHeader)
			if redeem == redeemCookie && r.Method == http.MethodGet {
				g.issuePass(w, r, c.ID, !strings.EqualFold(scheme, "PoW")) // the page navigates next; the origin is not called yet
				return
			}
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
			w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(busy.wait.Seconds()))))
			http.Error(w, busy.msg, busy.status)
			return
		}
		if errors.Is(err, persist.ErrSharedUnreachable) {
			// Fail closed. Do not issue a new invoice (no request loop).
			g.observe(r, class, OutcomeBusy, 0)
			w.Header().Set("Retry-After", "15")
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		problem = err.Error()
	}
	g.challenge(w, r, set, class, problem, key, price, pol.Action == ActionPoWOnly)
}

// DefaultPausedPoWDifficulty is the puzzle difficulty while paused when
// the operator sets none: 2^32 sha256d attempts, about 36 minutes on one
// reference CPU core (pow.ReferenceHashrate).
const DefaultPausedPoWDifficulty = 32

// PausedChallengeTTL is how long a puzzle issued while paused stays valid.
// The normal challenge lifetime is minutes; a slow-mode puzzle can take
// hours. An unsolved challenge costs the server nothing.
const PausedChallengeTTL = 24 * time.Hour

// pausedParams is the puzzle while paused: the normal one, made at least
// the paused difficulty bits hard (capped at the algorithm's maximum). It
// never makes a puzzle easier.
func pausedParams(set *Settings, p pow.Params) pow.Params {
	bits := set.PausedPoWDifficulty
	if bits == 0 {
		bits = DefaultPausedPoWDifficulty
	}
	hi := pow.MaxDifficulty
	if p.Algorithm == pow.Argon2id {
		hi = pow.MaxArgonDifficulty
	}
	p.Difficulty = max(p.Difficulty, min(bits, hi))
	return p
}

// deliver sends a redeemed request to the origin. If the origin cannot answer
// (a transport error or a 5xx status) a GET or HEAD paid with Lightning gives
// the token back for a few more tries (see spentSet.release), but only when
// no response byte has yet been written to the client: a payer should not
// lose a payment to a hiccup of the site. Proof-of-work is consumed on the
// first try. A 3xx that only adds or removes a trailing slash also gives the
// credential back, so the client can follow it without paying twice. Other
// methods may have changed something at the origin, so they never get a
// second try.
func (g *Gate) deliver(w http.ResponseWriter, r *http.Request, id, hash, scheme string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		g.opt.Next.ServeHTTP(w, r)
		return
	}
	rec := &statusRecorder{ResponseWriter: w}
	g.opt.Next.ServeHTTP(rec, r)
	paid := !strings.EqualFold(scheme, "PoW")
	switch {
	case rec.slashRedirect(r):
		g.releaseCredential(scheme, id, hash, paid)
	case paid && rec.status >= 500 && !rec.wrote:
		g.releaseCredential(scheme, id, hash, paid)
	}
	rec.flushDelay()
}

func (g *Gate) releaseCredential(scheme, id, hash string, paid bool) {
	g.spent.release(spentKey(scheme, id), g.now())
	if paid && hash != "" {
		g.spent.release(payHashKey(hash), g.now())
	}
}

// protectedCacheControl is set on every final response for a protected path
// (not on 1xx informational responses).
const protectedCacheControl = "private, no-store"

// noStore wraps w so the response is sent with Cache-Control:
// private, no-store. Unprotected paths are not wrapped, so the origin
// can still be cached as it asks.
func noStore(w http.ResponseWriter) http.ResponseWriter {
	return &cacheControlWriter{ResponseWriter: w, value: protectedCacheControl}
}

type cacheControlWriter struct {
	http.ResponseWriter
	value string
	wrote bool
}

func (w *cacheControlWriter) WriteHeader(code int) {
	if code < 200 {
		// 1xx is not a final response; Cache-Control does not apply.
		w.ResponseWriter.WriteHeader(code)
		return
	}
	if !w.wrote {
		w.Header().Set("Cache-Control", w.value)
		w.wrote = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *cacheControlWriter) Write(p []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

// Unwrap lets http.ResponseController reach the real writer (flushing).
func (w *cacheControlWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// delay5xxBody is how much of a 5xx body deliver will hold so a Lightning
// refund can happen before any byte is written to the client. A larger
// body is streamed, and then the payment is not given back.
const delay5xxBody = 64 << 10

// statusRecorder remembers the status code the origin answered with, and
// whether any body byte has been written to the client. A 5xx is held
// until deliver decides whether to give a Lightning payment back.
type statusRecorder struct {
	http.ResponseWriter
	status   int
	wrote    bool // a body byte reached the client
	delay    bool
	flushed  bool
	buf      bytes.Buffer
	location string
}

func (s *statusRecorder) WriteHeader(code int) {
	if code < 200 {
		s.ResponseWriter.WriteHeader(code)
		return
	}
	if s.status == 0 {
		s.status = code
		s.location = s.Header().Get("Location")
		if code >= 500 {
			s.delay = true
			return
		}
	}
	if s.delay {
		return
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(p []byte) (int, error) {
	if s.status == 0 {
		s.WriteHeader(http.StatusOK)
	}
	if s.delay && !s.flushed {
		if s.buf.Len()+len(p) > delay5xxBody {
			s.flushDelay()
		} else {
			return s.buf.Write(p)
		}
	}
	n, err := s.ResponseWriter.Write(p)
	if n > 0 {
		s.wrote = true
	}
	return n, err
}

func (s *statusRecorder) flushDelay() {
	if !s.delay || s.flushed {
		return
	}
	s.flushed = true
	s.delay = false
	code := s.status
	if code == 0 {
		code = http.StatusOK
	}
	s.ResponseWriter.WriteHeader(code)
	if s.buf.Len() > 0 {
		n, _ := s.ResponseWriter.Write(s.buf.Bytes())
		if n > 0 {
			s.wrote = true
		}
		s.buf.Reset()
	}
}

func (s *statusRecorder) Flush() {
	s.flushDelay()
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
		return
	}
	if u, ok := s.ResponseWriter.(interface{ Unwrap() http.ResponseWriter }); ok {
		if f, ok := u.Unwrap().(http.Flusher); ok {
			f.Flush()
		}
	}
}

// slashRedirect reports a 3xx whose Location is the same path with only a
// trailing slash added or removed (same query, same host or a relative URL).
func (s *statusRecorder) slashRedirect(r *http.Request) bool {
	if s.status < 300 || s.status >= 400 || s.location == "" {
		return false
	}
	loc, err := url.Parse(s.location)
	if err != nil {
		return false
	}
	if loc.Host != "" && !strings.EqualFold(loc.Host, r.Host) {
		return false
	}
	if loc.RawQuery != r.URL.RawQuery {
		return false
	}
	from, to := r.URL.EscapedPath(), loc.EscapedPath()
	if to == "" {
		to = from
	}
	if from == to {
		return false
	}
	return slashlessPath(from) == slashlessPath(to)
}

func slashlessPath(p string) string {
	if len(p) > 1 {
		return strings.TrimSuffix(p, "/")
	}
	if p == "" {
		return "/"
	}
	return p
}

// Unwrap lets http.ResponseController reach the real writer (flushing).
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// classify identifies the client and logs anything noteworthy.
func (g *Gate) classify(r *http.Request) botid.Class {
	if g.opt.Classifier == nil {
		return botid.Class{Kind: botid.Unknown}
	}
	c := g.opt.Classifier.Classify(r, g.clientIP(r), g.scheme(r))
	if c.Kind != botid.Unknown || c.Note != "" {
		g.classLog.printf(g.now(), "spikes402: %s; client=%s; resource=%q; user-agent=%q",
			sanitize(c.String()), g.client(r), sanitize(resource(r)), sanitize(r.UserAgent()))
	}
	return c
}

// scheme is "https" if the client reached us over TLS: directly, or via a
// trusted proxy that says so in X-Forwarded-Proto.
func (g *Gate) scheme(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	if ip := remoteIP(r); ip != nil && isTrusted(ip, g.opt.TrustedProxies) {
		first, _, _ := strings.Cut(r.Header.Get("X-Forwarded-Proto"), ",")
		if strings.EqualFold(strings.TrimSpace(first), "https") {
			return "https"
		}
	}
	return "http"
}

// protected reports whether p matches one of the configured patterns.
// Patterns use path.Match syntax ("/a/*.html"); a pattern ending in "/**"
// matches everything below that prefix ("/premium/**").
func (g *Gate) protected(p string, set *Settings) bool {
	p = matchKey(p, g.opt.CaseSensitive)
	for _, pat := range set.Protect {
		if !g.opt.CaseSensitive {
			pat = strings.ToLower(pat)
		}
		if matchPattern(pat, p) {
			return true
		}
	}
	return false
}

// priced reports whether a price rule matches p.
func (g *Gate) priced(p string, set *Settings) bool {
	key := matchKey(p, g.opt.CaseSensitive)
	for _, r := range set.Prices {
		pat := r.Pattern
		if !g.opt.CaseSensitive {
			pat = strings.ToLower(pat)
		}
		if matchPattern(pat, key) {
			return true
		}
	}
	return false
}

// pathPrice is the sats price for a request path: the first matching
// rule in set.Prices, or set.PriceSats if none match. Matching uses the
// same canonical path as protected().
func (g *Gate) pathPrice(p string, set *Settings) int64 {
	key := matchKey(p, g.opt.CaseSensitive)
	for _, r := range set.Prices {
		pat := r.Pattern
		if !g.opt.CaseSensitive {
			pat = strings.ToLower(pat)
		}
		if matchPattern(pat, key) {
			return r.PriceSats
		}
	}
	return set.PriceSats
}

// resource is what a token is bound to (as a hash): the method and the
// full path with query string. A token for one page cannot unlock another.
// A trailing slash is ignored, so /premium and /premium/ are the same
// resource: origins commonly redirect one to the other. Other path
// differences still bind separately.
// The request Host is not part of the binding: a client can set Host to
// anything, so binding to it would let them mint or redeem a token for a
// host they chose. Use a configured public host if a site ever needs
// host-specific tokens.
//
// MCP routes set mcpCtxResource instead ("POST /mcp | tools/call | name")
// so a token for one tool cannot unlock another. Login and SSH tokens do
// not use this function.
func resource(r *http.Request) string {
	if s, ok := r.Context().Value(mcpCtxResource).(string); ok && s != "" {
		return s
	}
	return r.Method + " " + resourceTarget(r.URL)
}

// resourceTarget is RequestURI with a trailing slash stripped from the path
// (except for "/"). The query string is kept as sent.
func resourceTarget(u *url.URL) string {
	uri := u.RequestURI()
	path, query, hasQuery := strings.Cut(uri, "?")
	path = slashlessPath(path)
	if hasQuery {
		return path + "?" + query
	}
	return path
}

var (
	errExpired      = errors.New("token expired")
	errWrongTarget  = errors.New("token is for a different resource")
	errWrongPrice   = errors.New("token was issued for a lower price")
	errPausedPuzzle = errors.New("this puzzle was issued before slow mode; solve the new one")
	errBadProof     = errors.New("wrong preimage or proof-of-work solution")
	errReplay       = errors.New("token already used")
	errScheme       = errors.New("unsupported Authorization scheme (use L402 or PoW)")
	errPoWOff       = errors.New("proof-of-work is disabled")
)

// invoiceUnavailableWait is the Retry-After on a 503 when Lightning-only
// mode cannot issue an invoice. Limits themselves are unchanged.
const invoiceUnavailableWait = 15 * time.Second

var errInvoiceUnavailable = errors.New("lightning invoice unavailable")

// busyError asks the client to retry later instead of getting a new 402.
type busyError struct {
	status int
	wait   time.Duration
	msg    string
}

func (e *busyError) Error() string { return e.msg }

// redeem checks an "L402 <token>:<preimage>" or "PoW <token>:<nonce>"
// credential and marks the token as spent if it is valid. It returns the
// token ID.
//
// A token is redeemed once. The one exception protects payers: whoever
// paid the invoice can still use it once even if the puzzle of the same
// offer was already solved (or burned by a wrong Argon2id answer), so a
// paid invoice is never worthless. Work after payment is refused.
func (g *Gate) redeem(r *http.Request, auth string, price int64) (claims, error) {
	c, err := g.check(r, auth, price)
	if err != nil {
		return claims{}, err
	}
	scheme, _, _ := strings.Cut(auth, " ")
	if strings.EqualFold(scheme, "PoW") {
		if g.spent.has(spentKey("L402", c.ID)) {
			return claims{}, errReplay
		}
		// Checked last, so a bad attempt does not burn a good token.
		return c, g.spent.use(spentKey(scheme, c.ID), time.Unix(c.Expires, 0), g.now())
	}
	return c, g.spendPaid(c)
}

// spendPaid spends a paid token and its payment hash, for the token's
// lifetime: a node that handed out one payment hash twice must not let
// one preimage redeem two tokens. Both are given back together after an
// origin failure, if nothing was written to the client yet (see deliver).
func (g *Gate) spendPaid(c claims) error {
	now, exp := g.now(), time.Unix(c.Expires, 0)
	if g.spent.has(payHashKey(c.PaymentHash)) && !g.spent.has(spentKey("L402", c.ID)) {
		return errReplay // another token was paid with this hash
	}
	if err := g.spent.use(spentKey("L402", c.ID), exp, now); err != nil {
		return err
	}
	if err := g.spent.use(payHashKey(c.PaymentHash), exp, now); err != nil {
		return err
	}
	return nil
}

func payHashKey(hash string) string { return "pay-hash:" + hash }

// spentKey is the entry in the spent set for one way of redeeming a token.
func spentKey(scheme, id string) string {
	if strings.EqualFold(scheme, "PoW") {
		return "pow:" + id
	}
	return "pay:" + id
}

// check verifies a credential without spending it.
func (g *Gate) check(r *http.Request, auth string, price int64) (claims, error) {
	scheme, cred, _ := strings.Cut(auth, " ")
	token, proof, ok := strings.Cut(strings.TrimSpace(cred), ":")
	if !ok {
		return claims{}, errBadToken
	}
	c, err := g.sign.verify(token)
	if err != nil {
		return claims{}, err
	}
	if g.now().Unix() >= c.Expires {
		return claims{}, errExpired
	}
	if c.Resource != hashResource(resource(r)) {
		return claims{}, errWrongTarget
	}
	if c.Kind != "" { // a pass is not a token
		return claims{}, errBadToken
	}

	switch strings.ToUpper(scheme) {
	case "L402", "LSAT": // LSAT is the older name of L402
		preimage, err := hex.DecodeString(proof)
		want, err2 := hex.DecodeString(c.PaymentHash)
		if err != nil || err2 != nil || len(preimage) != 32 || len(want) != 32 {
			return claims{}, errBadProof
		}
		got := sha256.Sum256(preimage)
		if subtle.ConstantTimeCompare(got[:], want) != 1 {
			return claims{}, errBadProof
		}
	case "POW":
		if g.opt.PowDisabled {
			return claims{}, errPoWOff
		}
		// The work was priced when the token was issued; it must still cover
		// today's price. (A token without a price, from an older version, never does.)
		if c.PriceSats < price {
			return claims{}, errWrongPrice
		}
		nonce, err := strconv.ParseUint(proof, 10, 64)
		p := c.powParams()
		if err != nil || p.Validate() != nil {
			return claims{}, errBadProof
		}
		// While paused, a puzzle issued before the pause is too easy; it
		// is refused before any work is checked, and the client gets a new one.
		if set := g.live.Load(); set.Paused {
			if want := pausedParams(set, set.PoW(price)); want.Algorithm == p.Algorithm && p.Difficulty < want.Difficulty {
				return claims{}, errPausedPuzzle
			}
		}
		if p.Algorithm == pow.Argon2id {
			return c, g.checkArgon(r, p, token, nonce, c)
		}
		if !p.Check(token, nonce) {
			return claims{}, errBadProof
		}
	default:
		return claims{}, errScheme
	}
	return c, nil
}

// checkArgon verifies an Argon2id solution. A check costs the server tens
// of MiB and milliseconds, so it is only done for a genuine, unexpired,
// unused token of ours (checked above and here), counts against the
// client's rate limit, runs only if the memory budget has room, and a
// wrong answer burns the token: one check per token, ever.
func (g *Gate) checkArgon(r *http.Request, p pow.Params, token string, nonce uint64, c claims) error {
	now := g.now()
	if g.spent.has(spentKey("PoW", c.ID)) {
		return errReplay
	}
	if ok, wait := g.limiter.allow(g.client(r), g.clientCoarse(r), now); !ok {
		return &busyError{http.StatusTooManyRequests, wait, "too many requests"}
	}
	if !g.argon.acquire(p.MemoryMiB, argonAcquireWait) {
		return &busyError{http.StatusServiceUnavailable, time.Second, "busy checking proofs of work, retry shortly"}
	}
	defer g.argon.release(p.MemoryMiB)
	if !p.Check(token, nonce) {
		if err := g.spent.use(spentKey("PoW", c.ID), time.Unix(c.Expires, 0), now); err != nil {
			return err
		}
		return errBadProof
	}
	return nil
}

// challengeBody is the JSON answer to an unpaid request.
type challengeBody struct {
	Error     string     `json:"error"`
	Problem   string     `json:"problem,omitempty"`
	Resource  string     `json:"resource"`
	PriceSats int64      `json:"price_sats"`
	ExpiresAt time.Time  `json:"expires_at"`
	L402      *l402Offer `json:"l402,omitempty"`
	PoW       powOffer   `json:"pow"`
	Preview   *Preview   `json:"preview,omitempty"` // teaser, if the site configured one
	Slow      bool       `json:"-"`                 // paused: the HTML page explains the delay
}

type l402Offer struct {
	Token   string `json:"token"`
	Invoice string `json:"invoice"`
	Usage   string `json:"usage"`
	Claim   string `json:"claim,omitempty"` // GET /.spikes402/claim with Authorization: Bearer <token>
}

type powOffer struct {
	Challenge       string  `json:"challenge"`
	Difficulty      int     `json:"difficulty"`
	Algorithm       string  `json:"algorithm"`
	MemoryMiB       int     `json:"memory_mib,omitempty"`
	ExpectedSeconds float64 `json:"expected_seconds_one_cpu_core"`
	Usage           string  `json:"usage"`
}

// pendingKey identifies one client's offer for one page. It includes the
// pause state, so an offer made before a pause (or after it) is never
// handed out in the other state, and the
// session cookie, so two clients behind the same IP never share an offer;
// a client without the cookie gets a new session, hence its own offer, on
// every request (still bounded by the per-IP limit and the invoice caps).
func (g *Gate) pendingKey(r *http.Request, price int64, a Action, session string, paused bool) string {
	return g.client(r) + " " + strconv.FormatInt(price, 10) + " " + string(a) + " " + hashResource(resource(r)) + " " + session + " " + strconv.FormatBool(paused)
}

func (g *Gate) client(r *http.Request) string {
	return clientKey(r, g.opt.ClientIPHeader, g.opt.TrustedProxies)
}

// clientCoarse is the client's IPv4 /16 or IPv6 /32: the rate limiters'
// overflow bucket once they track too many clients.
func (g *Gate) clientCoarse(r *http.Request) string { return g.loginPrefix(r, 16, 32) }

func (g *Gate) clientIP(r *http.Request) net.IP {
	return clientIP(r, g.opt.ClientIPHeader, g.opt.TrustedProxies)
}

// challenge answers 402 Payment Required with both ways in, or 429 Too
// Many Requests if this client asked for too many challenges.
func (g *Gate) challenge(w http.ResponseWriter, r *http.Request, set *Settings, class botid.Class, problem, key string, price int64, powOnly bool) {
	now := g.now()
	if ok, wait := g.limiter.allow(g.client(r), g.clientCoarse(r), now); !ok {
		g.observe(r, class, OutcomeRateLimited, 0)
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		if mcpJSONChallenge(r) {
			writeMCPError(w, http.StatusTooManyRequests, "too many requests")
		} else {
			http.Error(w, "too many requests", http.StatusTooManyRequests)
		}
		return
	}
	g.challenges.Add(1)
	if g.surge != nil && set.Surge.Active() {
		g.surge.hit(g.groupOf(r.URL.Path, set), now, g.underPressure())
	}

	if g.opt.PowDisabled && set.Paused {
		// Slow mode without proof-of-work: no invoice, and never free.
		g.observe(r, class, OutcomeBusy, 0)
		g.writeUnavailable(w, r, "temporarily unavailable")
		return
	}

	// Same client, same page, offer still fresh: hand it out again rather
	// than creating another invoice.
	o, ok := g.pending.get(key, now, g.opt.ChallengeTTL/2)
	if !ok || g.spent.has(spentKey("PoW", o.id)) || g.spent.has(spentKey("L402", o.id)) || (g.opt.PowDisabled && o.invoice == "") {
		var err error
		p, ttl := set.PoW(price), g.opt.ChallengeTTL
		if set.Paused {
			// Slow mode: same hard puzzle for everyone, and no new invoice, so
			// a flood cannot reach the Lightning node through this path. The
			// puzzle outlives the normal challenge, or nobody could finish it.
			p, ttl, powOnly = pausedParams(set, p), PausedChallengeTTL, true
		}
		if o, err = g.newOffer(r, now, key, p, price, powOnly, ttl); err != nil {
			if errors.Is(err, errInvoiceUnavailable) {
				g.observe(r, class, OutcomeBusy, 0)
				g.writeUnavailable(w, r, "temporarily unavailable")
				return
			}
			if mcpJSONChallenge(r) {
				writeMCPError(w, http.StatusInternalServerError, "internal error")
			} else {
				http.Error(w, "internal error", http.StatusInternalServerError)
			}
			return
		}
	}
	if problem != "" {
		g.observe(r, class, OutcomeRejected, 0)
	} else {
		g.observe(r, class, OutcomeChallenged, 0)
	}
	g.writeChallenge(w, r, o, problem, set.Paused)
}

// newOffer creates a token and, if there is room, an invoice.
func (g *Gate) newOffer(r *http.Request, now time.Time, key string, p pow.Params, price int64, powOnly bool, ttl time.Duration) (offer, error) {
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return offer{}, err
	}
	c := claims{
		ID:        hex.EncodeToString(id),
		Resource:  hashResource(resource(r)),
		PriceSats: price,
		Expires:   now.Add(ttl).Unix(),
	}
	c.PowBits = p.Difficulty
	if p.Algorithm == pow.Argon2id {
		c.PowAlg, c.PowMem = p.Algorithm, p.MemoryMiB
	}

	// With proof-of-work on, the puzzle is always offered. An invoice only
	// if the node may be called: not too many open invoices, within the
	// global rate, node healthy, and the policy for this client allows it.
	// With proof-of-work off, a missing invoice is a 503, never a free pass
	// and never a puzzle.
	var invoice string
	gotSlot := !powOnly && g.pending.reserve(now)
	if g.opt.PowDisabled && !gotSlot {
		g.nodeLog.printf(now, "spikes402: no invoice, Lightning-only: pending invoice cap")
		return offer{}, errInvoiceUnavailable
	}
	if gotSlot {
		inv, err := g.node.createInvoice(now, price, memo(resource(r)), g.opt.ChallengeTTL)
		if err != nil {
			g.pending.cancelReserve()
			gotSlot = false
			if g.opt.PowDisabled {
				g.nodeLog.printf(now, "spikes402: no invoice, Lightning-only: %s", sanitize(err.Error()))
				return offer{}, errInvoiceUnavailable
			}
			g.nodeLog.printf(now, "spikes402: no invoice, offering proof-of-work only: %s", sanitize(err.Error()))
		} else {
			c.PaymentHash = hex.EncodeToString(inv.PaymentHash[:])
			invoice = inv.PaymentRequest
		}
	}

	token, err := g.sign.sign(c)
	if err != nil {
		if gotSlot {
			g.pending.cancelReserve()
		}
		return offer{}, err
	}
	o := offer{id: c.ID, token: token, invoice: invoice, expires: time.Unix(c.Expires, 0), price: price, pow: p}
	if invoice != "" {
		o.qr = string(invoiceQR(invoice))
		g.pending.put(key, o)
	} else if gotSlot {
		g.pending.cancelReserve()
	}
	return o, nil
}

func (g *Gate) writeChallenge(w http.ResponseWriter, r *http.Request, o offer, problem string, slow bool) {
	body := challengeBody{
		Slow:      slow,
		Error:     "payment required",
		Problem:   problem,
		Resource:  resource(r),
		PriceSats: o.price,
		ExpiresAt: o.expires.UTC(),
		PoW: powOffer{
			Challenge:       o.token,
			Difficulty:      o.pow.Difficulty,
			Algorithm:       o.pow.Algorithm,
			ExpectedSeconds: math.Round(o.pow.ExpectedSeconds()*10) / 10,
			Usage:           `find nonce so that SHA256(SHA256(challenge + ":" + nonce)) has "difficulty" leading zero bits, then send "Authorization: PoW <challenge>:<nonce>"`,
		},
	}
	powHeader := fmt.Sprintf(`PoW challenge=%q, difficulty="%d", algorithm="sha256d"`, o.token, o.pow.Difficulty)
	if o.pow.Algorithm == pow.Argon2id {
		body.PoW.MemoryMiB = o.pow.MemoryMiB
		body.PoW.Usage = `find nonce so that Argon2id(password = challenge + ":" + nonce, salt = "spikes402-pow-v1", time = 1, memory = memory_mib MiB, threads = 1, 32 bytes) has "difficulty" leading zero bits, then send "Authorization: PoW <challenge>:<nonce>"`
		powHeader = fmt.Sprintf(`PoW challenge=%q, difficulty="%d", algorithm="argon2id", memory-mib="%d"`, o.token, o.pow.Difficulty, o.pow.MemoryMiB)
	}

	jsonOnly := mcpJSONChallenge(r)
	if !jsonOnly {
		body.Preview = g.preview.get(r)
	}
	h := w.Header()
	if o.invoice != "" {
		h.Add("WWW-Authenticate", fmt.Sprintf(`L402 macaroon=%q, invoice=%q`, o.token, o.invoice))
		usage := `pay the invoice, then send "Authorization: L402 <token>:<preimage hex>". To learn that an external wallet paid, GET ` + ClaimPath + ` with "Authorization: Bearer <token>"; when paid, the body contains the preimage.`
		if jsonOnly {
			usage = `pay the invoice, then send "Spikes402-Authorization: L402 <token>:<preimage hex>" (or "Authorization: L402 ..." when Authorization is not a Bearer token)`
		}
		body.L402 = &l402Offer{
			Token:   o.token,
			Invoice: o.invoice,
			Usage:   usage,
			Claim:   ClaimPath,
		}
	}
	if !g.opt.PowDisabled {
		h.Add("WWW-Authenticate", powHeader)
	}
	h.Set("Cache-Control", protectedCacheControl)
	if jsonOnly {
		if !g.opt.PowDisabled {
			body.PoW.Usage = `find nonce so that SHA256(SHA256(challenge + ":" + nonce)) has "difficulty" leading zero bits, then send "Spikes402-Authorization: PoW <challenge>:<nonce>" (or "Authorization: PoW ..." when Authorization is not a Bearer token)`
			if o.pow.Algorithm == pow.Argon2id {
				body.PoW.Usage = `find nonce so that Argon2id(password = challenge + ":" + nonce, salt = "spikes402-pow-v1", time = 1, memory = memory_mib MiB, threads = 1, 32 bytes) has "difficulty" leading zero bits, then send "Spikes402-Authorization: PoW <challenge>:<nonce>" (or "Authorization: PoW ..." when Authorization is not a Bearer token)`
			}
		}
		g.writeChallengeJSON(w, body)
		return
	}

	if strings.Contains(r.Header.Get("Accept"), "text/html") {
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Content-Security-Policy", pageCSP)
		w.WriteHeader(http.StatusPaymentRequired)
		var siege string
		if g.opt.PublicSiege != nil {
			siege = SiegePagePath
		}
		writeHTML(w, body, template.URL(o.qr), g.opt.WallMode == WallModePowFirst && !g.opt.PowDisabled, siege, g.opt.PowDisabled)
		return
	}
	g.writeChallengeJSON(w, body)
}

func (g *Gate) writeChallengeJSON(w http.ResponseWriter, body challengeBody) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusPaymentRequired)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if g.opt.PowDisabled {
		enc.Encode(struct {
			Error     string     `json:"error"`
			Problem   string     `json:"problem,omitempty"`
			Resource  string     `json:"resource"`
			PriceSats int64      `json:"price_sats"`
			ExpiresAt time.Time  `json:"expires_at"`
			L402      *l402Offer `json:"l402,omitempty"`
			Preview   *Preview   `json:"preview,omitempty"`
		}{body.Error, body.Problem, body.Resource, body.PriceSats, body.ExpiresAt, body.L402, body.Preview})
		return
	}
	enc.Encode(body)
}

// writeUnavailable is the Lightning-only fail-closed answer: 503, Retry-After,
// never a puzzle and never a free pass.
func (g *Gate) writeUnavailable(w http.ResponseWriter, r *http.Request, msg string) {
	w.Header().Set("Retry-After", strconv.Itoa(int(invoiceUnavailableWait.Seconds())))
	w.Header().Set("Cache-Control", protectedCacheControl)
	if mcpJSONChallenge(r) {
		writeMCPError(w, http.StatusServiceUnavailable, msg)
		return
	}
	if strings.Contains(r.Header.Get("Accept"), "text/html") {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprintf(w, "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>Temporarily unavailable</title><p>%s. Please retry shortly.</p></html>", template.HTMLEscapeString(msg))
		return
	}
	http.Error(w, msg, http.StatusServiceUnavailable)
}
