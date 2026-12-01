package gate

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Choffolo/spikes402/pow"
)

// SSH gating (option A): every new SSH connection from the internet
// first needs a proof (Argon2id or a Lightning payment). A valid proof
// asks a small host helper to add the client IP to an nftables allow
// set for a short time. The proof buys the right to try, never access:
// SSH keys (or passwords, if they are on) are still required. The
// feature is off until ssh_gate is set. If the brick or the helper
// cannot do its job, the answer is 503 and no IP is added (fail closed).
// See contrib/ssh-gating/README.md.
const (
	SSHChallengePath = ReservedPrefix + "ssh-challenge"
	SSHRedeemPath    = ReservedPrefix + "ssh-redeem"
	SSHInvoicePath   = ReservedPrefix + "ssh-invoice"
	SSHPagePath      = ReservedPrefix + "ssh"
	SSHScriptPath    = ReservedPrefix + "ssh.js"
	SSHOutcomePath   = ReservedPrefix + "ssh-outcome"
	SSHHeartbeatPath = ReservedPrefix + "ssh-heartbeat"

	sshDefaultPort    = 22
	sshDefaultAllow   = 120
	sshMaxAllow       = 120
	sshInvoiceMemo    = "SSH attempt"
	sshArgonMaxMiB    = 128
	sshPrefixSlots    = 2
	sshWatcherStale   = 2 * time.Minute
	sshHelperTimeout  = 3 * time.Second
	sshMaxUsername    = 256
	errNoSSHInvoice   = "no invoice right now; solve the proof-of-work instead"
	errSSHWatcherDown = "SSH gate is closed: the login watcher is not reporting; retry shortly"
)

// SSHGate is the optional ssh_gate config object. Nil means the feature
// is off. When set, Helper is required.
type SSHGate struct {
	// Helper is the absolute path of the host helper (spikes402-ssh-allow).
	// The proxy, which runs unprivileged, only execs this binary with an
	// IP and a timeout in seconds.
	Helper string `json:"helper"`
	// Port is the SSH port the nftables rules should match (default 22).
	// The proxy itself does not listen on this port.
	Port int `json:"port,omitempty"`
	// AllowSeconds is how long a new connection may be opened after a
	// successful redeem (default 120, at most 120). An already established
	// session stays up through ordinary connection tracking.
	AllowSeconds int `json:"allow_seconds,omitempty"`
	// Price, if set with a positive base_sats, lets one attempt be paid
	// for instead of worked for, with the same doubling as login_price.
	Price *LoginPrice `json:"price,omitempty"`
	// InvoiceLimits cap SSH invoices; 0 means the same defaults as
	// login_invoice_limits. They sit on top of the node guard.
	InvoiceLimits LoginInvoiceLimits `json:"invoice_limits,omitempty"`
	// RequireWatcher, if nil, defaults to true: after WatcherGrace,
	// new knocks get 503 unless a loopback heartbeat or outcome has
	// arrived recently, so an attacker cannot silence escalation by
	// stopping the watcher. Tests may set it to false.
	RequireWatcher *bool `json:"require_watcher,omitempty"`
	// WatcherGrace is how long after start (and after the last beat)
	// the watcher may be silent, in seconds (default 120).
	WatcherGrace int `json:"watcher_grace_seconds,omitempty"`
}

func sshHelperPathOK(p string) bool {
	if p == "" {
		return false
	}
	// POSIX paths must be valid on every OS: config is written for a
	// Linux host, but `go test` also runs on Windows CI.
	if strings.HasPrefix(p, "/") {
		return path.Clean(p) == p
	}
	return filepath.IsAbs(p) && filepath.Clean(p) == p
}

// CheckSSHGate validates ssh_gate and fills in defaults. A nil gate is
// off and is valid.
func CheckSSHGate(g *SSHGate) error {
	if g == nil {
		return nil
	}
	if !sshHelperPathOK(g.Helper) {
		return errors.New(`"ssh_gate.helper" must be an absolute, clean path to spikes402-ssh-allow`)
	}
	if g.Port == 0 {
		g.Port = sshDefaultPort
	}
	if g.Port < 1 || g.Port > 65535 {
		return errors.New(`"ssh_gate.port" must be between 1 and 65535`)
	}
	if g.AllowSeconds == 0 {
		g.AllowSeconds = sshDefaultAllow
	}
	if g.AllowSeconds < 1 || g.AllowSeconds > sshMaxAllow {
		return fmt.Errorf(`"ssh_gate.allow_seconds" must be between 1 and %d`, sshMaxAllow)
	}
	if err := CheckLoginPrice(g.Price); err != nil {
		return fmt.Errorf(`"ssh_gate.price": %v`, err)
	}
	lim, err := g.InvoiceLimits.WithDefaults()
	if err != nil {
		return fmt.Errorf(`"ssh_gate.invoice_limits": %v`, err)
	}
	g.InvoiceLimits = lim
	if g.RequireWatcher == nil {
		v := true
		g.RequireWatcher = &v
	}
	if g.WatcherGrace == 0 {
		g.WatcherGrace = int(sshWatcherStale / time.Second)
	}
	if g.WatcherGrace < 10 || g.WatcherGrace > 3600 {
		return errors.New(`"ssh_gate.watcher_grace_seconds" must be between 10 and 3600`)
	}
	return nil
}

func (c *SSHGate) requireWatcher() bool {
	return c != nil && (c.RequireWatcher == nil || *c.RequireWatcher)
}

func sshSpentKey(id string) string { return "ssh:" + id }

func sshResource(ip string) string { return hashResource("SSH " + ip) }

func (g *Gate) sshEnabled() bool { return g.opt.SSHGate != nil && g.ssh != nil }

func (g *Gate) sshClientIP(r *http.Request) (string, error) {
	ip := g.clientIP(r)
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
		return "", errors.New("cannot determine client IP")
	}
	// The allow must be the address that will connect to SSH, never a
	// value the client wrote itself (clientIP already ignores those).
	return ip.String(), nil
}

func (g *Gate) sshWatcherOK() error {
	if !g.opt.SSHGate.requireWatcher() {
		return nil
	}
	grace := time.Duration(g.opt.SSHGate.WatcherGrace) * time.Second
	last := g.sshBeat.Load()
	if last == 0 {
		last = g.sshStart.Load()
	}
	if last == 0 || g.now().Unix()-last <= int64(grace/time.Second) {
		return nil
	}
	return errors.New(errSSHWatcherDown)
}

func (g *Gate) markSSHBeat() { g.sshBeat.Store(g.now().Unix()) }

func (g *Gate) newSSHChallenge(acct, net, ip string) (loginChallenge, error) {
	now := g.now()
	level := g.ssh.Level(acct, net, now)
	p := g.sshParams(level)
	pre := g.sshPre
	if now.Unix() < g.sshBusyUntil.Load() {
		pre += loginPreBoost
	}
	id := make([]byte, 16)
	rand.Read(id)
	exp := now.Add(loginTTL(level))
	token, err := g.sign.sign(claims{
		ID: hex.EncodeToString(id), Resource: sshResource(ip), Expires: exp.Unix(),
		PowBits: p.Difficulty, PowAlg: p.Algorithm, PowMem: p.MemoryMiB,
		Kind: "ssh", Acct: acct, Net: net, Level: level, Pre: pre,
	})
	if err != nil {
		return loginChallenge{}, err
	}
	ch := loginChallenge{
		Challenge: token, Algorithm: p.Algorithm, Difficulty: p.Difficulty, MemoryMiB: p.MemoryMiB,
		PreAlgorithm: pow.SHA256d, PreDifficulty: pre,
		Level: level, ExpiresAt: exp.UTC(), ExpectedSeconds: float64(int(p.ExpectedSeconds()*10)) / 10,
		Usage: `find nonce so that Argon2id(password = challenge + ":" + nonce, salt = "spikes402-pow-v1", time = 1, memory = memory_mib MiB, threads = 1, 32 bytes) has "difficulty" leading zero bits, and pre so that SHA256(SHA256(challenge + ":" + pre)) has "precheck_difficulty" leading zero bits, then POST ` + SSHRedeemPath + ` with "Authorization: PoW <challenge>:<nonce>:<pre>". A success opens a short hole for this client IP to try SSH; it is not access.`,
	}
	if ch.PriceSats = g.sshPrice(level); ch.PriceSats > 0 {
		ch.PayInstead = SSHInvoicePath
	}
	return ch, nil
}

func (g *Gate) sshPrice(level int) int64 {
	p := g.opt.SSHGate.Price
	if p == nil || p.BaseSats <= 0 || g.live.Load().Paused {
		return 0
	}
	sats := p.BaseSats << min(max(level-LoginBaseLevel, 0), LoginMaxLevel-LoginBaseLevel)
	return min(sats, p.maxSats())
}

func (g *Gate) serveSSHChallenge(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", protectedCacheControl)
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := g.sshWatcherOK(); err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	ip, err := g.sshClientIP(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var req struct{ Username string }
	if mt, _, e := mime.ParseMediaType(r.Header.Get("Content-Type")); e != nil || mt != "application/json" {
		http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 2<<10)).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	user := strings.TrimSpace(req.Username)
	if user == "" || len(user) > sshMaxUsername {
		http.Error(w, "username required", http.StatusBadRequest)
		return
	}
	now := g.now()
	if ok, wait := g.sshAllowRate(r, now); !ok {
		w.Header().Set("Retry-After", itoaWait(wait))
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	ch, err := g.newSSHChallenge(g.loginAccount(user), g.loginNetwork(r), ip)
	if err != nil {
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Add("WWW-Authenticate", fmt.Sprintf(`PoW challenge=%q, difficulty="%d", algorithm="argon2id", memory-mib="%d", precheck-difficulty="%d"`, ch.Challenge, ch.Difficulty, ch.MemoryMiB, ch.PreDifficulty))
	json.NewEncoder(w).Encode(ch)
}

func (g *Gate) serveSSHRedeem(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", protectedCacheControl)
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := g.sshWatcherOK(); err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	ip, err := g.sshClientIP(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	cred := r.Header.Get("Authorization")
	if cred == "" {
		var body struct {
			Authorization string `json:"authorization"`
			Token         string `json:"token"`
			Nonce         uint64 `json:"nonce"`
			Pre           uint64 `json:"pre"`
		}
		if mt, _, e := mime.ParseMediaType(r.Header.Get("Content-Type")); e == nil && mt == "application/json" {
			_ = json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body)
		}
		switch {
		case body.Authorization != "":
			cred = body.Authorization
		case body.Token != "":
			cred = "PoW " + body.Token + ":" + strconv.FormatUint(body.Nonce, 10) + ":" + strconv.FormatUint(body.Pre, 10)
		}
	}
	kind, rest, ok := strings.Cut(cred, " ")
	if !ok || rest == "" {
		http.Error(w, "missing proof", http.StatusPaymentRequired)
		return
	}
	var c claims
	switch strings.ToUpper(kind) {
	case "POW":
		c, err = g.checkSSHWork(r, rest, ip)
	case "L402":
		c, err = g.checkSSHPay(r, rest, ip)
	default:
		http.Error(w, "missing proof", http.StatusPaymentRequired)
		return
	}
	if err != nil {
		code := http.StatusForbidden
		var busy *busyError
		if errors.As(err, &busy) {
			w.Header().Set("Retry-After", itoaWait(busy.wait))
			http.Error(w, busy.Error(), busy.status)
			return
		}
		switch {
		case errors.Is(err, errLoginLevel):
			code = http.StatusPaymentRequired
		case errors.Is(err, errUnpaid):
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusAccepted)
			json.NewEncoder(w).Encode(map[string]string{"error": errUnpaid.Error()})
			return
		}
		http.Error(w, err.Error(), code)
		return
	}
	if _, ok := g.ssh.admit(c.Acct, c.Net, c.Level, g.now()); !ok {
		http.Error(w, errLoginLevel.Error(), http.StatusPaymentRequired)
		return
	}
	if err := g.callSSHHelper(ip, g.opt.SSHGate.AllowSeconds); err != nil {
		// The attempt was already counted; the hole was not opened.
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"ok": true, "ip": ip, "allow_seconds": g.opt.SSHGate.AllowSeconds,
	})
}

func (g *Gate) checkSSHWork(r *http.Request, cred, ip string) (claims, error) {
	token, rest, ok := strings.Cut(strings.TrimSpace(cred), ":")
	nonceStr, preStr, ok2 := strings.Cut(rest, ":")
	if !ok || !ok2 {
		return claims{}, errBadToken
	}
	c, err := g.sign.verify(token)
	if err != nil || c.Kind != "ssh" {
		return claims{}, errBadToken
	}
	net := g.loginNetwork(r)
	if c.Resource != sshResource(ip) || c.Net != net {
		return claims{}, errLoginBinding
	}
	now := g.now()
	if c.Level < g.ssh.Level(c.Acct, net, now) {
		return claims{}, errLoginLevel
	}
	nonce, err := strconv.ParseUint(nonceStr, 10, 64)
	pre, err2 := strconv.ParseUint(preStr, 10, 64)
	p := c.powParams()
	if err != nil || err2 != nil || p != g.sshParams(c.Level) || p.Validate() != nil || c.Pre < g.sshPre {
		return claims{}, errBadProof
	}
	key := sshSpentKey(c.ID)
	if g.spent.has(key) {
		return claims{}, errReplay
	}
	if !(pow.Params{Algorithm: pow.SHA256d, Difficulty: c.Pre}).Check(token, pre) {
		return claims{}, errBadPre
	}
	if ok, wait := g.sshAllowRate(r, now); !ok {
		return claims{}, &busyError{http.StatusTooManyRequests, wait, "too many requests"}
	}
	slot := g.loginPrefix(r, 24, 48)
	if !g.sshSlots.acquire(slot) {
		return claims{}, &busyError{http.StatusServiceUnavailable, time.Second, "busy checking proofs of work from your network, retry shortly"}
	}
	defer g.sshSlots.release(slot)
	if !g.sshArgon.acquire(p.MemoryMiB, argonAcquireWait) {
		g.sshBusyUntil.Store(now.Unix() + loginBusyFor)
		return claims{}, &busyError{http.StatusServiceUnavailable, time.Second, "busy checking proofs of work, retry shortly"}
	}
	defer g.sshArgon.release(p.MemoryMiB)
	if err := g.spent.beginLogin(key, time.Unix(c.Expires, 0), now, loginRetryAfter); err != nil {
		return claims{}, err
	}
	if !p.Check(token, nonce) {
		g.spent.wrongLogin(key, now)
		g.ssh.junkProof(net, now)
		return claims{}, errBadProof
	}
	g.spent.rightLogin(key, time.Unix(c.Expires, 0), now)
	return c, nil
}

func (g *Gate) sshAllowRate(r *http.Request, now time.Time) (bool, time.Duration) {
	client := loginNoIPKey
	if g.clientIP(r) != nil {
		client = g.client(r)
	}
	coarse := g.clientCoarse(r)
	if ok, wait := g.sshLim.allow(client, coarse, now); !ok {
		return false, wait
	}
	if ok, wait := g.sshPrefixLim.allow(g.loginPrefix(r, 24, 48), coarse, now); !ok {
		return false, wait
	}
	return g.sshWideLim.allow(g.loginPrefix(r, 16, 40), coarse, now)
}

func (g *Gate) callSSHHelper(ip string, seconds int) error {
	if parsed := net.ParseIP(ip); parsed == nil || parsed.IsUnspecified() || parsed.IsMulticast() || parsed.IsLoopback() || parsed.IsLinkLocalUnicast() {
		return errors.New("invalid IP")
	}
	if seconds < 1 || seconds > sshMaxAllow {
		return errors.New("invalid timeout")
	}
	if g.opt.SSHAllow != nil {
		return g.opt.SSHAllow(ip, seconds)
	}
	ctx, cancel := context.WithTimeout(context.Background(), sshHelperTimeout)
	defer cancel()
	helper, sec := g.opt.SSHGate.Helper, strconv.Itoa(seconds)
	// The proxy is unprivileged; sudoers (contrib/ssh-gating/sudoers) lets
	// it run this one command as root. When already root, call the helper
	// directly.
	var cmd *exec.Cmd
	if os.Geteuid() == 0 {
		cmd = exec.CommandContext(ctx, helper, ip, sec)
	} else {
		cmd = exec.CommandContext(ctx, "sudo", "-n", helper, ip, sec)
	}
	return cmd.Run()
}

func (g *Gate) serveSSHOutcome(w http.ResponseWriter, r *http.Request) {
	if !g.sshLoopback(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Username string `json:"username"`
		IP       string `json:"ip"`
		Success  bool   `json:"success"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 2<<10)).Decode(&req); err != nil || req.Username == "" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	ip := net.ParseIP(req.IP)
	if ip == nil {
		http.Error(w, "ip required", http.StatusBadRequest)
		return
	}
	// Outcome IPs are only used to build the network counter key; the
	// request itself must come from loopback (the watcher).
	fake := *r
	fake.RemoteAddr = net.JoinHostPort(ip.String(), "22")
	fake.Header = fake.Header.Clone()
	fake.Header.Del(g.opt.ClientIPHeader)
	acct, netID := g.loginAccount(req.Username), g.loginNetwork(&fake)
	g.markSSHBeat()
	if req.Success {
		g.ssh.succeeded(acct, netID, g.now())
	} else {
		g.ssh.failed(g.now())
	}
	w.WriteHeader(http.StatusNoContent)
}

func (g *Gate) serveSSHHeartbeat(w http.ResponseWriter, r *http.Request) {
	if !g.sshLoopback(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	g.markSSHBeat()
	w.WriteHeader(http.StatusNoContent)
}

func (g *Gate) sshLoopback(r *http.Request) bool {
	// The watcher and heartbeat must come from this machine, never from
	// a forwarded header: ignore ClientIPHeader here.
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (g *Gate) serveSSHReserved(w http.ResponseWriter, r *http.Request) {
	if !g.sshEnabled() {
		http.NotFound(w, r)
		return
	}
	switch r.URL.Path {
	case SSHPagePath:
		g.serveSSHPage(w, r)
	case SSHScriptPath:
		serveScript(w, r, sshJS)
	case Argon2idWorkerPath:
		serveScript(w, r, argon2idWorkerJS)
	case SSHChallengePath:
		g.serveSSHChallenge(w, r)
	case SSHRedeemPath:
		g.serveSSHRedeem(w, r)
	case SSHInvoicePath:
		g.serveSSHInvoice(w, r)
	case SSHOutcomePath:
		g.serveSSHOutcome(w, r)
	case SSHHeartbeatPath:
		g.serveSSHHeartbeat(w, r)
	}
}

func (g *Gate) serveSSHPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:")
	io.WriteString(w, sshPageHTML)
}

var (
	//go:embed assets/ssh.js
	sshJSTemplate string
	//go:embed assets/ssh.html
	sshPageHTML string
	sshJS       string
)

func init() {
	sshJS = strings.NewReplacer(
		"__WORKER__", Argon2idWorkerPath+"?v="+hex.EncodeToString(sha256Sum([]byte(argon2idWorkerJS))[:6]),
		"__POW_WORKER__", WorkerPath+"?v="+hex.EncodeToString(sha256Sum([]byte(powWorkerJS))[:6]),
	).Replace(sshJSTemplate)
}
