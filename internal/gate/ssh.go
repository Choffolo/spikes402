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

	sshDefaultAllow  = 120
	sshMaxAllow      = 120
	sshInvoiceMemo   = "SSH attempt"
	sshPrefixSlots   = 2
	sshHelperTimeout = 3 * time.Second
	sshMaxUsername   = 256
	errNoSSHInvoice  = "no invoice right now; solve the proof-of-work instead"
)

// SSHGate is the optional ssh_gate config object. Nil means the feature
// is off. When set, Helper is required.
type SSHGate struct {
	// Helper is the absolute path of the host helper (spikes402-ssh-allow).
	// The proxy, which runs unprivileged, only execs this binary with an
	// IP and a timeout in seconds.
	Helper string `json:"helper"`
	// AllowSeconds is how long a new connection may be opened after a
	// successful redeem (default 120, at most 120). An already established
	// session stays up through ordinary connection tracking.
	AllowSeconds int `json:"allow_seconds,omitempty"`
	// Price, if set with a positive base_sats, lets one attempt be paid
	// for instead of worked for, with the same doubling as login_price.
	Price *LoginPrice `json:"price,omitempty"`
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
	if g.AllowSeconds == 0 {
		g.AllowSeconds = sshDefaultAllow
	}
	if g.AllowSeconds < 1 || g.AllowSeconds > sshMaxAllow {
		return fmt.Errorf(`"ssh_gate.allow_seconds" must be between 1 and %d`, sshMaxAllow)
	}
	if err := CheckLoginPrice(g.Price); err != nil {
		return fmt.Errorf(`"ssh_gate.price": %v`, err)
	}
	return nil
}

func sshSpentKey(id string) string { return "ssh:" + id }

func sshResource(ip string) string { return hashResource("SSH " + ip) }

func (g *Gate) sshEnabled() bool {
	g.sshGateMu.Lock()
	defer g.sshGateMu.Unlock()
	return g.opt.SSHGate != nil && g.ssh != nil
}

// LocalSSHHelper is the helper path from the local config file, or ""
// when ssh_gate was not set at startup. Drover cannot change it.
func (g *Gate) LocalSSHHelper() string { return g.localSSHHelper }

// LiveSSHGate is a copy of the ssh_gate in force, or nil when the knock
// is off.
func (g *Gate) LiveSSHGate() *SSHGate {
	g.sshGateMu.Lock()
	defer g.sshGateMu.Unlock()
	if g.opt.SSHGate == nil {
		return nil
	}
	c := *g.opt.SSHGate
	if g.opt.SSHGate.Price != nil {
		p := *g.opt.SSHGate.Price
		c.Price = &p
	}
	return &c
}

// SetSSHGate replaces the live ssh_gate used by new knocks. A nil gate
// turns the feature off (new allows fail closed). The confirm-or-revert
// timer itself is owned by the drover pull client and is independent of
// Drover being reachable.
func (g *Gate) SetSSHGate(sg *SSHGate) error {
	if sg != nil && g.localSSHHelper == "" {
		return errors.New(`ssh_gate needs a helper from the local config file`)
	}
	if sg != nil && g.localSSHHelper != "" && sg.Helper != g.localSSHHelper {
		cp := *sg
		if sg.Price != nil {
			p := *sg.Price
			cp.Price = &p
		}
		cp.Helper = g.localSSHHelper
		sg = &cp
	}
	if err := CheckSSHGate(sg); err != nil {
		return err
	}
	g.sshGateMu.Lock()
	defer g.sshGateMu.Unlock()
	if sg != nil && g.ssh == nil {
		g.ssh = g.opt.SSHState
		if g.ssh == nil {
			g.ssh = NewSSHState()
		}
		g.sshLim = newRateLimiter(g.opt.ChallengesPerMinute)
		g.sshPrefixLim = newRateLimiter(loginPrefixFactor * g.opt.ChallengesPerMinute)
		g.sshWideLim = newRateLimiter(loginWideFactor * g.opt.ChallengesPerMinute)
		g.sshSlots = newPrefixSlots(sshPrefixSlots)
		lim, err := g.opt.LoginInvoiceLimits.WithDefaults()
		if err != nil {
			return err
		}
		g.sshPay = newLoginInvoices(lim)
		g.sshParams = loginPoW
		g.sshPre = LoginPreBits
	}
	g.opt.SSHGate = sg
	return nil
}

func (g *Gate) sshClientIP(r *http.Request) (string, error) {
	ip := g.clientIP(r)
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return "", errors.New("cannot determine client IP")
	}
	// Do not punch a hole for a trusted proxy itself: if the header
	// walk stopped on a proxy address, that is not the SSH client.
	if isTrusted(ip, g.opt.TrustedProxies) {
		return "", errors.New("cannot determine client IP")
	}
	// The allow must be the address that will connect to SSH, never a
	// value the client wrote itself (clientIP already ignores those).
	return ip.String(), nil
}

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
	if g.opt.PowDisabled {
		if g.live.Load().Paused || g.sshPrice(LoginBaseLevel) <= 0 {
			w.Header().Set("Retry-After", itoaWait(invoiceUnavailableWait))
			http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
			return
		}
		level := g.ssh.Level(g.loginAccount(user), g.loginNetwork(r), now)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(struct {
			Error      string `json:"error"`
			Level      int    `json:"level"`
			PriceSats  int64  `json:"price_sats"`
			PayInstead string `json:"pay_instead"`
			Usage      string `json:"usage"`
		}{"SSH payment required", level, g.sshPrice(level), SSHInvoicePath,
			`POST ` + SSHInvoicePath + ` for a Lightning invoice, pay it, then POST ` + SSHRedeemPath + ` with "Authorization: L402 <challenge>:<preimage>"`})
		return
	}
	ch, err := g.newSSHChallenge(g.loginAccount(user), g.loginNetwork(r), ip)
	if err != nil {
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(ch)
}

func (g *Gate) serveSSHRedeem(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", protectedCacheControl)
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ip, err := g.sshClientIP(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	cred := r.Header.Get("Authorization")
	kind, rest, ok := strings.Cut(cred, " ")
	if !ok || rest == "" {
		http.Error(w, "missing proof", http.StatusPaymentRequired)
		return
	}
	var c claims
	switch strings.ToUpper(kind) {
	case "POW":
		if g.opt.PowDisabled {
			http.Error(w, errPoWOff.Error(), http.StatusForbidden)
			return
		}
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
	if g.now().Unix() >= c.Expires {
		return claims{}, errExpired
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
	if !g.loginArgon.acquire(p.MemoryMiB, argonAcquireWait) {
		g.sshBusyUntil.Store(now.Unix() + loginBusyFor)
		return claims{}, &busyError{http.StatusServiceUnavailable, time.Second, "busy checking proofs of work, retry shortly"}
	}
	defer g.loginArgon.release(p.MemoryMiB)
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
	helper, sec := g.localSSHHelper, strconv.Itoa(seconds)
	if helper == "" {
		return errors.New("ssh helper is not configured")
	}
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

func (g *Gate) serveSSHReserved(w http.ResponseWriter, r *http.Request) {
	if !g.sshEnabled() {
		http.NotFound(w, r)
		return
	}
	switch r.URL.Path {
	case SSHPagePath:
		g.serveSSHPage(w, r)
	case SSHScriptPath:
		if g.opt.PowDisabled {
			serveScript(w, r, sshJSPayOnly)
			return
		}
		serveScript(w, r, sshJS)
	case SSHChallengePath:
		g.serveSSHChallenge(w, r)
	case SSHRedeemPath:
		g.serveSSHRedeem(w, r)
	case SSHInvoicePath:
		g.serveSSHInvoice(w, r)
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
	page := sshPageHTML
	if g.opt.PowDisabled {
		page = sshPageHTMLPayOnly
	}
	io.WriteString(w, page)
}

var (
	//go:embed assets/ssh.js
	sshJSTemplate string
	//go:embed assets/ssh.html
	sshPageHTML        string
	sshJS              string
	sshJSPayOnly       string
	sshPageHTMLPayOnly string
)

func init() {
	sshJS = strings.NewReplacer(
		"__WORKER__", Argon2idWorkerPath+"?v="+hex.EncodeToString(sha256Sum([]byte(argon2idWorkerJS))[:6]),
		"__POW_WORKER__", WorkerPath+"?v="+hex.EncodeToString(sha256Sum([]byte(powWorkerJS))[:6]),
		"__LIGHTNING_ONLY__", "false",
	).Replace(sshJSTemplate)
	sshJSPayOnly = strings.NewReplacer(
		"__WORKER__", Argon2idWorkerPath+"?v="+hex.EncodeToString(sha256Sum([]byte(argon2idWorkerJS))[:6]),
		"__POW_WORKER__", WorkerPath+"?v="+hex.EncodeToString(sha256Sum([]byte(powWorkerJS))[:6]),
		"__LIGHTNING_ONLY__", "true",
	).Replace(sshJSTemplate)
	// Replace each button on its own so a CRLF checkout (Windows) still
	// drops the proof button. A newline between the two tags must not matter.
	sshPageHTMLPayOnly = strings.Replace(sshPageHTML,
		`<button type="submit" id="solve">Compute the proof</button>`, "", 1)
	sshPageHTMLPayOnly = strings.Replace(sshPageHTMLPayOnly,
		`<button type="button" id="pay" hidden>Pay instead</button>`,
		`<button type="button" id="pay">Pay with Lightning</button>`, 1)
}
