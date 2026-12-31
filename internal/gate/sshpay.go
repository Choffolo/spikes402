package gate

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/Choffolo/spikes402/internal/lightning"
)

// serveSSHInvoice answers POST /.spikes402/ssh-invoice {"username"}
// with an invoice for one SSH attempt at the current level. When paying
// is off or a limit is reached it answers 503 with a proof-of-work
// challenge instead (the node is left alone).
func (g *Gate) serveSSHInvoice(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", protectedCacheControl)
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	if !g.loginSameSite(r) {
		http.Error(w, errCrossSite, http.StatusForbidden)
		return
	}
	var req struct{ Username string }
	if err := json.NewDecoder(io.LimitReader(r.Body, 2<<10)).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	user := strings.TrimSpace(req.Username)
	if user == "" || len(user) > sshMaxUsername {
		http.Error(w, "username required", http.StatusBadRequest)
		return
	}
	ip, err := g.sshClientIP(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	now := g.now()
	if ok, wait := g.sshAllowRate(r, now); !ok {
		w.Header().Set("Retry-After", itoaWait(wait))
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	acct, net := g.loginAccount(user), g.loginNetwork(r)
	inv, err := g.newSSHInvoice(acct, net, ip, now)
	if err != nil {
		if err != errLoginPayOff {
			if g.opt.PowDisabled {
				g.nodeLog.printf(now, "spikes402: no SSH invoice, Lightning-only: %s", sanitize(err.Error()))
			} else {
				g.nodeLog.printf(now, "spikes402: no SSH invoice, offering proof-of-work only: %s", sanitize(err.Error()))
			}
		}
		if g.opt.PowDisabled {
			w.Header().Set("Retry-After", itoaWait(invoiceUnavailableWait))
			http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
			return
		}
		ch, chErr := g.newSSHChallenge(acct, net, ip)
		if chErr != nil {
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		ch.Problem = errNoSSHInvoice
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		json.NewEncoder(w).Encode(ch)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(inv)
}

func (g *Gate) newSSHInvoice(acct, net, ip string, now time.Time) (loginInvoice, error) {
	level := g.ssh.Level(acct, net, now)
	price := g.sshPrice(level)
	if price <= 0 {
		return loginInvoice{}, errLoginPayOff
	}
	b := make([]byte, 16)
	rand.Read(b)
	id := hex.EncodeToString(b)
	if !g.sshPay.reserve(id, acct, net, now) {
		return loginInvoice{}, errNodeRate
	}
	inv, err := g.node.createInvoice(now, price, sshInvoiceMemo, loginInvoiceTTL)
	if err != nil {
		g.sshPay.drop(id)
		return loginInvoice{}, err
	}
	exp := now.Add(loginInvoiceTTL + loginPayGrace)
	token, err := g.sign.sign(claims{
		ID: id, Resource: sshResource(ip), Expires: exp.Unix(), PriceSats: price,
		PaymentHash: hex.EncodeToString(inv.PaymentHash[:]), Kind: "sshpay", Acct: acct, Net: net, Level: level,
	})
	if err != nil {
		g.sshPay.drop(id)
		return loginInvoice{}, err
	}
	return loginInvoice{
		Challenge: token, Invoice: inv.PaymentRequest, QR: string(invoiceQR(inv.PaymentRequest)),
		PriceSats: price, Level: level, ExpiresAt: now.Add(loginInvoiceTTL).UTC(),
		Usage: `pay the invoice, then POST ` + SSHRedeemPath + ` with "Authorization: L402 <challenge>:<preimage>" (or "L402 <challenge>" to ask whether it was paid). It buys one try at SSH, not access`,
	}, nil
}

func (g *Gate) checkSSHPay(r *http.Request, cred, ip string) (claims, error) {
	token, preimage, hasPre := strings.Cut(strings.TrimSpace(cred), ":")
	c, err := g.sign.verify(token)
	if err != nil || c.Kind != "sshpay" {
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
	if g.sshPaidLevel(c) < g.ssh.Level(c.Acct, net, now) {
		return claims{}, errLoginLevel
	}
	key := sshSpentKey(c.ID)
	if g.spent.has(key) {
		return claims{}, errReplay
	}
	if hasPre {
		raw, err := hex.DecodeString(preimage)
		want, err2 := hex.DecodeString(c.PaymentHash)
		got := sha256.Sum256(raw)
		if err != nil || err2 != nil || len(raw) != 32 || subtle.ConstantTimeCompare(got[:], want) != 1 {
			return claims{}, errBadProof
		}
	} else {
		pay, err := g.invoices.getFor(c.PaymentHash, time.Unix(c.Expires, 0), now, true)
		switch {
		case err == errLookupBusy || err == errNoLookup || (err != nil && err != lightning.ErrNotFound):
			return claims{}, &busyError{http.StatusServiceUnavailable, 2 * time.Second, "cannot ask the node right now; retry shortly, or send the preimage"}
		case err != nil || !pay.Paid:
			return claims{}, errUnpaid
		case pay.ReceivedSat < c.PriceSats || !amountMatches(pay, c.PriceSats):
			return claims{}, errUnderpaid
		}
	}
	hashKey := "sshpay-hash:" + c.PaymentHash
	if g.spent.has(hashKey) {
		return claims{}, errReplay
	}
	if err := g.spent.use(key, time.Unix(c.Expires, 0), now); err != nil {
		return claims{}, err
	}
	if err := g.spent.use(hashKey, time.Unix(c.Expires, 0), now); err != nil {
		return claims{}, err
	}
	g.sshPay.drop(c.ID)
	return c, nil
}

func (g *Gate) sshPaidLevel(c claims) int {
	lvl := c.Level
	if c.PriceSats <= 0 || g.sshPrice(LoginBaseLevel) <= 0 {
		return lvl
	}
	for l := LoginMaxLevel; l > lvl; l-- {
		if g.sshPrice(l) <= c.PriceSats {
			return l
		}
	}
	return lvl
}
