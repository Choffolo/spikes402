package gate

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"math"
	"net/http"
	"strings"

	qrcode "github.com/skip2/go-qrcode"

	"github.com/Choffolo/spikes402/pow"
)

// The page shown to people who open a protected link in a browser.
// No external resources, no external scripts. Two small inline scripts:
// one talks to a WebLN wallet if the browser has one (for example Alby),
// the other runs the proof-of-work puzzle in Web Workers. Without
// JavaScript the page is still the invoice, the QR code and the text.
var page = template.Must(template.New("402").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{with .Preview}}{{with .Title}}{{.}} · {{end}}{{end}}402 Payment Required · Spikes402</title>
<link rel="icon" href="{{.Favicon}}" type="image/svg+xml">
{{with .Preview}}{{with .Description}}<meta name="description" content="{{.}}">
{{end}}{{end}}{{.LD}}
<style>
 body{font-family:system-ui,sans-serif;max-width:46rem;margin:.75rem auto;padding:0 1rem;color:#222;line-height:1.35}
 h1{display:flex;align-items:center;gap:.45rem;font-size:1.35rem;margin:.2rem 0 .35rem}
 h1 .logo{width:1.5em;height:1.5em;flex:none}
 h1 a.logo-link{color:inherit;text-decoration:none;display:flex;flex:none}
 h2{font-size:1.05rem;margin:.15rem 0 .3rem}
 p{margin:.3rem 0}
 code{word-break:break-all;background:#f3f3f3;padding:.15rem .3rem;border-radius:4px;font-size:.8rem}
 img{display:block;margin:.4rem 0;image-rendering:pixelated}
 small{color:#666}
 article{border-left:4px solid #f7931a;padding:.05rem .8rem;margin:.5rem 0;background:#fafafa;font-size:.95rem}
 article h2{margin:.35rem 0 .15rem;font-size:1.05rem}
 article p{margin:.2rem 0}
 .paywall{border-top:1px solid #ddd;margin-top:.6rem;padding-top:.4rem}
 .ways{display:flex;gap:1.25rem;align-items:flex-start;margin:.4rem 0}
 .ways>div{flex:1;min-width:0}
 #wallet-box,#pow-box,#pay-wait{margin:.4rem 0 0}
 #wallet-box button,#pow-box button,a.btn{font:inherit;padding:.35rem .7rem}
 a.btn{display:inline-block;border:1px solid #888;border-radius:4px;background:#f6f6f6;color:inherit;text-decoration:none}
 a.btn:hover{background:#eee}
 #pow-panel{display:flex;flex-wrap:wrap;gap:.75rem;align-items:center;margin:.45rem 0 .2rem}#pow-panel[hidden]{display:none}
 #pow-readout{flex:1;min-width:11rem}
 #pow-rings{width:4.5rem;height:4.5rem;flex:none;overflow:visible}
 #pow-rings .track{fill:none;stroke-linecap:round}
 #pow-rings .r1{stroke:#f7931a;stroke-width:2.6;stroke-dasharray:58 188}
 #pow-rings .r2{stroke:#f7931a;stroke-width:2.1;stroke-dasharray:40 135;opacity:.75}
 #pow-rings .r3{stroke:#222;stroke-width:1.7;stroke-dasharray:24 85;opacity:.4}
 #pow-rings .spin{transform-origin:36px 36px}
 #pow-rings .badge{fill:#fff;opacity:0}
 #pow-rings .check{fill:none;stroke:#222;stroke-width:3;stroke-linecap:round;stroke-linejoin:round;stroke-dasharray:36;stroke-dashoffset:36}
 #pow-rings.is-run .spin-a{animation:pow-spin 2.4s linear infinite}
 #pow-rings.is-run .spin-b{animation:pow-spin 1.6s linear infinite reverse}
 #pow-rings.is-run .spin-c{animation:pow-spin 1.1s linear infinite}
 #pow-rings.is-tick .r1,#pow-rings.is-tick .r2,#pow-rings.is-tick .r3{stroke-width:3.4}
 #pow-rings.is-done .badge{opacity:1}
 #pow-rings.is-done .r1{stroke-dasharray:188 0}#pow-rings.is-done .r2{stroke-dasharray:135 0}#pow-rings.is-done .r3{stroke-dasharray:85 0}
 #pow-rings.is-done .check{stroke-dashoffset:0;transition:stroke-dashoffset .45s ease .1s}
 #pow-count{font-weight:650;font-size:1.15rem;letter-spacing:-.01em;line-height:1.2}
 #pow-count .n{font-variant-numeric:tabular-nums}
 #pow-stats,#pow-rate,#pow-hint{display:block}
 #pow-hint{color:#7a4b00;margin:.15rem 0 0}
 @keyframes pow-spin{to{transform:rotate(360deg)}}
 @media (prefers-reduced-motion:reduce){
  #pow-rings .spin{animation:none!important}
  #pow-rings.is-done .check{transition:none}
 }
 .err{color:#a00}
 .slow{background:#fff8e6;border-left:4px solid #f7931a;padding:.4rem .7rem;margin:.4rem 0}
 @media (max-width:40rem){.ways{flex-direction:column;gap:.5rem}}
</style>
</head>
<body>
<h1>{{.Logo}} An invisible energy wall</h1>
<p>This page is protected by an invisible energy wall built with Bitcoin.
Pay a few sats with the <a href="https://github.com/Choffolo/spikes402#browser-wallet-extension-prototype">Spikes402 extension</a>{{if not .PowOff}},
or solve a math puzzle with your computer&rsquo;s power{{end}}.</p>
{{with .Preview}}<article>
<p><small>A taste of what is behind the energy wall.</small></p>
{{with .Title}}<h2>{{.}}</h2>
{{end}}{{with .Description}}<p>{{.}}</p>
{{end}}{{with .Excerpt}}<p>{{.}}</p>
{{end}}</article>
{{end}}<div class="paywall">
{{if .Slow}}<p class="slow" role="status"><strong>This page takes more energy to open right now.</strong>
The site is in protected mode: access costs computing work, not permission, and it is the same for everyone. It keeps the site safe.
Nothing is wrong with your device or connection. Press the button to start, and let it run, or come back later.</p>
{{end}}<p>This page costs <strong>{{.PriceSats}} {{.SatUnit}}</strong>.</p>
{{if and .PowFirst .Solve (not .PowOff)}}
<h2>Solve the puzzle</h2>
<p>Your browser searches for a number that unlocks this page: about {{.Attempts}} attempts, using your CPU.
<noscript>This needs JavaScript.</noscript></p>
<div id="pow-box" hidden data-challenge="{{.PoW.Challenge}}" data-difficulty="{{.PoW.Difficulty}}" data-worker="{{.WorkerSrc}}"{{if .Slow}} data-slow-bits="{{.PoW.Difficulty}}" data-status="{{.WallStatus}}"{{end}}{{if not .Slow}} data-autostart="1"{{end}}>
  <button type="button" id="pow-go">Solve the puzzle</button>
  <div id="pow-panel" hidden>
    <svg id="pow-rings" viewBox="0 0 72 72" aria-hidden="true">
      <g class="spin spin-a"><circle class="track r1" cx="36" cy="36" r="30"/></g>
      <g class="spin spin-b"><circle class="track r2" cx="36" cy="36" r="21.5"/></g>
      <g class="spin spin-c"><circle class="track r3" cx="36" cy="36" r="13.5"/></g>
      <circle class="badge" cx="36" cy="36" r="15"/>
      <path class="check" d="M25 37.5 32.5 45 48.5 27.5"/>
    </svg>
    <div id="pow-readout">
      <div id="pow-count"></div>
      <small id="pow-stats"></small>
      <small id="pow-rate"></small>
      <small id="pow-hint" aria-live="polite"></small>
    </div>
  </div>
  <p id="pow-msg" role="status"></p>
</div>
{{if .L402}}<p>Tired of waiting? Pay this &rarr;</p>{{end}}
{{with .L402}}
<a href="lightning:{{.Invoice}}"><img src="{{$.QR}}" alt="QR code of the Lightning invoice" width="160" height="160"></a>
<p><code>{{.Invoice}}</code></p>
<p><a class="btn" id="open-wallet" href="lightning:{{.Invoice}}">Open in wallet</a></p>
<p id="pay-wait" hidden data-token="{{.Token}}" data-expires="{{$.ExpiresAt.Unix}}" data-claim="{{.Claim}}">
  <small id="pay-msg" role="status"></small>
</p>
<p id="wallet-box" hidden>
  <button type="button" id="webln-pay" data-invoice="{{.Invoice}}" data-token="{{.Token}}">Pay with one click</button>
  <small id="webln-msg"></small>
</p>
{{else}}
<p>Lightning payments are unavailable right now.</p>
{{end}}
{{else}}
<div class="ways">
{{if and .Solve (not .PowOff)}}<div>
<h2>Solve the puzzle</h2>
<p>Your browser searches for a number that unlocks this page: about {{.Attempts}} attempts, using your CPU.
<noscript>This needs JavaScript.</noscript></p>
<div id="pow-box" hidden data-challenge="{{.PoW.Challenge}}" data-difficulty="{{.PoW.Difficulty}}" data-worker="{{.WorkerSrc}}"{{if .Slow}} data-slow-bits="{{.PoW.Difficulty}}" data-status="{{.WallStatus}}"{{end}}>
  <button type="button" id="pow-go">Solve the puzzle</button>
  <div id="pow-panel" hidden>
    <svg id="pow-rings" viewBox="0 0 72 72" aria-hidden="true">
      <g class="spin spin-a"><circle class="track r1" cx="36" cy="36" r="30"/></g>
      <g class="spin spin-b"><circle class="track r2" cx="36" cy="36" r="21.5"/></g>
      <g class="spin spin-c"><circle class="track r3" cx="36" cy="36" r="13.5"/></g>
      <circle class="badge" cx="36" cy="36" r="15"/>
      <path class="check" d="M25 37.5 32.5 45 48.5 27.5"/>
    </svg>
    <div id="pow-readout">
      <div id="pow-count"></div>
      <small id="pow-stats"></small>
      <small id="pow-rate"></small>
      <small id="pow-hint" aria-live="polite"></small>
    </div>
  </div>
  <p id="pow-msg" role="status"></p>
</div>
</div>
{{end}}<div>
<h2>{{if and .Solve (not .PowOff)}}Or pay{{else}}Pay{{end}} with Lightning</h2>
<p>The <a href="https://github.com/Choffolo/spikes402#browser-wallet-extension-prototype">Spikes402 extension</a> pays in one click, with no account.
Or pay this invoice with any Lightning wallet:</p>
{{with .L402}}
<a href="lightning:{{.Invoice}}"><img src="{{$.QR}}" alt="QR code of the Lightning invoice" width="160" height="160"></a>
<p><code>{{.Invoice}}</code></p>
<p><a class="btn" id="open-wallet" href="lightning:{{.Invoice}}">Open in wallet</a></p>
<p id="pay-wait" hidden data-token="{{.Token}}" data-expires="{{$.ExpiresAt.Unix}}" data-claim="{{.Claim}}">
  <small id="pay-msg" role="status"></small>
</p>
<p id="wallet-box" hidden>
  <button type="button" id="webln-pay" data-invoice="{{.Invoice}}" data-token="{{.Token}}">Pay with one click</button>
  <small id="webln-msg"></small>
</p>
{{else}}
<p>Lightning payments are unavailable right now.</p>
{{end}}
</div>
</div>
{{end}}
<p><small>{{if not .PowOff}}Bots: difficulty {{.PoW.Difficulty}} (~{{.PoW.ExpectedSeconds}}s on one core); details in the <code>WWW-Authenticate</code> headers. {{end}}Expires {{.ExpiresAt.Format "15:04 MST"}}.</small></p>
</div>
<p><small>Protected by <a href="https://github.com/Choffolo/spikes402">Spikes402</a>.{{with .Siege}} <a href="{{.}}">See the siege in real time</a>{{end}}</small></p>
{{.Script}}
</body>
</html>
`))

// weblnJS is the only script on the 402 page. It is written as a raw
// string so the Content-Security-Policy hash matches the bytes the
// browser sees. Invoice and token are read from the button, not
// interpolated here.
const weblnJS = `(function(){
var w=window.webln,box=document.getElementById("wallet-box");
if(!box||!w||typeof w.enable!=="function"||typeof w.sendPayment!=="function")return;
box.hidden=false;
var btn=document.getElementById("webln-pay"),msg=document.getElementById("webln-msg"),busy=false,KEY="spikes402-redeemed";
function say(t,err){msg.textContent=t||"";msg.className=err?"err":""}
function fail(e){
  busy=false;btn.disabled=false;
  var m=(e&&(e.message||e.reason)||e||"")+"";
  say(/reject|denied|cancel|user/i.test(m)?"Payment was cancelled or the wallet was declined. You can still pay the invoice above.":(m||"Payment failed."),"err");
}
function pay(){
  if(busy)return;
  busy=true;btn.disabled=true;say("Requesting payment…");
  Promise.resolve().then(function(){return w.enable()}).then(function(){return w.sendPayment(btn.getAttribute("data-invoice"))}).then(function(res){
    var preimage=((res&&(res.preimage||res.paymentPreimage))||"").toString().replace(/^0x/i,"").replace(/\s/g,"");
    if(!preimage)throw new Error("The wallet did not return a preimage.");
    return fetch(location.href,{headers:{Authorization:"L402 "+btn.getAttribute("data-token")+":"+preimage,"Spikes402-Redeem":"cookie"},credentials:"same-origin",cache:"no-store"}).then(function(r){
      if(r.status!==204)throw new Error("Payment was sent, but the page did not accept it ("+r.status+").");
      try{sessionStorage.setItem(KEY,Date.now())}catch(e){}
      location.replace(location.href);
    });
  }).catch(fail);
}
btn.addEventListener("click",pay);
var last=0;try{last=+sessionStorage.getItem(KEY)||0}catch(e){}
if(Date.now()-last<50000){say("Payment was sent, but the browser did not keep the access cookie. Allow cookies for this site and try again in a minute.",true)}
else pay();
})();`

var weblnHash = base64.StdEncoding.EncodeToString(sha256Sum([]byte(weblnJS)))

// wall.js runs the puzzle in the browser; pow-worker.js is the worker it
// starts, served by the proxy itself (see serveScript). Both are embedded
// so the page needs nothing from outside.
var (
	//go:embed assets/wall.js
	wallJS string
	//go:embed assets/invoice.js
	invoiceJS string
	//go:embed assets/pow-worker.js
	powWorkerJS string
	//go:embed assets/logo.svg
	logoSVG string

	wallHash    = base64.StdEncoding.EncodeToString(sha256Sum([]byte(wallJS)))
	invoiceHash = base64.StdEncoding.EncodeToString(sha256Sum([]byte(invoiceJS)))

	// logoInline sits next to the wall title; logoFavicon is a data URI
	// so the icon needs no extra CSP source (img-src already allows data:).
	logoInline  = template.HTML(inlineLogo(logoSVG))
	logoFavicon = template.URL("data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(logoSVG)))
	// logoHome wraps the mark in a link to the site root. The proxy is
	// self-hosted, so this must be "/", not a hard-coded spikes402.dev
	// URL: on the official demo that is the project homepage; on any
	// other site it is that site's own front page.
	logoHome = template.HTML(`<a href="/" class="logo-link" aria-label="Back to the site">` + string(logoInline) + `</a>`)

	// workerSrc carries a content hash so a new release is never served
	// from an old cached copy.
	workerSrc = WorkerPath + "?v=" + hex.EncodeToString(sha256Sum([]byte(powWorkerJS))[:6])

	// pageCSP: nothing from outside, two known inline scripts, and workers
	// only from this origin.
	pageCSP = "default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'sha256-" + weblnHash + "' 'sha256-" + invoiceHash + "' 'sha256-" + wallHash +
		"'; connect-src 'self'; worker-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
)

// ReservedPrefix is the path prefix the proxy answers itself. Nothing
// under it is subject to protect rules or forwarded to the origin.
const (
	ReservedPrefix = "/.spikes402/"
	WorkerPath     = "/.spikes402/pow-worker.js"
)

func (g *Gate) serveReserved(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case WorkerPath:
		if g.opt.PowDisabled {
			http.NotFound(w, r)
			return
		}
		serveScript(w, r, powWorkerJS)
	case Argon2idWorkerPath:
		if !g.opt.PowDisabled && (g.login != nil || g.sshEnabled()) {
			serveScript(w, r, argon2idWorkerJS)
			return
		}
		http.NotFound(w, r)
	case LoginScriptPath, LoginChallengePath, LoginRedeemPath, LoginInvoicePath:
		g.serveLoginReserved(w, r)
	case SSHPagePath, SSHScriptPath, SSHChallengePath, SSHRedeemPath, SSHInvoicePath:
		g.serveSSHReserved(w, r)
	case ClaimPath:
		g.serveClaim(w, r)
	case WallStatusPath:
		g.serveWallStatus(w, r)
	case StatsPath:
		if g.opt.PublicStats != nil {
			g.opt.PublicStats.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	case SiegePagePath:
		if g.opt.PublicSiege != nil {
			g.opt.PublicSiege.servePage(w, r)
			return
		}
		http.NotFound(w, r)
	case SiegeJSONPath:
		if g.opt.PublicSiege != nil {
			g.opt.PublicSiege.serveJSON(w, r)
			return
		}
		http.NotFound(w, r)
	default:
		http.NotFound(w, r)
	}
}

func serveScript(w http.ResponseWriter, r *http.Request, script string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/javascript; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'")
	h.Set("Cache-Control", "public, max-age=86400")
	if r.Method == http.MethodGet {
		io.WriteString(w, script)
	}
}

// ldJSON is the schema.org markup Google asks for on paywalled pages: the
// page is not free, and the part behind the wall is the ".paywall" block.
// json.Marshal escapes <, > and &, so the text cannot close the script.
func ldJSON(p *Preview) template.HTML {
	type part struct {
		Type        string `json:"@type"`
		Free        bool   `json:"isAccessibleForFree"`
		CSSSelector string `json:"cssSelector"`
	}
	doc := struct {
		Context     string `json:"@context"`
		Type        string `json:"@type"`
		Name        string `json:"name,omitempty"`
		Description string `json:"description,omitempty"`
		Free        bool   `json:"isAccessibleForFree"`
		HasPart     part   `json:"hasPart"`
	}{Context: "https://schema.org", Type: "WebPage", HasPart: part{"WebPageElement", false, ".paywall"}}
	if p != nil {
		doc.Name, doc.Description = p.Title, p.Description
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return ""
	}
	return template.HTML(`<script type="application/ld+json">` + string(b) + `</script>`)
}

func sha256Sum(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

// inlineLogo turns the standalone SVG file into a decorative inline mark
// (no XML declaration, no accessible name — the heading already has the title).
func inlineLogo(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "<?xml") {
		if i := strings.Index(s, "?>"); i >= 0 {
			s = strings.TrimSpace(s[i+2:])
		}
	}
	s = strings.Replace(s, ` role="img"`, "", 1)
	s = strings.Replace(s, ` aria-label="Spikes402"`, ` class="logo" aria-hidden="true"`, 1)
	return s
}

// invoiceQR is a data URI of the Lightning invoice as a QR code.
// Wallets expect upper-case BOLT11 in QR codes (smaller code).
func invoiceQR(invoice string) template.URL {
	png, err := qrcode.Encode(strings.ToUpper("lightning:"+invoice), qrcode.Medium, 256)
	if err != nil {
		return ""
	}
	return template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(png))
}

// WallModePowFirst is the optional 402 layout: the puzzle starts on its
// own, and paying is offered under "Tired of waiting? Pay this →".
const WallModePowFirst = "pow_first"

// siege is the public siege page path, or "" when that view is off.
func writeHTML(w io.Writer, b challengeBody, qr template.URL, powFirst bool, siege string, powOff bool) {
	data := struct {
		challengeBody
		QR         template.URL
		Script     template.HTML
		LD         template.HTML
		Logo       template.HTML
		Favicon    template.URL
		Solve      bool   // the browser can solve this puzzle (not Argon2id)
		Attempts   string // expected attempts, for the page text
		WorkerSrc  string
		Claim      string
		WallStatus string
		SatUnit    string
		PowFirst   bool
		PowOff     bool
		Siege      string
	}{Siege: siege, challengeBody: b, QR: qr, LD: ldJSON(b.Preview), Logo: logoHome, Favicon: logoFavicon, WorkerSrc: workerSrc, Claim: ClaimPath, WallStatus: WallStatusPath, SatUnit: satUnit(b.PriceSats), PowFirst: powFirst, PowOff: powOff}
	var scripts string
	if b.L402 != nil {
		scripts += "<script>" + weblnJS + "</script>\n"
		scripts += "<script>" + invoiceJS + "</script>\n"
	}
	if data.Solve = !powOff && b.PoW.Algorithm != pow.Argon2id; data.Solve {
		data.Attempts = humanCount(math.Exp2(float64(b.PoW.Difficulty)))
		scripts += "<script>" + wallJS + "</script>\n"
	}
	data.Script = template.HTML(scripts)
	page.Execute(w, data)
}

// satUnit is "sat" for a price of 1, and "sats" otherwise.
func satUnit(n int64) string {
	if n == 1 {
		return "sat"
	}
	return "sats"
}

// humanCount writes n roughly: "65 thousand", "34 million".
func humanCount(n float64) string {
	switch {
	case n >= 1e9:
		return fmt.Sprintf("%.3g billion", n/1e9)
	case n >= 1e6:
		return fmt.Sprintf("%.3g million", n/1e6)
	case n >= 1e3:
		return fmt.Sprintf("%.3g thousand", n/1e3)
	}
	return fmt.Sprintf("%.0f", n)
}
