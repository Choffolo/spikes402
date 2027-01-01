package drover

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Choffolo/spikes402/internal/persist"
)

func testSigner(t *testing.T) (ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub
}

func signed(t *testing.T, priv ed25519.PrivateKey, ver int, exp time.Time, gate *SSHGate) SignedConfig {
	t.Helper()
	price := 2
	sc := SignedConfig{
		GroupConfig: GroupConfig{
			Version:   ver,
			ExpiresAt: exp,
			Settings:  Settings{PriceSats: &price, SSHGate: gate},
		},
		GroupID:    "shop-a",
		InstanceID: "web-1",
		Alg:        sigAlg,
	}
	return resign(t, priv, sc)
}

func resign(t *testing.T, priv ed25519.PrivateKey, sc SignedConfig) SignedConfig {
	t.Helper()
	sc.Alg = sigAlg
	msg, err := payload(sc)
	if err != nil {
		t.Fatal(err)
	}
	sc.Sig = hex.EncodeToString(ed25519.Sign(priv, msg))
	return sc
}

func pubs(pub ed25519.PublicKey) []ed25519.PublicKey { return []ed25519.PublicKey{pub} }

func accept(s *Store, sc SignedConfig, keys []ed25519.PublicKey) (Decision, error) {
	return s.Accept(sc, keys, "web-1", "shop-a")
}

func TestAcceptMonotonicExpiryAndPrudent(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	start := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	st.now = func() time.Time { return start }
	priv, pub := testSigner(t)

	d, err := accept(st, signed(t, priv, 1, start.Add(time.Hour), nil), pubs(pub))
	if err != nil || d.Prudent || d.Config.Version != 1 {
		t.Fatalf("v1: %+v %v", d, err)
	}
	if _, err := accept(st, signed(t, priv, 0, start.Add(time.Hour), nil), pubs(pub)); err != ErrStaleVersion {
		t.Fatalf("older: %v", err)
	}
	bad := signed(t, priv, 2, start.Add(time.Hour), nil)
	bad.Sig = "00"
	if _, err := accept(st, bad, pubs(pub)); err != ErrBadSignature {
		t.Fatalf("sig: %v", err)
	}

	st.now = func() time.Time { return start.Add(2 * time.Hour) }
	_, err = accept(st, signed(t, priv, 2, start.Add(time.Hour), nil), pubs(pub))
	if err != ErrExpired {
		t.Fatalf("expired pull: %v", err)
	}
	d = st.Unreachable()
	if !d.Prudent || (d.Config.Settings.Paused != nil && *d.Config.Settings.Paused) {
		t.Fatalf("prudent after expiry: %+v", d)
	}
	if d.Config.Settings.MaxInvoicesPerMinute == nil || *d.Config.Settings.MaxInvoicesPerMinute != PrudentMaxInvoicesPerMinute {
		t.Fatalf("tight caps: %+v", d.Config.Settings)
	}
}

func TestSSHRevertUnconfirmed(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	start := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	st.now = func() time.Time { return start }
	priv, pub := testSigner(t)
	old := &SSHGate{Helper: "/usr/local/bin/spikes402-ssh-allow", AllowSeconds: 60}
	if _, err := accept(st, signed(t, priv, 1, start.Add(time.Hour), old), pubs(pub)); err != nil {
		t.Fatalf("v1: %v", err)
	}
	neu := &SSHGate{Helper: "/usr/local/bin/spikes402-ssh-allow", AllowSeconds: 30}
	sc := signed(t, priv, 2, start.Add(time.Hour), neu)
	sc.SSHGateRevertAfter = "1s"
	sc = resign(t, priv, sc)
	d, err := accept(st, sc, pubs(pub))
	if err != nil || !d.SSHChanged {
		t.Fatalf("v2: %+v %v", d, err)
	}
	if _, did := st.TickRevert(start); did {
		t.Fatal("too early")
	}
	got, did := st.TickRevert(start.Add(2 * time.Second))
	if !did || got == nil || got.AllowSeconds != 60 {
		t.Fatalf("revert: did=%v gate=%+v", did, got)
	}
	last, ok := st.LastGood()
	if !ok || last.Settings.SSHGate == nil || last.Settings.SSHGate.AllowSeconds != 60 {
		t.Fatalf("last after revert: %+v", last.Settings.SSHGate)
	}
}

func TestSSHConfirmStopsRevert(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	start := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	st.now = func() time.Time { return start }
	priv, pub := testSigner(t)
	old := &SSHGate{Helper: "/usr/local/bin/spikes402-ssh-allow", AllowSeconds: 60}
	if _, err := accept(st, signed(t, priv, 1, start.Add(time.Hour), old), pubs(pub)); err != nil {
		t.Fatalf("v1: %v", err)
	}
	neu := &SSHGate{Helper: "/usr/local/bin/spikes402-ssh-allow", AllowSeconds: 30}
	sc := signed(t, priv, 2, start.Add(time.Hour), neu)
	sc.SSHGateRevertAfter = "1s"
	sc = resign(t, priv, sc)
	if _, err := accept(st, sc, pubs(pub)); err != nil {
		t.Fatalf("v2: %v", err)
	}
	st.ConfirmSSH()
	if _, did := st.TickRevert(start.Add(time.Minute)); did {
		t.Fatal("confirmed change should not revert")
	}
}

func TestPullTLSPinAndWrongCert(t *testing.T) {
	priv, pub := testSigner(t)
	dir := t.TempDir()
	goodCert, goodTLS := mustCert(t, "good")
	badCert, badTLS := mustCert(t, "bad")
	var regBody, pullBody map[string]any
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/register", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&regBody)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"group_id":"shop-a","instance_id":"web-1"}`))
	})
	var floorHdr string
	mux.HandleFunc("POST /v1/config", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&pullBody)
		floorHdr = r.Header.Get("X-Spikes402-Floor")
		sc := signed(t, priv, 1, time.Now().Add(time.Hour), nil)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(sc)
	})
	good := httptest.NewUnstartedServer(mux)
	good.TLS = goodTLS
	good.StartTLS()
	defer good.Close()
	bad := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	bad.TLS = badTLS
	bad.StartTLS()
	defer bad.Close()

	tok := filepath.Join(dir, "group.token")
	goodPEM := filepath.Join(dir, "good.pem")
	mustWrite(t, tok, "dvg1_test")
	mustWrite(t, goodPEM, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: goodCert})))

	cfg := Config{
		URL:        good.URL,
		TokenFile:  tok,
		InstanceID: "web-1",
		CAPin:      PinOfDER(goodCert),
		CACertFile: goodPEM,
		VerifyKeys: []string{hex.EncodeToString(pub)},
	}
	c, err := OpenClient(cfg, filepath.Join(dir, "state"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := c.Register(); err != nil {
		t.Fatalf("register: %v", err)
	}
	c.FloorHeader = "min_price_sats=5;slow_mode=keep"
	d, err := c.Pull(0, "")
	if err != nil || d.Config.Version != 1 {
		t.Fatalf("pull good: %+v %v", d, err)
	}
	// The wall reports its version, using only fields Drover already knows
	// (Drover rejects unknown fields).
	known := map[string]bool{"token": true, "instance_id": true, "site": true, "technology": true,
		"version": true, "running_version": true, "status": true, "error": true}
	for name, sent := range map[string]map[string]any{"register": regBody, "pull": pullBody} {
		if sent["version"] != "dev" {
			t.Fatalf("%s version = %v, want dev in tests", name, sent["version"])
		}
		for k := range sent {
			if !known[k] {
				t.Fatalf("%s sent unknown field %q", name, k)
			}
		}
	}
	if floorHdr != "min_price_sats=5;slow_mode=keep" {
		t.Fatalf("floor header %q", floorHdr)
	}

	cfg.URL = bad.URL
	cfg.CAPin = PinOfDER(goodCert) // pin of the other cert
	c2, err := OpenClient(cfg, filepath.Join(dir, "state2"))
	if err != nil {
		t.Fatalf("open2: %v", err)
	}
	if err := c2.Register(); err == nil {
		t.Fatal("wrong certificate should be rejected")
	}

	cfg.URL = good.URL
	cfg.CAPin = PinOfDER(badCert)
	c3, err := OpenClient(cfg, filepath.Join(dir, "state3"))
	if err != nil {
		t.Fatalf("open3: %v", err)
	}
	if err := c3.Register(); err == nil {
		t.Fatal("mismatched pin should be rejected")
	}
}

func TestConfigOffByDefault(t *testing.T) {
	var c *Config
	if c.Enabled() {
		t.Fatal("nil should be off")
	}
	if (&Config{}).Enabled() {
		t.Fatal("empty url should be off")
	}
}

func TestSharedSpentRejectsDouble(t *testing.T) {
	_, pub := testSigner(t)
	dir := t.TempDir()
	spent := map[string]struct{}{}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/spent", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Hash string `json:"hash"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if _, ok := spent[req.Hash]; ok {
			w.WriteHeader(http.StatusConflict)
			return
		}
		spent[req.Hash] = struct{}{}
		w.WriteHeader(http.StatusCreated)
	})
	srv, der := startTLSTestServer(t, mux)
	c, err := OpenClient(testClientConfig(t, dir, srv.URL, der, pub), filepath.Join(dir, "st"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	local := &memSpent{}
	sh := &SharedSpent{Local: local, Client: c}
	rec := persistRec("pay:abcd")
	if err := sh.Persist(rec); err != nil {
		t.Fatalf("first: %v", err)
	}
	if err := sh.Persist(rec); err != ErrAlreadySpent {
		t.Fatalf("second: %v", err)
	}
}

func TestForgedConfigRejected(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	start := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	st.now = func() time.Time { return start }
	priv, pub := testSigner(t)
	other, _ := testSigner(t)
	good := signed(t, priv, 1, start.Add(time.Hour), nil)
	if _, err := accept(st, good, pubs(pub)); err != nil {
		t.Fatalf("genuine: %v", err)
	}
	forged := signed(t, other, 2, start.Add(time.Hour), nil)
	if _, err := accept(st, forged, pubs(pub)); err != ErrBadSignature {
		t.Fatalf("forged: %v", err)
	}
	// Rotation: a second listed key can verify its own signatures,
	// but an unlisted key still cannot.
	_, extra := testSigner(t)
	listed := []ed25519.PublicKey{pub, extra}
	if _, err := accept(st, signed(t, priv, 3, start.Add(time.Hour), nil), listed); err != nil {
		t.Fatalf("rotated list, original key: %v", err)
	}
	if _, err := accept(st, forged, listed); err != ErrBadSignature {
		t.Fatalf("unlisted key still forged: %v", err)
	}
}

func TestBrickHasNoSigningCapability(t *testing.T) {
	typ := reflect.TypeOf(Config{})
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		n := strings.ToLower(f.Name + " " + f.Tag.Get("json"))
		if strings.Contains(n, "signing_key") || strings.Contains(n, "private") || f.Name == "SigningKeyFile" {
			t.Fatalf("brick config must not hold a signing key: %s", f.Name)
		}
	}
	var c Client
	if _, ok := any(&c).(interface {
		Sign(SignedConfig) (SignedConfig, error)
	}); ok {
		t.Fatal("Client must not sign")
	}
	if _, ok := any(&Store{}).(interface {
		Sign(SignedConfig) (SignedConfig, error)
	}); ok {
		t.Fatal("Store must not sign")
	}
	// LoadVerifyKeys must refuse a private-key PEM.
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if _, err := LoadVerifyKeys([]string{string(pemBytes)}, ""); err == nil {
		t.Fatal("private key PEM must be refused")
	}
}

func TestSharedSpentUnreachableFailsClosed(t *testing.T) {
	_, pub := testSigner(t)
	dir := t.TempDir()
	tok := filepath.Join(dir, "group.token")
	mustWrite(t, tok, "dvg1_test")
	// Nothing listening: the shared store is configured but unreachable.
	der, _ := mustCert(t, "unused")
	mustWrite(t, filepath.Join(dir, "ca.pem"), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	c, err := OpenClient(Config{
		URL:        "https://127.0.0.1:1",
		TokenFile:  tok,
		InstanceID: "web-1",
		CAPin:      PinOfDER(der),
		CACertFile: filepath.Join(dir, "ca.pem"),
		VerifyKeys: []string{hex.EncodeToString(pub)},
	}, filepath.Join(dir, "st"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	local := &memSpent{}
	sh := &SharedSpent{Local: local, Client: c}
	rec := persistRec("pay:abcd")
	if err := sh.Persist(rec); !errors.Is(err, ErrSpentUnreachable) {
		t.Fatalf("unreachable: %v", err)
	}
	if local.n != 0 {
		t.Fatalf("local store written on outage: %d", local.n)
	}
	// A later attempt still does not mark the token spent locally
	// (no double spend when the shared store returns).
	if err := sh.Persist(rec); !errors.Is(err, ErrSpentUnreachable) {
		t.Fatalf("second unreachable: %v", err)
	}
	if local.n != 0 {
		t.Fatalf("local store written on retry: %d", local.n)
	}
}

func TestSharedSpentLocalOnlyWhenUnconfigured(t *testing.T) {
	local := &memSpent{}
	sh := &SharedSpent{Local: local}
	if err := sh.Persist(persistRec("pay:only-local")); err != nil {
		t.Fatalf("local: %v", err)
	}
	if local.n != 1 {
		t.Fatalf("expected one local write, got %d", local.n)
	}
}

type memSpent struct{ n int }

func (m *memSpent) Persist(rec persist.SpentRecord) error {
	m.n++
	return nil
}

func persistRec(id string) persist.SpentRecord {
	return persist.SpentRecord{ID: id, Expires: time.Now().Add(time.Hour).Unix()}
}

func mustWrite(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func mustCert(t *testing.T, cn string) ([]byte, *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost", "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyBytes, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	_ = sha256.Sum256(der)
	return der, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
}

func TestAcceptRejectsOtherInstanceAndGroup(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	start := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	st.now = func() time.Time { return start }
	priv, pub := testSigner(t)
	if _, err := accept(st, signed(t, priv, 1, start.Add(time.Hour), nil), pubs(pub)); err != nil {
		t.Fatalf("own v1: %v", err)
	}

	other := signed(t, priv, 2, start.Add(time.Hour), nil)
	other.InstanceID = "web-2"
	price := 1
	other.Settings.PriceSats = &price
	other = resign(t, priv, other)
	if _, err := accept(st, other, pubs(pub)); err != ErrWrongInstance {
		t.Fatalf("other instance: %v", err)
	}
	last, ok := st.LastGood()
	if !ok || last.InstanceID != "web-1" || last.Version != 1 {
		t.Fatalf("last-good should stay web-1 v1, got v%d id=%q ok=%v", last.Version, last.InstanceID, ok)
	}
	if last.Settings.PriceSats == nil || *last.Settings.PriceSats != 2 {
		t.Fatalf("price should stay 2, got %+v", last.Settings.PriceSats)
	}

	otherGroup := signed(t, priv, 99, start.Add(time.Hour), nil)
	otherGroup.GroupID = "shop-b"
	otherGroup = resign(t, priv, otherGroup)
	if _, err := accept(st, otherGroup, pubs(pub)); err != ErrWrongGroup {
		t.Fatalf("other group: %v", err)
	}
	last, ok = st.LastGood()
	if !ok || last.GroupID != "shop-a" || last.Version != 1 {
		t.Fatalf("last-good should stay shop-a v1, got %+v ok=%v", last, ok)
	}

	if _, err := st.Accept(signed(t, priv, 2, start.Add(time.Hour), nil), pubs(pub), "", "shop-a"); err != ErrWrongInstance {
		t.Fatalf("empty instance id: %v", err)
	}
}

func TestPullAllowExpiredIsPrudent(t *testing.T) {
	priv, pub := testSigner(t)
	dir := t.TempDir()
	start := time.Now()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/register", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"group_id":"shop-a","instance_id":"web-1"}`))
	})
	n := 0
	mux.HandleFunc("POST /v1/config", func(w http.ResponseWriter, r *http.Request) {
		n++
		var sc SignedConfig
		if n == 1 {
			sc = signed(t, priv, 1, start.Add(time.Hour), nil)
		} else {
			sc = signed(t, priv, 2, start.Add(time.Hour), &SSHGate{Helper: "/usr/bin/true", AllowSeconds: 30})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(sc)
	})
	srv, der := startTLSTestServer(t, mux)
	c, err := OpenClient(testClientConfig(t, dir, srv.URL, der, pub), filepath.Join(dir, "st"))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Register(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Pull(0, ""); err != nil {
		t.Fatal(err)
	}
	c.now = func() time.Time { return start.Add(2 * time.Hour) }
	c.Allow = func(SignedConfig) error { return errors.New("helper differs") }
	d, err := c.Pull(1, "ok")
	if !errors.Is(err, ErrIncompatible) || !d.Prudent {
		t.Fatalf("expired incompatible: prudent=%v err=%v", d.Prudent, err)
	}
	last, ok := c.Store().LastGood()
	if !ok || last.Version != 1 {
		t.Fatalf("last good moved: %+v", last)
	}
}

func TestPullRejectsOtherInstance(t *testing.T) {
	priv, pub := testSigner(t)
	dir := t.TempDir()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/register", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"group_id":"shop-a","instance_id":"web-1"}`))
	})
	mux.HandleFunc("POST /v1/config", func(w http.ResponseWriter, r *http.Request) {
		sc := signed(t, priv, 1, time.Now().Add(time.Hour), nil)
		sc.InstanceID = "web-2"
		sc = resign(t, priv, sc)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(sc)
	})
	srv, der := startTLSTestServer(t, mux)
	c, err := OpenClient(testClientConfig(t, dir, srv.URL, der, pub), filepath.Join(dir, "st"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := c.Register(); err != nil {
		t.Fatalf("register: %v", err)
	}
	if c.groupID != "shop-a" {
		t.Fatalf("group id from register: %q", c.groupID)
	}
	if _, err := c.Pull(0, ""); err != ErrWrongInstance {
		t.Fatalf("pull other instance: %v", err)
	}
	if _, ok := c.Store().LastGood(); ok {
		t.Fatal("last-good should not be recorded for a foreign instance")
	}
}

func startTLSTestServer(t *testing.T, h http.Handler) (*httptest.Server, []byte) {
	t.Helper()
	der, tlsCfg := mustCert(t, "test")
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = tlsCfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, der
}

func testClientConfig(t *testing.T, dir, rawURL string, certDER []byte, pub ed25519.PublicKey) Config {
	t.Helper()
	tok := filepath.Join(dir, "group.token")
	pemPath := filepath.Join(dir, "ca.pem")
	mustWrite(t, tok, "dvg1_test")
	mustWrite(t, pemPath, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})))
	return Config{
		URL:        rawURL,
		TokenFile:  tok,
		InstanceID: "web-1",
		CAPin:      PinOfDER(certDER),
		CACertFile: pemPath,
		VerifyKeys: []string{hex.EncodeToString(pub)},
	}
}

func TestPrudentKeepsPauseInForce(t *testing.T) {
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	start := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	st.now = func() time.Time { return start }
	priv, pub := testSigner(t)
	on := true
	sc := signed(t, priv, 1, start.Add(time.Hour), nil)
	sc.Settings.Paused = &on
	if _, err := accept(st, resign(t, priv, sc), pubs(pub)); err != nil {
		t.Fatalf("paused config: %v", err)
	}
	st.now = func() time.Time { return start.Add(2 * time.Hour) }
	d := st.Unreachable()
	if !d.Prudent || d.Config.Settings.Paused == nil || !*d.Config.Settings.Paused {
		t.Fatalf("a cut link lifted the pause: %+v", d)
	}
}

// The signed JSON is encoding/json of the Settings struct. Field order
// has to match Drover's struct or a good signature will not verify.
func TestSettingsJSONMatchesDrover(t *testing.T) {
	wantTags := []string{
		"price_sats", "prices", "protect", "pow_seconds_per_sat",
		"challenges_per_minute", "paused", "paused_pow_difficulty",
		"autopilot", "max_invoices_per_minute", "max_pending_invoices",
		"login_invoice_limits", "ssh_gate", "bot_policies", "mcp",
	}
	typ := reflect.TypeOf(Settings{})
	if typ.NumField() != len(wantTags) {
		t.Fatalf("Settings has %d fields, want %d", typ.NumField(), len(wantTags))
	}
	for i, name := range wantTags {
		tag, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
		if tag != name {
			t.Fatalf("field %d json name %q, want %q", i, tag, name)
		}
	}
	if got := jsonNames(BotPolicy{}); !reflect.DeepEqual(got, []string{"action", "price_multiplier"}) {
		t.Fatalf("BotPolicy tags: %v", got)
	}
	if got := jsonNames(MCPSettings{}); !reflect.DeepEqual(got, []string{"free_discovery", "tool_prices"}) {
		t.Fatalf("MCPSettings tags: %v", got)
	}
	botAction := reflect.TypeOf(BotPolicy{}.Action)
	if botAction.Kind() != reflect.String {
		t.Fatalf("BotPolicy.Action kind %s", botAction.Kind())
	}
	if reflect.TypeOf(BotPolicy{}.PriceMultiplier).Kind() != reflect.Float64 {
		t.Fatal("BotPolicy.PriceMultiplier is not float64")
	}
	if reflect.TypeOf(MCPSettings{}.FreeDiscovery).String() != "*bool" {
		t.Fatalf("FreeDiscovery type %s", reflect.TypeOf(MCPSettings{}.FreeDiscovery))
	}
	if reflect.TypeOf(MCPSettings{}.ToolPrices).String() != "map[string]int" {
		t.Fatalf("ToolPrices type %s", reflect.TypeOf(MCPSettings{}.ToolPrices))
	}

	price, pows, cpm := 2, 5, 30
	paused := true
	bits, maxInv, maxPend, sshPrice := 32, 10, 20, 3
	free := false
	raw, err := json.Marshal(Settings{
		PriceSats: &price, Prices: map[string]int{"/a": 4}, Protect: []string{"/x"},
		PowSecondsPerSat: &pows, ChallengesPerMinute: &cpm, Paused: &paused,
		PausedPoWDifficulty:  &bits,
		Autopilot:            &Autopilot{Mode: "adapt", MinBits: 32, MaxBits: 40, MaxHours: 6},
		MaxInvoicesPerMinute: &maxInv, MaxPendingInvoices: &maxPend,
		LoginInvoiceLimits: &LoginLimits{
			AccountNetworkOpen: 2, AccountNetworkPerMinute: 6,
			NetworkPerMinute: 20, PerMinute: 60, Open: 500,
		},
		SSHGate: &SSHGate{Helper: "/bin/allow", AllowSeconds: 30, Price: &sshPrice},
		BotPolicies: map[string]BotPolicy{
			"Googlebot": {Action: "free"},
			"impostor":  {Action: "pay", PriceMultiplier: 2},
		},
		MCP: &MCPSettings{FreeDiscovery: &free, ToolPrices: map[string]int{"cheap": 1, "premium": 50}},
	})
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"price_sats":2,"prices":{"/a":4},"protect":["/x"],"pow_seconds_per_sat":5,"challenges_per_minute":30,"paused":true,"paused_pow_difficulty":32,"autopilot":{"mode":"adapt","min_bits":32,"max_bits":40,"max_hours":6},"max_invoices_per_minute":10,"max_pending_invoices":20,"login_invoice_limits":{"account_network_open":2,"account_network_per_minute":6,"network_per_minute":20,"per_minute":60,"open":500},"ssh_gate":{"helper":"/bin/allow","allow_seconds":30,"price":3},"bot_policies":{"Googlebot":{"action":"free"},"impostor":{"action":"pay","price_multiplier":2}},"mcp":{"free_discovery":false,"tool_prices":{"cheap":1,"premium":50}}}`
	if string(raw) != want {
		t.Fatalf("settings JSON:\n%s\nwant:\n%s", raw, want)
	}
	keys, err := objectKeys(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(keys, wantTags) {
		t.Fatalf("JSON key order %v", keys)
	}
}

func TestVerifyBotPoliciesAndMCP(t *testing.T) {
	priv, pub := testSigner(t)
	free := true
	price := 2
	sc := SignedConfig{
		GroupConfig: GroupConfig{
			Version:   4,
			ExpiresAt: time.Now().Add(time.Hour).UTC().Truncate(time.Second),
			Settings: Settings{
				PriceSats: &price,
				BotPolicies: map[string]BotPolicy{
					"Googlebot": {Action: "free"},
					"impostor":  {Action: "pow-only", PriceMultiplier: 1.5},
				},
				MCP: &MCPSettings{
					FreeDiscovery: &free,
					ToolPrices:    map[string]int{"cheap": 1, "premium": 50},
				},
			},
		},
		GroupID: "shop-a", InstanceID: "web-1", Alg: sigAlg,
	}
	sc = resign(t, priv, sc)
	if !Verify(sc, pubs(pub)) {
		t.Fatal("fresh signature did not verify")
	}
	raw, err := json.Marshal(sc)
	if err != nil {
		t.Fatal(err)
	}
	var got SignedConfig
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if !Verify(got, pubs(pub)) {
		t.Fatal("signature did not survive a JSON round trip")
	}
	if got.Settings.BotPolicies["Googlebot"].Action != "free" || got.Settings.MCP == nil || got.Settings.MCP.ToolPrices["premium"] != 50 || got.Settings.MCP.FreeDiscovery == nil || !*got.Settings.MCP.FreeDiscovery {
		t.Fatalf("round trip lost fields: %+v", got.Settings)
	}
	got.Settings.BotPolicies["Googlebot"] = BotPolicy{Action: "block"}
	if Verify(got, pubs(pub)) {
		t.Fatal("tampered bot policy verified")
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	got.Settings.MCP.ToolPrices["premium"] = 1
	if Verify(got, pubs(pub)) {
		t.Fatal("tampered mcp tool price verified")
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	off := false
	got.Settings.MCP.FreeDiscovery = &off
	if Verify(got, pubs(pub)) {
		t.Fatal("tampered free_discovery verified")
	}
}

func jsonNames(v any) []string {
	typ := reflect.TypeOf(v)
	out := make([]string, typ.NumField())
	for i := range out {
		out[i], _, _ = strings.Cut(typ.Field(i).Tag.Get("json"), ",")
	}
	return out
}

func objectKeys(raw []byte) ([]string, error) {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	return readKeys(dec)
}

func readKeys(dec *json.Decoder) ([]string, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errors.New("not an object")
	}
	var keys []string
	for dec.More() {
		tok, err = dec.Token()
		if err != nil {
			return nil, err
		}
		keys = append(keys, tok.(string))
		if err := skipJSON(dec); err != nil {
			return nil, err
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	return keys, nil
}

func skipJSON(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{', '[':
		for dec.More() {
			if d == '{' {
				if _, err := dec.Token(); err != nil {
					return err
				}
			}
			if err := skipJSON(dec); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	default:
		return errors.New("bad delimiter")
	}
}
