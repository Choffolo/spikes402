package drover

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Choffolo/spikes402/internal/persist"
)

func testKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func signed(t *testing.T, key []byte, ver int, exp time.Time, gate *SSHGate) SignedConfig {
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
	}
	out, err := SignHMAC(key, sc)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return out
}

func TestAcceptMonotonicExpiryAndPrudent(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	start := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	st.now = func() time.Time { return start }
	key := testKey(t)

	d, err := st.Accept(signed(t, key, 1, start.Add(time.Hour), nil), key)
	if err != nil || d.Prudent || d.Config.Version != 1 {
		t.Fatalf("v1: %+v %v", d, err)
	}
	if _, err := st.Accept(signed(t, key, 0, start.Add(time.Hour), nil), key); err != ErrStaleVersion {
		t.Fatalf("older: %v", err)
	}
	bad := signed(t, key, 2, start.Add(time.Hour), nil)
	bad.Sig = "00"
	if _, err := st.Accept(bad, key); err != ErrBadSignature {
		t.Fatalf("sig: %v", err)
	}

	st.now = func() time.Time { return start.Add(2 * time.Hour) }
	_, err = st.Accept(signed(t, key, 2, start.Add(time.Hour), nil), key)
	if err != ErrExpired {
		t.Fatalf("expired pull: %v", err)
	}
	d = st.Unreachable()
	if !d.Prudent || d.Config.Settings.Paused == nil || *d.Config.Settings.Paused {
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
	key := testKey(t)
	old := &SSHGate{Helper: "/usr/local/bin/spikes402-ssh-allow", AllowSeconds: 60}
	if _, err := st.Accept(signed(t, key, 1, start.Add(time.Hour), old), key); err != nil {
		t.Fatalf("v1: %v", err)
	}
	neu := &SSHGate{Helper: "/usr/local/bin/spikes402-ssh-allow", AllowSeconds: 30}
	sc := signed(t, key, 2, start.Add(time.Hour), neu)
	sc.SSHGateRevertAfter = "1s"
	sc, err = SignHMAC(key, sc)
	if err != nil {
		t.Fatal(err)
	}
	d, err := st.Accept(sc, key)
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
	key := testKey(t)
	old := &SSHGate{Helper: "/usr/local/bin/spikes402-ssh-allow", AllowSeconds: 60}
	if _, err := st.Accept(signed(t, key, 1, start.Add(time.Hour), old), key); err != nil {
		t.Fatalf("v1: %v", err)
	}
	neu := &SSHGate{Helper: "/usr/local/bin/spikes402-ssh-allow", AllowSeconds: 30}
	sc := signed(t, key, 2, start.Add(time.Hour), neu)
	sc.SSHGateRevertAfter = "1s"
	sc, err = SignHMAC(key, sc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Accept(sc, key); err != nil {
		t.Fatalf("v2: %v", err)
	}
	st.ConfirmSSH()
	if _, did := st.TickRevert(start.Add(time.Minute)); did {
		t.Fatal("confirmed change should not revert")
	}
}

func TestPullTLSPinAndWrongCert(t *testing.T) {
	key := testKey(t)
	dir := t.TempDir()
	goodCert, goodTLS := mustCert(t, "good")
	badCert, badTLS := mustCert(t, "bad")
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/register", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"group_id":"shop-a","instance_id":"web-1"}`))
	})
	mux.HandleFunc("POST /v1/config", func(w http.ResponseWriter, r *http.Request) {
		sc := signed(t, key, 1, time.Now().Add(time.Hour), nil)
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
	keyFile := filepath.Join(dir, "signing.key")
	goodPEM := filepath.Join(dir, "good.pem")
	mustWrite(t, tok, "dvg1_test")
	mustWrite(t, keyFile, hex.EncodeToString(key))
	mustWrite(t, goodPEM, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: goodCert})))

	cfg := Config{
		URL:            good.URL,
		TokenFile:      tok,
		InstanceID:     "web-1",
		CAPin:          PinOfDER(goodCert),
		CACertFile:     goodPEM,
		SigningKeyFile: keyFile,
	}
	c, err := OpenClient(cfg, filepath.Join(dir, "state"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := c.Register(); err != nil {
		t.Fatalf("register: %v", err)
	}
	d, err := c.Pull(0, "")
	if err != nil || d.Config.Version != 1 {
		t.Fatalf("pull good: %+v %v", d, err)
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
	key := testKey(t)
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
	srv := httptest.NewServer(mux)
	defer srv.Close()
	tok := filepath.Join(dir, "group.token")
	keyFile := filepath.Join(dir, "signing.key")
	mustWrite(t, tok, "dvg1_test")
	mustWrite(t, keyFile, hex.EncodeToString(key))
	c, err := OpenClient(Config{URL: srv.URL, TokenFile: tok, InstanceID: "web-1", SigningKeyFile: keyFile}, filepath.Join(dir, "st"))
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
