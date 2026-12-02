package drover

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Client is the outbound pull client. It never logs the install token
// or the signing key.
type Client struct {
	cfg   Config
	token string
	key   []byte
	store *Store
	httpc *http.Client
	now   func() time.Time
}

// OpenClient reads secret files and builds a Client. Secrets are not logged.
func OpenClient(cfg Config, stateDir string) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	token, err := readSecretFile(cfg.TokenFile)
	if err != nil {
		return nil, fmt.Errorf("drover token_file: %w", err)
	}
	keyHex, err := readSecretFile(cfg.SigningKeyFile)
	if err != nil {
		return nil, fmt.Errorf("drover signing_key_file: %w", err)
	}
	key, err := hex.DecodeString(keyHex)
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("drover signing_key_file is not a 32-byte hex key")
	}
	st, err := OpenStore(stateDir)
	if err != nil {
		return nil, err
	}
	httpc := &http.Client{Timeout: 15 * time.Second}
	if strings.HasPrefix(strings.ToLower(cfg.URL), "https://") {
		certPEM, err := os.ReadFile(filepath.Clean(cfg.CACertFile))
		if err != nil {
			return nil, fmt.Errorf("drover ca_cert: %w", err)
		}
		tlsCfg, err := TLSConfig(cfg.CAPin, certPEM)
		if err != nil {
			return nil, err
		}
		httpc.Transport = &http.Transport{TLSClientConfig: tlsCfg, Proxy: nil}
	}
	return &Client{cfg: cfg, token: token, key: key, store: st, httpc: httpc, now: time.Now}, nil
}

// Store returns the last-good / revert store.
func (c *Client) Store() *Store { return c.store }

// Register once with the group token. A 409 (already registered) is success.
func (c *Client) Register() error {
	body := map[string]any{"token": c.token, "instance_id": c.cfg.InstanceID}
	if c.cfg.Site != "" {
		body["site"] = c.cfg.Site
	}
	if c.cfg.Technology != "" {
		body["technology"] = c.cfg.Technology
	}
	code, _, err := c.post("/v1/register", body)
	if err != nil {
		return err
	}
	if code == http.StatusCreated || code == http.StatusConflict {
		return nil
	}
	return fmt.Errorf("drover register: HTTP %d", code)
}

// Pull fetches a signed config, verifies it, and records last good.
// status is sent as the previous apply result ("ok", "failed", "prudent").
func (c *Client) Pull(runningVersion int, status string) (Decision, error) {
	req := map[string]any{
		"token":           c.token,
		"instance_id":     c.cfg.InstanceID,
		"running_version": runningVersion,
	}
	if status != "" {
		req["status"] = status
	}
	code, raw, err := c.post("/v1/config", req)
	if err != nil {
		return c.store.Unreachable(), err
	}
	if code != http.StatusOK {
		d := c.store.Unreachable()
		return d, fmt.Errorf("drover config: HTTP %d", code)
	}
	var sc SignedConfig
	if err := json.Unmarshal(raw, &sc); err != nil {
		return Decision{}, err
	}
	return c.store.Accept(sc, c.key)
}

// Spend reports a SHA-256 hash of a spent token id to the shared store.
// The plaintext token is never sent. 409 means another replica already spent it.
func (c *Client) Spend(hash string) error {
	code, _, err := c.post("/v1/spent", map[string]any{
		"token":      c.token,
		"replica_id": c.cfg.InstanceID,
		"hash":       hash,
	})
	if err != nil {
		return err
	}
	if code == http.StatusCreated {
		return nil
	}
	if code == http.StatusConflict {
		return ErrAlreadySpent
	}
	return fmt.Errorf("drover spent: HTTP %d", code)
}

func (c *Client) post(path string, body map[string]any) (int, []byte, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return 0, nil, err
	}
	url := strings.TrimRight(c.cfg.URL, "/") + path
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.httpc.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	return res.StatusCode, raw, err
}

func readSecretFile(path string) (string, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- operator token/signing path
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// WithHTTP is for tests that inject a client (including a custom TLS config).
func (c *Client) WithHTTP(h *http.Client) { c.httpc = h }

// WithTLS is for tests.
func (c *Client) WithTLS(cfg *tls.Config) {
	c.httpc = &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, Proxy: nil}}
}
