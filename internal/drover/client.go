package drover

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Choffolo/spikes402/internal/version"
)

// Client is the outbound pull client. It never logs the install token
// or any key material.
type Client struct {
	cfg     Config
	token   string
	pubs    []ed25519.PublicKey
	store   *Store
	httpc   *http.Client
	now     func() time.Time
	groupID string
	// Allow, if set, refuses a verified config before it is stored as
	// last good. The last good config stays in force.
	Allow func(SignedConfig) error
	// FloorHeader, if set, is sent as X-Spikes402-Floor on every pull.
	// Older Drover servers ignore unknown headers.
	FloorHeader string
}

// ErrIncompatible is a verified signed config this wall must not apply.
var ErrIncompatible = errors.New("drover: signed config is incompatible with this wall")

// OpenClient reads the install token and public verify keys and builds a Client.
// Secrets and keys are not logged.
func OpenClient(cfg Config, stateDir string) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	token, err := readSecretFile(cfg.TokenFile)
	if err != nil {
		return nil, fmt.Errorf("drover token_file: %w", err)
	}
	pubs, err := LoadVerifyKeys(cfg.VerifyKeys, cfg.VerifyKeysFile)
	if err != nil {
		return nil, err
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
	c := &Client{cfg: cfg, token: token, pubs: pubs, store: st, httpc: httpc, now: time.Now}
	if last, ok := st.LastGood(); ok {
		c.groupID = last.GroupID
	}
	return c, nil
}

// Store returns the last-good / revert store.
func (c *Client) Store() *Store { return c.store }

// Register once with the group token. A 409 (already registered) is success.
func (c *Client) Register() error {
	body := map[string]any{"token": c.token, "instance_id": c.cfg.InstanceID, "version": version.String()}
	if c.cfg.Site != "" {
		body["site"] = c.cfg.Site
	}
	if c.cfg.Technology != "" {
		body["technology"] = c.cfg.Technology
	}
	code, raw, err := c.post("/v1/register", body)
	if err != nil {
		return err
	}
	if code == http.StatusCreated || code == http.StatusConflict {
		var resp struct {
			GroupID string `json:"group_id"`
		}
		if json.Unmarshal(raw, &resp) == nil && resp.GroupID != "" {
			c.groupID = resp.GroupID
		}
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
		"version":         version.String(),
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
	if !Verify(sc, c.pubs) {
		return Decision{Reason: "bad signature"}, ErrBadSignature
	}
	if c.Allow != nil {
		if err := c.Allow(sc); err != nil {
			d := Decision{Reason: err.Error()}
			if last, ok := c.store.LastGood(); ok {
				d.Config = last
				if c.store.PrudentNeeded(c.now()) {
					d.Prudent = true
					d.Config.Settings = PrudentSettings(last.Settings)
					d.Reason = err.Error() + ", last good expired (prudent mode)"
				}
			}
			return d, fmt.Errorf("%w: %v", ErrIncompatible, err)
		}
	}
	return c.store.Accept(sc, c.pubs, c.cfg.InstanceID, c.groupID)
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
	if c.FloorHeader != "" && path == "/v1/config" {
		req.Header.Set("X-Spikes402-Floor", c.FloorHeader)
	}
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
