package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
)

// ProofHeader is where Post sends a Spikes402 credential. MCP routes
// accept it so an Authorization: Bearer token can be left for the
// upstream server. Get still sends its credential in Authorization.
const ProofHeader = "Spikes402-Authorization"

// Post sends one POST with contentType and body. hdr is copied onto the
// request (Authorization is left as the caller set it). On HTTP 402 the
// body is sent again, unchanged, with the proof in ProofHeader.
//
// When a payment cap is set, the 402 body's price_sats must match the
// invoice amount and fit the per-call cap before anything is paid. The
// session cap is checked in the same place, still before Pay.
func (c *Client) Post(ctx context.Context, rawURL, contentType string, body []byte, hdr http.Header) (*http.Response, error) {
	resp, err := c.post(ctx, rawURL, contentType, body, hdr, "")
	if err != nil || resp.StatusCode != http.StatusPaymentRequired {
		return resp, err
	}
	challenges := ParseChallenges(resp.Header)
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	if c.Mode == ModePay && (c.MaxSatsPerCall > 0 || c.MaxSessionSats > 0) {
		if err := advertisedPrice(raw, challenges, c.MaxSatsPerCall); err != nil {
			return nil, err
		}
	}
	proof, err := c.answer(ctx, challenges)
	if err != nil {
		return nil, err
	}
	retry := rawURL
	if resp.Request != nil && resp.Request.URL != nil {
		retry = resp.Request.URL.String()
	}
	return c.post(ctx, retry, contentType, body, hdr, proof)
}

func (c *Client) post(ctx context.Context, rawURL, contentType string, body []byte, hdr http.Header, proof string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if hdr != nil {
		req.Header = hdr.Clone()
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if proof != "" {
		req.Header.Set(ProofHeader, proof)
	} else {
		req.Header.Del(ProofHeader)
	}
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	if c.Signer != nil {
		if err := c.Signer.Sign(req); err != nil {
			return nil, err
		}
	}
	return c.httpClient(proof).Do(req)
}

// advertisedPrice refuses a 402 whose JSON price_sats is missing, over
// the per-call cap, or different from the invoice. Caps of 0 skip the
// per-call comparison; the invoice is still required to match the price.
func advertisedPrice(raw []byte, challenges []Challenge, maxPerCall int64) error {
	var body struct {
		PriceSats int64 `json:"price_sats"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || body.PriceSats < 1 {
		return errors.New("refusing to pay: 402 body has no price_sats")
	}
	if maxPerCall > 0 && body.PriceSats > maxPerCall {
		return fmt.Errorf("refusing to pay: price is %d sats, over the per-call limit of %d", body.PriceSats, maxPerCall)
	}
	ch, ok := find(challenges, "L402")
	if !ok {
		return errors.New("refusing to pay: 402 offered no invoice")
	}
	sats, err := InvoiceSats(ch.Params["invoice"])
	if err != nil {
		return fmt.Errorf("refusing to pay: %w", err)
	}
	if sats != body.PriceSats {
		return fmt.Errorf("refusing to pay: 402 price_sats is %d but the invoice is %d sats", body.PriceSats, sats)
	}
	return nil
}

// reservePay checks the invoice against the caps and, when a cap is set,
// counts the amount as spent. Call releasePay if Pay then fails. A client
// with no caps returns 0 and does not parse the invoice, so existing
// callers keep working.
func (c *Client) reservePay(invoice string) (int64, error) {
	if c.MaxSatsPerCall <= 0 && c.MaxSessionSats <= 0 {
		return 0, nil
	}
	sats, err := InvoiceSats(invoice)
	if err != nil {
		return 0, fmt.Errorf("refusing to pay: %w", err)
	}
	if sats < 1 {
		return 0, errors.New("refusing to pay: invoice amount is not positive")
	}
	if c.MaxSatsPerCall > 0 && sats > c.MaxSatsPerCall {
		return 0, fmt.Errorf("invoice is %d sats, over the per-call limit of %d", sats, c.MaxSatsPerCall)
	}
	c.payMu.Lock()
	defer c.payMu.Unlock()
	if c.MaxSessionSats > 0 && c.spentSat+sats > c.MaxSessionSats {
		return 0, fmt.Errorf("invoice is %d sats, over the session limit (%d already spent, %d max)", sats, c.spentSat, c.MaxSessionSats)
	}
	c.spentSat += sats
	return sats, nil
}

func (c *Client) releasePay(sats int64) {
	if sats <= 0 {
		return
	}
	c.payMu.Lock()
	c.spentSat -= sats
	if c.spentSat < 0 {
		c.spentSat = 0
	}
	c.payMu.Unlock()
}
