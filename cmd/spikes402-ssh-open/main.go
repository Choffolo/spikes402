// Command spikes402-ssh-open pays the SSH-gating toll (Argon2id or, later,
// a pre-paid flow) so the current address may try SSH. It does not log
// in: your SSH key is still required.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Choffolo/spikes402/pow"
)

func main() {
	base := flag.String("url", "", "site origin, e.g. https://example.com")
	user := flag.String("user", "", "SSH username")
	flag.Parse()
	if *base == "" || *user == "" {
		fmt.Fprintf(os.Stderr, "usage: spikes402-ssh-open -url https://example.com -user debian\n")
		os.Exit(2)
	}
	if err := run(strings.TrimRight(*base, "/"), *user); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(base, user string) error {
	body, _ := json.Marshal(map[string]string{"username": user})
	resp, err := http.Post(base+"/.spikes402/ssh-challenge", "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != 200 {
		return fmt.Errorf("challenge: HTTP %d: %s", resp.StatusCode, bytes.TrimSpace(raw))
	}
	var ch struct {
		Challenge     string `json:"challenge"`
		Algorithm     string `json:"algorithm"`
		Difficulty    int    `json:"difficulty"`
		MemoryMiB     int    `json:"memory_mib"`
		PreAlgorithm  string `json:"precheck_algorithm"`
		PreDifficulty int    `json:"precheck_difficulty"`
	}
	if err := json.Unmarshal(raw, &ch); err != nil || ch.Challenge == "" {
		return fmt.Errorf("bad challenge")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	p := pow.Params{Algorithm: ch.Algorithm, Difficulty: ch.Difficulty, MemoryMiB: ch.MemoryMiB}
	nonce, err := p.Solve(ctx, ch.Challenge)
	if err != nil {
		return err
	}
	pre, err := pow.Params{Algorithm: ch.PreAlgorithm, Difficulty: ch.PreDifficulty}.Solve(ctx, ch.Challenge)
	if err != nil {
		return err
	}
	req, _ := http.NewRequest(http.MethodPost, base+"/.spikes402/ssh-redeem", nil)
	req.Header.Set("Authorization", fmt.Sprintf("PoW %s:%d:%d", ch.Challenge, nonce, pre))
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ = io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if resp.StatusCode != 200 {
		return fmt.Errorf("redeem: HTTP %d: %s", resp.StatusCode, bytes.TrimSpace(raw))
	}
	var out struct {
		OK           bool   `json:"ok"`
		IP           string `json:"ip"`
		AllowSeconds int    `json:"allow_seconds"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || !out.OK {
		return fmt.Errorf("redeem: %s", bytes.TrimSpace(raw))
	}
	fmt.Printf("allowed %s for %ds; SSH key still required\n", out.IP, out.AllowSeconds)
	return nil
}
