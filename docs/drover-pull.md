# Optional Drover pull client (off by default)

The wall can connect out to a Drover control plane: register once with
a group install token, fetch a signed config about once a minute
(`POST /v1/config`), and record spent-token hashes on the shared store
(`POST /v1/spent`). Drover never opens inbound webhooks to the instance
and never holds client keys.

The client is off until `drover.url` is set.

```json
"drover": {
  "url": "https://127.0.0.1:8406",
  "token_file": "/etc/spikes402/group.token",
  "instance_id": "web-1",
  "site": "shop-a",
  "technology": "compose",
  "ca_pin": "sha256:…",
  "ca_cert": "/etc/spikes402/drover-tls-cert.pem",
  "signing_key_file": "/etc/spikes402/drover-signing.key",
  "pull_interval": "1m"
}
```

`token_file` and `signing_key_file` are mode 0600. Their contents are
never printed or logged. For `https`, `ca_cert` (PEM of Drover's leaf
or issuing CA) and `ca_pin` (`sha256:` digest of the leaf certificate
DER, as printed by `drover serve --tls-auto`) are both required. The
TLS private key is never shown. A wrong certificate is refused.

## Link-cut defenses

- **Monotonic version.** A signed config older than the last good one
  is rejected.
- **Expiry and prudent mode.** When `expires_at` has passed, or Drover
  is unreachable and the last good config has expired, the wall keeps
  serving the last good settings under tight invoice and challenge
  caps, with protection still on (never fail open) and without applying
  `ssh_gate` changes. It does not retry invoices in a loop.
- **Local `ssh_gate` confirm-or-revert.** A change starts a timer in
  the brick (default five minutes, or `ssh_gate_revert_after` on the
  signed config). If no one confirms locally, the previous `ssh_gate`
  is restored, even if Drover is down.
- **Pinned TLS.** The wall trusts only `ca_cert` and checks the leaf pin on every connection.

The last good signed config is stored in `state_dir/drover-last-good.json`.
