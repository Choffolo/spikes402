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
  "verify_keys_file": "/etc/spikes402/drover-verify.keys",
  "pull_interval": "1m"
}
```

`token_file` is mode 0600 and is never printed or logged. Signed
configs are Ed25519 signatures from Drover. The brick holds only
public keys (`verify_keys` and/or `verify_keys_file`, PEM or one
32-byte hex key per line). More than one key is allowed so a rotation
can overlap: add the new public key to every brick, replace Drover's
private key, then drop the old public key after in-flight configs have
expired. The brick cannot sign. `signing_key_file` (the old shared HMAC
key) is no longer used.

`drover.url` must be `https`; a plain `http` URL is refused. `ca_cert`
(PEM of Drover's leaf or issuing CA) and `ca_pin` (`sha256:` digest of
the leaf certificate DER, as printed by `drover serve --tls-auto`) are
both required. TLS and signing keys are never shown. A wrong
certificate is refused.

## Link-cut defenses

- **Instance and group.** A signed config is only applied if its
  `instance_id` is this wall, and (once the group is known, from
  registration or the last good config) if its `group_id` matches too.
- **Monotonic version.** A signed config older than the last good one
  is rejected.
- **Expiry and prudent mode.** When `expires_at` has passed, or Drover
  is unreachable and the last good config has expired, the wall keeps
  serving the last good settings under tight invoice and challenge
  caps, with protection still on (never fail open) and without applying
  `ssh_gate` changes. It does not retry invoices in a loop.
  A pause (`settings.paused`, slow mode: see the README) in force stays
  in force in prudent mode; prudent mode never lifts protection.
- **Local `ssh_gate` confirm-or-revert.** A change starts a timer in
  the brick (default five minutes, or `ssh_gate_revert_after` on the
  signed config). If no one confirms locally, the previous `ssh_gate`
  is restored, even if Drover is down.
- **Pinned TLS.** The wall trusts only `ca_cert` and checks the leaf pin on every connection.

The last good signed config is stored in `state_dir/drover-last-good.json`.

## Pause and its difficulty

`settings.paused` turns slow mode on or off (see "Pause" in the README),
and `settings.paused_pow_difficulty` (1 to 40 bits, default 32 when
unset) sets how hard the puzzle is while paused. Only an operator can
change either; an AI actor is refused. Revert the same way (`paused`
`false`). A pause in force stays in force in prudent mode.

Upgrade the walls before you send `paused_pow_difficulty`. A wall older
than this field cannot verify the signature of a config that carries it
and keeps its last good config (it fails closed, nothing is applied).

## Shared spent-token store

When the pull client is on, `POST /v1/spent` is the authoritative
spent-token store (the hash of the token id, never the plaintext).
If Drover is unreachable, redemption fails closed with a clear error
and the local store is not written, so there is no double spend when
Drover returns and no new invoice is issued for that failure. The
local store is used only when no shared store is configured
(single-replica mode).

The Drover-side operator guide (Ed25519 key setup and rotation, first
real-install checklist, spent-store monitoring, known gaps) is
[INSTALLATIONS.md in Choffolo/drover](https://github.com/Choffolo/drover/blob/main/docs/INSTALLATIONS.md).

