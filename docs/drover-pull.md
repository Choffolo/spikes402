# Optional Drover pull client (off by default)

The wall can connect out to a Drover control plane: register once with
a group install token, fetch a signed config about once a minute
(`POST /v1/config`), and record spent-token hashes on the shared store
(`POST /v1/spent`). Drover never opens inbound webhooks to the instance
and never holds client keys.

The wall sends its own version (for example `v0.8.0`, or `dev` for a
local build) when it registers and on every pull, so Drover can show
which release each wall runs. It is the same `version` field Drover
already accepts; nothing else is added to the JSON body. When a local
`protection_floor` is set, the pull also sends `X-Spikes402-Floor`
(see below). Older Drover servers ignore unknown headers.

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
- **Pinned `ssh_gate.helper`.** The helper runs privileged (directly
  or via `sudo -n`). Its path comes only from the local config file.
  A signed config whose `ssh_gate.helper` differs from that path,
  including an unclean or rewritten path, is rejected as a whole and
  the last good config stays. The same helper string is accepted.
  Drover may still change `price` and `allow_seconds`, or omit
  `ssh_gate` to turn the knock off. A wall whose local file has no
  `ssh_gate` will not enable the knock from a signed config. There is
  no signed field for sudo usage or helper arguments.
  **Upgrade:** before upgrading, make sure every wall's local
  `ssh_gate.helper` matches what Drover sends. Walls that got
  `ssh_gate` only from Drover lose SSH knocking until a local helper
  is set. A stored last-good config with a different helper still
  applies its other settings, including a pause. If that config has
  expired, prudent mode tightens the caps already in force and never
  loosens them. A pending `ssh_gate` revert whose helper is not the
  local one is discarded at startup.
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

## Autopilot when the link is lost

A wall keeps working on its own when it cannot reach Drover. The admin
chooses how, with `settings.autopilot` in a signed config, or locally
with `autopilot` in the config file or the dashboard:

```json
"autopilot": {"mode": "adapt", "min_bits": 32, "max_bits": 40, "max_hours": 6}
```

- **Lost** means three failed pulls in a row (about three minutes with
  the default `pull_interval`), or an expired last good config. One
  failure is not enough.
- **`keep`** (default): nothing new. The last good config stays in force;
  once it expires, prudent mode tightens the invoice and challenge caps,
  as before.
- **`pause`**: switch to slow mode at `paused_pow_difficulty`, until Drover
  is back or a local admin unpauses.
- **`adapt`**: slow mode, starting at `min_bits` (never below a pause
  already in force). Once a minute the wall compares its 402s per minute
  with the normal rate (the average of the 30 minutes before the link was
  lost, at least 10 requests per minute): above twice the normal rate,
  one bit harder (at most `max_bits`);
  below it, one bit easier (at least `min_bits`); in between, no change.
  After `max_hours` it goes back to `min_bits` and stops adapting. It
  never leaves slow mode on its own.
- **Back** means a valid, unexpired signed config was accepted. The
  autopilot's changes are undone first, then that config is applied, so
  signed values win.
- **Local and Drover.** While the link is up, the signed config is
  applied about once a minute and wins. While it is down, a failed pull
  does not re-apply the last good config, so a local dashboard change
  (including the autopilot mode) stays until Drover is back. Setting the
  mode to `keep` locally undoes the autopilot at once.
- **Safety.** The autopilot never opens a path, never creates more
  invoices, never calls out, and never signs anything. Only a human admin
  can change it (the AI may propose); switching to `keep` or lowering
  `min_bits`, `max_bits` or `max_hours` counts as weakening protection.
  Prudent mode is unchanged and still applies on top: its caps protect
  the node. Redemption still fails closed when the shared spent-token
  store is unreachable.

Upgrade the walls before you send `settings.autopilot`: like
`paused_pow_difficulty`, an older wall cannot verify a config that
carries it and keeps its last good config.

## Protection floor

`protection_floor` is set in the wall's config file, not in a signed
Drover config. When a signed config would go below the floor, the
wall applies it and clamps each offending value to the floor (raise
the price, re-add a protected path, keep slow mode, raise the
slow-mode difficulty and autopilot `min_bits`, force autopilot off
`keep`, turn a `free` bot policy into `block`, cap
`challenges_per_minute`, raise `ssh_gate.price`). Each clamp is
logged. The last good signed config is still recorded.
`pow_seconds_per_sat` is not covered by the floor.
`slow_mode: "keep"` means autopilot restore never unpauses. Ending
slow mode requires editing the local config file (or removing the
saved dashboard override) and restarting the wall. A signed
`paused: false` is clamped as usual.
An SSH confirm-or-revert restores the previous `ssh_gate` only after
the price is clamped to the floor.

The wall reports the floor on `POST /v1/config` as
`X-Spikes402-Floor`, a compact canonical list such as
`min_price_sats=5;protect=%2Fpremium%2F%2A%2A;slow_mode=keep`. Keys are
sorted. Protect patterns are percent-encoded. The header is at most
2048 bytes. The floor holds no secrets. Drover is not required to
read the header; the wall remains the enforcer.

## Lightning-only walls

`pow_enabled` is set in the wall's config file, not in a signed Drover
config. A wall with `"pow_enabled": false` rejects a signed config that
would install a `pow-only` bot policy, `autopilot.mode` `pause` or
`adapt`, or an `ssh_gate` without a Lightning price. The last good config
stays in force. Independently of `pow_enabled`, a signed `ssh_gate`
whose helper is not the local one is also rejected as a whole.

## Bot policies and MCP

`settings.bot_policies` replaces the wall's bot policies. Left out, the
policies already on the wall stay: the config file, a dashboard edit,
or the last signed map. The signed JSON uses `omitempty`, so an empty
map is left out as well. To drop one signed policy, send a map that
does not include it. A named bot's treatment applies only once that bot
is verified; an impostor still gets the class policy, or the default.
One unknown action or a bad price multiplier rejects the whole map, and
the previous policies stay.

`settings.mcp` changes MCP routes the wall already has. It does not add
routes. Left out, the wall's own `mcp_routes` are used, including after
a previous signed overlay. A wall with no `mcp_routes` ignores the object.
Each signed object is applied on those configured routes, not stacked
on the previous overlay.

- `free_discovery` false gates every JSON-RPC method (a session listen
  or close stays free). Left out, or `true`, each route uses its
  configured free methods, or the defaults when the route listed none.
- `tool_prices`, when set, replaces per-tool prices on every MCP route.
  Left out, each route keeps its own prices. Each price must be at least
  1. An empty map clears per-tool prices, so every call costs
  `price_sats`. The signed JSON omits an empty map, the same as leaving
  the field out, so that form keeps each route's own prices. A bad map
  is ignored, and the routes stay as they were.

Upgrade the walls before you send `bot_policies` or `mcp`. An older wall
cannot verify a config that carries them and keeps its last good config.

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

