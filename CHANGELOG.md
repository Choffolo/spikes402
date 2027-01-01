# Changelog

## Unreleased

### Fixed

- A Lightning payment is given back after an origin error only when no
  response byte has yet been written to the client. Proof-of-work is
  consumed on the first try.
- A trailing-slash redirect no longer uses up the credential for that
  page. The credential still unlocks only that resource.
- The 402 excerpt is at most 10% of the page text, and never longer than
  `max_chars`.

## 0.9.0 - 2027-01-01

- Optional local `protection_floor` (off by default, config file only).
  A signed Drover config, the dashboard, or the admin API that would go
  below the floor is applied with each offending value clamped to the
  floor, and a warning is logged per field. The dashboard and
  `/.spikes402/wall-status` show the clamp count. The wall reports the
  floor to Drover in `X-Spikes402-Floor`. `pow_seconds_per_sat` is
  not covered by the floor. An SSH confirm-or-revert cannot restore a
  price below `min_price_sats`. Under `slow_mode: "keep"`, autopilot
  restore never unpauses.
- **Security.** A signed Drover config can no longer choose
  `ssh_gate.helper`. The helper runs privileged (directly or via
  `sudo -n`), so it comes only from the local config file. A signed
  config whose helper differs from the local path, including path
  tricks, is rejected as a whole and the last good config stays.
  Drover may still change `ssh_gate` price and `allow_seconds`, and
  may turn the knock off. Enabling `ssh_gate` still needs the local
  file. There is no signed field for sudo usage or helper arguments.
  **Upgrade:** before upgrading, make sure every wall's local
  `ssh_gate.helper` matches what Drover sends. Walls that got
  `ssh_gate` only from Drover lose SSH knocking until a local helper
  is set. A stored last-good config with a different helper still
  applies its other settings (including a pause); prudent mode then
  tightens the current caps and never loosens them.
- Optional Lightning-only mode: `"pow_enabled": false` makes L402 the only
  way through on protected paths, MCP routes, login routes and the SSH
  gate. Default installs are unchanged. When an invoice cannot be issued,
  the answer is `503` with `Retry-After`, never a puzzle and never free.
  Invoice limits are not relaxed. Login needs `login_price`; SSH needs
  `ssh_gate.price`. Incompatible PoW-only settings are refused at startup.
  `pow_enabled` is config-file only.

[Compare with v0.8.1](https://github.com/Choffolo/spikes402/compare/v0.8.1...v0.9.0)

## 0.8.1

- **Security.** The MCP gate treats a JSON-RPC body as a free discovery
  call only when every top-level key is exactly `jsonrpc`, `id`, `method`,
  or `params`, and each key appears at most once. A repeated key, a
  different spelling of one of those keys, or any other key is not free:
  it is charged the highest price on the route, the same as a body the
  proxy will not trust. A tool name that matches a configured tool only
  by case or by surrounding whitespace is charged that tool's price, and
  the token is bound to the configured name. A method value that only
  matches `tools/call` after case-folding or trimming is opaque and
  costs that same ceiling.

[Compare with v0.8.0](https://github.com/Choffolo/spikes402/compare/v0.8.0...v0.8.1)

## 0.8.0

- A signed Drover config applies `bot_policies` and `mcp` settings
  atomically on the wall (#115). Verified search engines can receive a
  free pass; impostors still receive 402. `free_discovery` and
  `tool_prices` apply on the configured `mcp_routes`.
- Security toolchain upgrades: Go 1.27.5 and `golang.org/x/net` v0.64.0
  (addressing GO-2026-7039, GO-2026-7051, GO-2026-7052).

[Compare with v0.7.0](https://github.com/Choffolo/spikes402/compare/v0.7.0...v0.8.0)

## 0.7.0

- **MCP routes.** `mcp_routes` gates a Streamable HTTP endpoint one JSON-RPC
  call at a time. Discovery methods stay free and still count against
  `challenges_per_minute`; they never create an invoice. `tools/call` and
  anything else need one payment or one proof-of-work bound to that method
  and tool. A batch, or a body the proxy cannot read, costs the highest
  configured price. `spikes402-mcp-client` is a local stdio bridge (not the
  admin server). `demo-origin` serves a small read-only `/mcp`.
- The admin dashboard can give Googlebot, Bingbot, DuckDuckBot and Applebot
  a free pass, each off by default. Only a verified crawler gets it; an
  impostor still follows the class policy.

[Compare with v0.6.0](https://github.com/Choffolo/spikes402/compare/v0.6.0...v0.7.0)

## 0.6.0

- The wall knows its own version: release images are built with the tag
  (`v0.6.0` and later), local builds say `dev`. It is sent to Drover at
  registration and on every pull (the existing `version` field, so older
  Drover servers keep working), shown on `/.spikes402/wall-status`, and
  logged at startup. Drover shows it per wall.

[Compare with v0.5.0](https://github.com/Choffolo/spikes402/compare/v0.5.0...v0.6.0)

## 0.5.0

- **Behaviour change:** `paused` no longer serves protected paths free.
  It is now slow mode: the proof-of-work gets much harder for everyone
  (`paused_pow_difficulty`, default 32 bits, up to 40), no invoices are
  created, the puzzle does not start by itself, it stays valid for 24
  hours, and the 402 page says why. The difficulty can be set in the
  config file, the dashboard, or a signed Drover config
  (`settings.paused_pow_difficulty`; upgrade the walls first, see
  `docs/drover-pull.md`). Prudent mode keeps a pause in force.
- Autopilot for walls managed by Drover: what the wall does on its own
  when the link to Drover is lost (three failed pulls in a row, or an
  expired config). `autopilot.mode` is `keep` (default: the last good
  config, as before), `pause` (slow mode) or `adapt` (slow mode, the
  difficulty follows load between `min_bits` and `max_bits`, 32 to 40 by
  default, back to `min_bits` after `max_hours`, 6 by default; the load
  baseline is at least 10 requests per minute). Set in the
  config file, the dashboard, or a signed Drover config
  (`settings.autopilot`; upgrade the walls first). The autopilot is undone
  when a valid signed config arrives. A failed pull no longer re-applies
  the last good config, so a local change made while the link is down
  stays until Drover is back.
- The slow-mode 402 page checks a small status endpoint
  (`GET /.spikes402/wall-status`, cookie-free, cacheable for 15 s) about
  every 30 s and reloads itself after two answers in a row that say the
  puzzle got easier.

[Compare with v0.4.0](https://github.com/Choffolo/spikes402/compare/v0.4.0...v0.5.0)

## 0.4.0

First release that can talk to Drover. The pull client is off until
`drover.url` is set, so a v0.3.0 installation that leaves it off sees
no behaviour change.

- Optional outbound Drover pull client (off by default): the wall
  registers with a group token and fetches a signed config about once
  a minute.
- Ed25519 signed configs. The brick holds only public keys
  (`verify_keys` / `verify_keys_file`).
- When the pull client is on and the shared spent-token store is
  unreachable, redemption fails closed with HTTP 503.
- A signed config is applied only if it is meant for this
  `instance_id` and `group_id` (see #99).
- `drover.url` must be `https`. A plain `http` URL is refused.

[Compare with v0.3.0](https://github.com/Choffolo/spikes402/compare/v0.3.0...v0.4.0)
