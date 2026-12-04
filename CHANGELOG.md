# Changelog

## 0.4.0 (unreleased)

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
- **Behaviour change:** `paused` no longer serves protected paths free.
  It is now slow mode: the proof-of-work gets much harder for everyone
  (`paused_pow_difficulty`, default 32 bits, up to 40), no invoices are
  created, the puzzle does not start by itself, it stays valid for 24
  hours, and the 402 page says why. The difficulty can be set in the
  config file, the dashboard, or a signed Drover config
  (`settings.paused_pow_difficulty`; upgrade the walls first, see
  `docs/drover-pull.md`). Prudent mode keeps a pause in force.

[Compare with v0.3.0](https://github.com/Choffolo/spikes402/compare/v0.3.0...HEAD)
