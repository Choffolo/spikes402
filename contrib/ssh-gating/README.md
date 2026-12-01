# SSH gating (option A)

Off until you set `ssh_gate` in the Spikes402 config. When it is on,
every new SSH connection from the internet first needs an Argon2id
proof-of-work or a Lightning payment. A valid proof asks this helper to
add the client IP to an nftables set for two minutes. **That is the
right to try, not access:** SSH keys (and passwords, if they are on)
are still required. A fail2ban ban wins over a knock. If the proxy or
the helper cannot do its job, no IP is added and SSH stays closed.

Do not turn this on remotely if you have no other way into the machine.

## Install checklist (do not skip or reorder)

1. **Verify the provider console works.** Log in once through the
   provider's web or serial console, *before* port 22 is closed to the
   world. SSH should stay key-only. If the Unix account was created
   with `useradd` and never given a password, OpenSSH will reject even
   a valid key (`Account locked`, password field `!` in `/etc/shadow`).
   Set the hash to `*` (`usermod -p '*' debian`) so the account has no
   password but is not locked. Keep a console password, if you need
   one, off the server.
2. Install the helper, the sudoers rule, the nftables snippet, the
   fail2ban action, and the break-glass script (see below). The
   unprivileged proxy runs the helper as
   `sudo -n /usr/local/sbin/spikes402-ssh-allow`. The watcher is
   optional: it only reports sshd success and failure so a real login
   can reset that account's counter.
3. Set `ssh_gate` in the Spikes402 config and restart the proxy. **Leave
   port 22 open to the world for this step.** Open
   `https://your-site/.spikes402/ssh`, compute the proof (or pay), and
   confirm that SSH with your key works from the same address, and that
   SSH without a key still fails.
4. Only then apply the nftables table (or the UFW `before` rule) that
   default-denies port 22 except for the timed allow set. Keep the
   console session open while you flip it. Test a knock again, then a
   connection after two minutes (it should fail), then break-glass from
   the console.

## Files

| File | Role |
|---|---|
| `spikes402-ssh-allow` | Privileged helper (install to `/usr/local/sbin`, mode 0755, root-owned). The proxy calls `sudo -n` with `<ip> <seconds>` only. |
| `sudoers` | Install as `/etc/sudoers.d/spikes402-ssh` after replacing the user name; check with `visudo -c`. |
| `nftables.conf` | Timed allow/ban/open sets and the input hook (priority −10). Ban is checked before allow and before a break-glass open. Edit `dport 22` if SSH is not on port 22. |
| `spikes402-ssh-ban`, `nft-ssh-ban.conf`, `jail.d-sshd.local` | fail2ban writes the ban set, so a banned address stays blocked after a knock. |
| `spikes402-ssh-watch` | Optional. Reports sshd success/failure to the proxy. Default is `journalctl -fu ssh` (Debian's unit name); on other distributions the unit is often `sshd`. |
| `spikes402-ssh-breakglass` | Console-only: allow one IP, or open port 22, for 15 minutes (nft timeout, no background timer). |

Copy the helper, the ban script, and the break-glass script to
`/usr/local/sbin`. Install `sudoers` as `/etc/sudoers.d/spikes402-ssh`
(replace the user name first). Install the fail2ban action as
`/etc/fail2ban/action.d/nft-ssh-ban.conf` and the jail snippet as
`/etc/fail2ban/jail.d/spikes402-sshd.local`. Apply nftables with:

```sh
nft delete table inet spikes402 2>/dev/null || true
nft -f /path/to/nftables.conf
```

Do not `flush table inet spikes402` before the table exists: that fails
on first start. Re-applying the table (delete, then `nft -f`) drops
any live allows and bans. Existing TCP sessions stay up until they
close.

### UFW

On a host that already uses UFW, keep 80 and 443 as they are and let
this nftables table (priority −10) decide port 22. If you enable UFW
in a container or on a kernel that lacks `xt_LOG` / `xt_limit`, turn
**logging off** first (`ufw logging off`). Otherwise UFW can leave
`INPUT DROP` without loading the 22/80/443 allows.

### Docker

SSH gating is not supported when the proxy runs in Docker (or another
container network). The helper has to change the host's nftables, and
the client IP the proxy sees is often a bridge address, not the
address that will connect to SSH. Run the proxy on the host.

### Config

```json
"ssh_gate": {
  "helper": "/usr/local/sbin/spikes402-ssh-allow",
  "allow_seconds": 120,
  "price": { "base_sats": 10 }
}
```

`price` is optional (off if omitted). SSH invoices use
`login_invoice_limits` and still go through the node guard, so login
and SSH together cannot flood the node. The page is at
`/.spikes402/ssh`. API: `POST /.spikes402/ssh-challenge` and
`ssh-redeem` with `Authorization: PoW …` or `L402 …`, same puzzle
shape as login. The optional watcher posts to
`/.spikes402/ssh-outcome` from loopback only. It reads
`journalctl -fu ssh` by default (Debian); elsewhere the unit is
often `sshd`. The address in each event comes from the sshd log
line (`from <ip> port <n>`).

The client IP is the TCP address, or `client_ip_header` from a
`trusted_proxies` hop. It must be the same address that will connect
to SSH. IPv4 and IPv6 are different holes; the page shows which one
was allowed.

## Break-glass

From the provider console only:

```sh
spikes402-ssh-breakglass allow 203.0.113.9
spikes402-ssh-breakglass open     # 15 minutes (nft timeout)
spikes402-ssh-breakglass status
```

There is no automatic open if Spikes402 is down. That would be fail
open.
