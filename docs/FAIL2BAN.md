<!-- SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial -->

# Wiring Evelin to fail2ban

Evelin v1.2.0 has its own in-process rate limiter and IP banlist. That's enough for most VPS deployments. If you also want fail2ban-driven iptables rules — for cross-instance bans, longer-term blocks, or coordination with other services — Evelin emits structured journald events that fail2ban can match.

## Why bother with both?

Evelin's in-process limiter:

- **Pros**: zero dependencies, instant reaction, drops connections before they consume server resources.
- **Cons**: state is per-process and wiped on restart; doesn't span multiple Evelin instances on the same host or across hosts.

fail2ban on top of Evelin:

- **Pros**: writes iptables/nftables rules so the kernel drops banned IPs at the network stack (Evelin's process never sees the SYN); state persists across Evelin restarts; can correlate with other services (SSH, web).
- **Cons**: a few hundred millisecond latency before the rule lands; needs configuration; one more moving part.

The two are complementary. Use Evelin's limiter for the inner ring (fast, default-on, no setup) and fail2ban for the outer ring (durable, cross-service, kernel-level).

## What Evelin emits

When the server is configured for `log_format = "json"`, every log line is one JSON object on stderr/journald with these fields. The events relevant to fail2ban:

| `event` field | When | Severity |
|---|---|---|
| `ratelimit_rate` | Per-IP connect rate exceeded; connection dropped at accept | warn |
| `ratelimit_banned` | Already-banned IP attempted to connect; dropped at accept | warn |
| `ratelimit_ban_imposed` | IP just hit the failure threshold; ban now active | warn |
| `handshake_timeout` | Connection didn't complete handshake in time | warn |
| `ratelimit_global` | Global `max_connections` reached | warn |

Example JSON line (formatted for readability — they're single-line in practice):

```json
{
  "timestamp": "2026-05-08T13:50:12.082Z",
  "level": "WARN",
  "target": "evelin_server",
  "fields": {
    "message": "IP banned after repeated handshake failures",
    "peer": "203.0.113.42:53720",
    "event": "ratelimit_ban_imposed"
  }
}
```

For text-format logs (`log_format = "text"`), the same data appears differently:

```
2026-05-08T13:50:12.082Z WARN evelin_server: IP banned after repeated handshake failures peer=203.0.113.42:53720 event="ratelimit_ban_imposed"
```

## Filter

Save as `/etc/fail2ban/filter.d/evelin-server.conf`:

```ini
# Fail2ban filter for Evelin v1.2.0+
#
# Matches structured events the server emits when its in-process
# rate limiter rejects or bans a connection. Wires the kernel-
# level iptables rule on top of Evelin's own banlist for
# defense in depth.

[Definition]

# Match handshake failures and bans from the JSON or text log
# formats. The peer IP is extracted from peer=IP:PORT.

failregex = ^.*event="ratelimit_ban_imposed".*peer=<HOST>:\d+
            ^.*"event":"ratelimit_ban_imposed".*"peer":"<HOST>:\d+"
            ^.*event="handshake_timeout".*peer=<HOST>:\d+
            ^.*"event":"handshake_timeout".*"peer":"<HOST>:\d+"

ignoreregex =

# Read from journalctl directly (preferred when systemd-managed):
journalmatch = _SYSTEMD_UNIT=evelin-server.service
```

## Jail

Save as `/etc/fail2ban/jail.d/evelin-server.local`:

```ini
[evelin-server]
enabled  = true
filter   = evelin-server
backend  = systemd
maxretry = 3
findtime = 600
bantime  = 3600
action   = iptables-multiport[name=evelin, port="2200", protocol=tcp]
```

This says: watch the journald output of `evelin-server.service`; if any source IP triggers 3 ban-imposed-or-handshake-timeout events within 10 minutes, install an iptables rule blocking that IP from port 2200 for an hour.

## Activate

```sh
sudo systemctl restart fail2ban
sudo fail2ban-client status
sudo fail2ban-client status evelin-server
```

You should see `evelin-server` listed as an active jail. To inspect what it's blocking:

```sh
sudo fail2ban-client status evelin-server
# Look at the "Banned IP list" line.
```

To manually unban an IP (e.g. you fat-fingered a fingerprint and got yourself banned):

```sh
sudo fail2ban-client set evelin-server unbanip 203.0.113.42
```

## Tuning

The defaults above are conservative. Adjust based on your traffic:

- **Brute-force-prone server (public-internet-facing):** lower `findtime` to 60 (one minute), raise `bantime` to 86400 (one day) or more.
- **Internal-network-only server:** disable the fail2ban jail entirely; Evelin's in-process limiter is sufficient.
- **Frequent legitimate handshake failures (e.g. operators rotating keys often):** raise `maxretry` to 10, narrow the regex to only match `ratelimit_ban_imposed` (drop `handshake_timeout`).

## Testing the wiring

```sh
# 1. Watch fail2ban's log:
sudo tail -f /var/log/fail2ban.log

# 2. From another machine, fire a flurry of bad handshakes
#    against your server. Easiest: use evelin-client with
#    a wrong fingerprint.

# 3. Within ~30 seconds you should see fail2ban log:
#    "Found <attacker-ip>"
#    "Ban <attacker-ip>"

# 4. Verify the iptables rule:
sudo iptables -L -n | grep <attacker-ip>
```

## What this doesn't help with

- **DDoS at the SYN-flood level.** Once an attacker is sending raw SYN packets faster than the kernel can process them, fail2ban (and Evelin) are downstream of the bottleneck. Use SYN cookies, your provider's DDoS protection, or Cloudflare Spectrum.
- **Distributed attacks from rotating IPs.** A botnet with 10,000 source IPs each making one handshake attempt won't trigger any per-IP threshold. Cross-IP heuristics aren't easy to write without false positives. If you're under this kind of attack, the answer is identity-based authentication at the network edge (mTLS-fronted, IP-allowlist, VPN).
- **Authenticated abuse.** Fail2ban only sees pre-handshake events. If a client successfully authenticates and then misbehaves (excessive `exec` calls, large file copies, fork-bombing the shell), the answer is `[exec]`/`[filecopy]`/`[forward]` allow-list tightening, not fail2ban.

## Honest expectation

Most VPS deployments with the default Evelin v1.2.0 settings (10 failures = 5-minute ban) and fail2ban on top (3 ban-events in 10 min = 1-hour iptables block) handle every brute-force attempt that touches a small server in practice. The remaining attack surface — sophisticated targeted attacks, kernel-level DDoS, post-auth abuse — needs different tools and is out of scope for this doc.
