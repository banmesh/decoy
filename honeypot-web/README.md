# Honeypot stack: Traefik -> ModSecurity CRS (WAF) -> nginx honeypot, with CrowdSec

```
Internet -> Traefik (+ crowdsec-bouncer) -> honeypot-waf:8080 -> honeypot:80 -> 127.0.0.1:8081 (responder)
                                                                      |
                 honeypot-logs/access.log -> CrowdSec (honeypot parser -> honeypot-bait / honeypot-hit)
                 waf-logs/audit.log       -> CrowdSec (modsecurity-audit parser -> modsecurity-* scenarios)
```

## Files

| File | Goes to |
|---|---|
| `docker-compose.yml` | your stack directory |
| `nginx.conf` | next to the compose file (mounted into `honeypot`) |
| `waf/realip.conf` | next to the compose file (mounted into `honeypot-waf` as `/etc/nginx/conf.d/zz-realip.conf`) |
| `traefik/honeypot.yml` | Traefik dynamic config directory (file provider) |
| `crowdsec/acquis.d/honeypot.yaml` | `/etc/crowdsec/acquis.d/` (honeypot access log) |
| `crowdsec/acquis.d/honeypot-waf.yaml` | `/etc/crowdsec/acquis.d/` (WAF JSON audit log) |
| `crowdsec/parsers/s01-parse/honeypot-logs.yaml` | `/etc/crowdsec/parsers/s01-parse/` |
| `crowdsec/parsers/s01-parse/modsecurity-audit.yaml` | `/etc/crowdsec/parsers/s01-parse/` |
| `crowdsec/scenarios/*.yaml` | `/etc/crowdsec/scenarios/` |
| `crowdsec/profiles.yaml` | `/etc/crowdsec/profiles.yaml` (merge with yours; honeypot profiles go first) |
| `logrotate-honeypot` | `/etc/logrotate.d/honeypot` (fix the paths) || copy to `.env` (ports and names for the optional traps) |
| `crowdsec/optional/acquis.d/*.yaml` | `/etc/crowdsec/acquis.d/` (only for the traps you enable) |
| `crowdsec/optional/parsers/s00-raw/*.yaml` | `/etc/crowdsec/parsers/s00-raw/` (honeyports only) |
| optional TLS fingerprint proxy (Go) |
| `hardening/` (host hardening script for Debian/Ubuntu/RHEL-family, see its README), `firewall/*` (nft and iptables variants, systemd unit) | see the optional sections below |
| `crowdsec/optional/scenarios/*.yaml` | `/etc/crowdsec/scenarios/` (same) |

## Fake logins

The responder in `nginx.conf` imitates these products. The pages are fingerprint-level only (titles, form
field names, status codes, JSON shapes); there are no vendor logos, CSS or scripts. Every login attempt
returns a believable "wrong password" answer, and the request body (and `Authorization` header) is logged.

| Product | What a scanner sees |
|---|---|
| Proxmox VE | login page; `POST /api2/json/access/ticket` and `/api2/extjs/...` -> 401 `{"data":null}`; `/api2/json/version` -> 401 |
| OPNsense | login page (`usernamefld` / `passwordfld`); bad login -> "Username or Password is incorrect"; `/api/core/...` etc. -> 401 |
| pfSense | login page; `/index.php` bad login -> "Username or Password incorrect" |
| Nextcloud | `/index.php/login`; `/status.php` JSON (version 28.0.4); `/remote.php/dav/`, `/ocs/` -> 401 with `WWW-Authenticate: Basic realm="Nextcloud"` |
| Grafana | `/login` (POST -> 401 JSON); `/api/health`; `/api/user`, `/api/search` ... -> 401 |
| Jenkins | `/jenkins/login`; `POST /j_spring_security_check` -> 302 `/loginError`; `/script`, `/api/json` -> 403; `X-Jenkins` header |
| phpMyAdmin | `/phpmyadmin/`, `/pma/`, `/mysql/`, `/myadmin/`, `/dbadmin/` (any case); bad login -> "Cannot log in to the MySQL server" |
| Portainer | `POST /api/auth` -> 422 "Invalid credentials"; `/api/system/status` |
| WordPress | `/wp-login.php`, `/xmlrpc.php` (as before) |
| Generic | `/.env`, `/.git/config`, `/.git/HEAD`, `/admin`, `/administrator` (as before) |

**Which product answers on `/`:** it is chosen by hostname (the `map $host $root_app` block at the top of
`nginx.conf`): `pve.` / `proxmox.` -> Proxmox, `opnsense.` / `fw.` / `firewall.` -> OPNsense, `pfsense.`,
`cloud.` / `nextcloud.`, `grafana.` / `metrics.`, `jenkins.` / `ci.`, `pma.` / `phpmyadmin.` / `db.`,
`portainer.` / `docker.`. Any other host (raw IPs, unknown names) gets the plain "It works" page. Real
routers in Traefik win over the catch-all, so a hostname that is a real service stays a real service. Edit the
regexes if one of those names is yours.

Shared paths: `/login` defaults to Grafana, `/index.php` defaults to pfSense (the hostname overrides both).

To use the hostnames, point e.g. `pve.itxworks.com` at the server (or use a wildcard DNS record): the
wildcard certificate in `traefik/honeypot.yml` already covers `*.itxworks.com`. Scanners that hit the raw IP
see "It works" on `/`, but still get the right pages on the product-specific paths above.

Adding another product: copy one of the `/__hp_<name>` blocks in `nginx.conf` together with its
`/__hp_<name>_post` twin (the page, and the answer to a POST, which needs its own location because the
content type differs), add a hostname line to the `map`, and add its API paths. Avoid `$` and single quotes
inside the returned HTML, because nginx interpolates `$` and would end the string at `'`.

## Before first start

1. **WAF tag.** The compose file pins `owasp/modsecurity-crs:4.3.0-nginx-alpine-202406090906`, the image
   `waf/realip.conf` was written for. Your audit logs showed the container actually runs CRS 4.25.2, so check
   what you really pull and keep the overlay either way.
2. **Subnets.** `nginx.conf` trusts `172.30.0.0/24` (your `proxy` network) and `172.31.50.0/24`
   (`honeypot-int`, pinned in the compose file). Check yours with `docker network inspect proxy | grep Subnet`.
3. **Log directory ownership.** `honeypot-logs` must be `root:root 755` (the honeypot starts as root with all
   capabilities dropped, so it cannot override permissions); `waf-logs` must be owned by the WAF uid (101).
4. **CrowdSec container mounts:**
   `./honeypot-logs -> /var/log/honeypot:ro` and `./waf-logs -> /var/log/modsec:ro`.
5. **Canary values.** Replace the AWS key and git token in the fake `.env` / `.git/config` with canary tokens
   (e.g. canarytokens.org) so you get an alert if someone uses what they scraped. Don't commit them to a public
   repo: secret scanners flag `AKIA...` / `ghp_...` patterns.

## Upgrading from the first version of this stack

- **WAF error log is dead.** The CRS nginx image sends no `ModSecurity:` lines to the error log, so the old
  `modsecurity-nginx-error.yaml` parser and the `source: docker` WAF acquisition never saw anything. Remove
  the `modsecurity-nginx-error.yaml` mount from your CrowdSec compose and add `modsecurity-audit.yaml` instead.
  The docker socket mount is no longer needed for this (keep it if you use it elsewhere).
- Replace `acquis.d/honeypot-waf.yaml` (same file name, new content: it reads the audit file) and add the
  `waf-logs` mount.
- Replace all five `modsecurity-*.yaml` scenarios: they now match on `rule_ids`, not `rule_id`.
- Replace `honeypot-bait.yaml` (new login/API paths) and `nginx.conf` (new pages, `auth` field in the log).
- Restart CrowdSec, then `cscli parsers list` / `cscli scenarios list` should show the `local/` entries.
- The hub's `crowdsecurity/modsecurity` parser (Apache format, filters on `program == 'modsecurity'`) does not
  match the new label (`modsecurity-audit`), so nothing is counted twice.

## How the ModSecurity scenarios work

One audit entry lists all rule hits of one request, and CrowdSec cannot split one line into several events.
`modsecurity-audit.yaml` therefore collects every rule ID into one field, `rule_ids = ",920350,920451,"`
(leading and trailing comma), and each scenario tests a rule family with `rule_ids contains ',942'`:
941 XSS, 942 SQLi, 932 RCE, 913 scanners; `aggressive` = 8 distinct rule sets in 10 seconds from any family.
Because every scenario uses `distinct: rule_ids`, the same request pattern repeated over and over (for example a
scanner that always trips 920350 + 920451) counts once, so protocol noise alone does not trigger a ban.
`scanner` and `rce` have `capacity: 1`, so they fire on the second distinct rule set within their window.

## Optional: more coverage on a cheap VPS (firewall honeyports + trapd)

Neither needs more than a few MB of RAM. Use one or both.

### 1. Firewall honeyports (no daemon at all)
Log new connections to ports where nothing legitimate listens (SMB, RDP, VNC, databases, Docker API, SNMP ...).
The kernel does the work; CrowdSec reads the log and your existing **firewall bouncer** bans.

Pick **one** backend (both together would log every hit twice): **nftables** (`honeyports.nft`) or **iptables**
(`honeyports-iptables.sh`, also covers ip6tables; works with iptables-nft and legacy iptables).

* **iptables:** `sudo ALLOW="203.0.113.5" firewall/honeyports-iptables.sh apply` (set `TCP_PORTS` / `UDP_PORTS` the same way, or edit
  the variables at the top). Safe to re-run; `remove` undoes it, `show` lists the rules. It adds a `HONEYPORT` chain with LOG rules and
  one jump at the top of `INPUT`. To survive reboots use `netfilter-persistent save`, or `firewall/honeyports.service` (a systemd
  oneshot that runs after Docker).
* **nftables:** steps below.

1. (nftables) Edit the two port sets in `firewall/honeyports.nft` (remove every port a real service on this host uses),
   fill `allow4` / `allow6` with your own addresses, then `nft -c -f firewall/honeyports.nft && nft -f firewall/honeyports.nft`.
   To keep it after a reboot, include it from `/etc/nftables.conf`. It only sees traffic addressed to the host itself;
   published Docker ports are forwarded and are not affected.
2. Get the lines into a file (same for both backends, the log format is identical): copy `firewall/rsyslog-honeyports.conf` to `/etc/rsyslog.d/20-honeyports.conf` and restart
   rsyslog, and `firewall/logrotate-honeyports` to `/etc/logrotate.d/honeyports`.
   Without rsyslog (default on some minimal images) use the `journalctl` block in `acquis.d/honeyports.yaml`.
3. CrowdSec: install `crowdsec/optional/acquis.d/honeyports.yaml`, `parsers/s00-raw/honeyport-raw.yaml`,
   `parsers/s01-parse/honeyport-logs.yaml` and `scenarios/honeyport-scan.yaml` (the `honeyport_scan` profile is already
   in `profiles.yaml`). If CrowdSec runs in Docker, mount `/var/log/honeyports.log` read-only into it.

A ban needs hits on **3+ different trap ports within a minute** (12 h ban). A single hit never bans: TCP SYNs and UDP
packets can be spoofed, and a one-packet rule would let anyone get an innocent address banned. That is also why this
profile has no `notifications:` line: do not feed it to a shared blocklist. Your own allowlist still applies.

## Verify

```bash
docker compose up -d
curl -k https://yourhost/.env                         # fake .env
tail -n1 honeypot-logs/access.log                     # "ip" must be the real client, not 172.x
curl -k -H 'Host: pve.itxworks.com' https://yourhost/ # Proxmox login page
curl -k "https://yourhost/?id=1'%20OR%20'1'='1"       # should appear in waf-logs/audit.log
cscli explain --file ./honeypot-logs/access.log --type honeypot -v
cscli explain --file ./waf-logs/audit.log --type modsecurity-audit -v
cscli alerts list; cscli decisions list               # test from a different IP, not your own
```

## Things to know

- **Client IP is the weak spot.** If `ip` in `access.log` is a 172.x address, CrowdSec's default private-range
  whitelist silently drops it: no bans, no errors. The honeypot reads the X-Forwarded-For chain; the WAF reads
  X-Real-IP via `waf/realip.conf`. Both showed the real address in the logs you sent.
- **Spoofed headers.** Do not set `forwardedHeaders.trustedIPs` to public ranges on the Traefik entrypoints.
- **Bouncer side effect.** Once banned, an IP gets a 403 from Traefik and stops reaching the honeypot, so you
  stop collecting follow-ups (e.g. credential attempts after a `.env` probe). A 72h ban on the first bait hit
  means one attempt per attacker; lengthen or shorten in `profiles.yaml` as you prefer.
- **Credentials in logs.** POSTed usernames/passwords and `Authorization` headers land in `access.log`. Keep the
  logs private (the `.gitignore` already excludes them).
- **WAF is DetectionOnly** so attackers keep interacting. Switch `MODSEC_RULE_ENGINE=On` to block at anomaly
  score 10.

## What was tested (locally, not on your server)

- ban on connect: unit tests for the policy and the notifier, and a live run of the whole chain on loopback with injected public-source packets: tlsfp passive -> reputation -> a real CrowdSec LAPI. Listed addresses with a validated handshake (one of them with the hello split into 3 out-of-order segments) got a 24 h ban; an unlisted address that visited 25 times, a forged hello without a handshake and a forged hello with a wrong acknowledgement number got nothing. Not tested: the firewall bouncer picking the decision up (that part is the standard CrowdSec chain), a real NIC, Docker.
- tlsfp passive mode: unit tests, fuzzers (`FuzzParsePacket`, `FuzzScanStream`, `FuzzPassiveEngine`) and live loopback tests, see "Passive mode" above.
- tlsfp: unit and end-to-end tests with `-race` (including the shared connection cap, the per-IP limit, no goroutine started over the cap, malformed hellos), Go fuzz targets `FuzzParseHandshake`, `FuzzFingerprints`, `FuzzReadHello` (run `go test -fuzz FuzzReadHello -fuzztime 5m` in `tlsfp/`; about 1.4M executions without a finding), real curl/Python clients, CrowdSec parser + `File()` scenario on sample logs. `firewall/connlimit.sh` was tested live on localhost with both nft and iptables (limit, per-source independence, release, allowlist), not from a remote host. Not tested: Docker build, Traefik behind PROXY protocol, JA4 part c against a published vector.

Honeyports: both backends were loaded on a live kernel here: the nft table and the iptables/ip6tables chain logged a real connection to a trap port, the allowlist and re-apply/remove worked (one INPUT jump, clean removal), and the real kernel lines fired `honeyport-scan` through the parser. Not tested: reboot persistence, rsyslog, journald.

- `nginx.conf` on a real nginx 1.28.0 build (with realip): config check, then 58 requests through the front
  server covering every page, API stub, POST failure answer, content type, redirect and header listed above;
  every access-log line parsed as valid JSON with POST bodies and the Basic-auth header captured.
- `honeypot-bait`: 37 requests (24 bait, 13 not) against CrowdSec 1.8.2, all classified as intended.
- `modsecurity-audit` parser and the five scenarios: 4 real audit lines from your WAF (correct source IP,
  URI and `rule_ids`, no scenario fires, as expected for 920xxx-only noise) plus 32 synthetic transactions
  (each scenario fires for exactly the intended IP; repeated protocol noise and a clean entry do not).

