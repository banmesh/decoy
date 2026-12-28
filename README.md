# decoy

A config-driven HTTP honeypot responder written in Go, with an optional built-in WAF ([Coraza](https://coraza.io) with the OWASP CRS). It runs behind nginx and serves fake login pages and bait files defined in JSON, reloading them without a restart.

## WAF: inline or classic

CRS detection can run in one of two places. Pick one, otherwise every match is logged twice.

**Inline** (`DECOY_WAF=true`, the default): decoy runs Coraza itself, no WAF container needed.

```
Traefik -> nginx (access log) -> decoy [Coraza + CRS] (:8080)
             |                     |
             +----> CrowdSec <-----+   -> Traefik bouncer
```

**Classic** (`DECOY_WAF=false`): a separate ModSecurity container sits in front of nginx.

```
Traefik -> ModSecurity (CRS) -> nginx (access log) -> decoy (:8080)
                                  |
                               CrowdSec -> Traefik bouncer
```

| | Inline | Classic |
|---|---|---|
| Extra container | none | ModSecurity |
| WAF matches | `"event": "waf"` lines in the decoy log | ModSecurity's own logs |
| Blocks requests | no, detection only | depends on its `SecRuleEngine` setting |
| Memory for decoy | more, see **Inline WAF** | less |

### Switching from classic to inline

1. Set `DECOY_WAF: "true"` and `mem_limit: 384m` on `decoy`.
2. Rebuild: `docker compose up -d --build decoy`.
3. Point Traefik at nginx instead of ModSecurity, and put nginx on the `proxy` network.
4. Change CrowdSec to read the decoy log and parse the `waf` lines. ModSecurity parsers do not match them.
5. Remove the ModSecurity service.

## Inline WAF

- **Detection only.** Responses are the same as without it.
- **Body limit:** the first 64 KiB of a request body is inspected, the same as decoy's own cap. A payload placed after that is not seen.
- **Client IP:** matches carry the address from `X-Real-IP`, so **Client IP** below applies.
- **Log lines:** one `waf` line per request that matched, with every matched rule in `rule_ids` and the highest severity and its message. CRS setup rules and score summaries are left out.
- **`nolog` routes** and static files can still produce `waf` lines.
- **Memory:** in a test with 60 KB POSTs, decoy peaked at about 135 MB with 50 in parallel and 266 MB with 200 (about 23 MB without the WAF).

Custom Coraza rules can be added to `waf/custom-rules.conf`. Both Compose files mount it read-only at `/waf/custom-rules.conf`; Decoy loads it after the bundled CRS at startup, so restart the service after editing. The file may contain Coraza SecLang directives such as:

```apache
SecRule REQUEST_URI "@contains /custom-probe" "id:1000001,phase:1,pass,log,msg:'Custom probe detected',severity:WARNING"
```

Use a unique rule ID of `910000` or higher (the `1000000`–`1999999` range is suitable for custom rules) and include a `msg` action for the match to appear in Decoy's WAF event log. Detection remains audit-only; these rules do not block requests. An unreadable or invalid rules file makes startup fail rather than silently running without the custom rules.

Example line:

```json
{"ts":"2026-12-28T13:56:06Z","event":"waf","ip":"198.51.100.7","host":"pve.example.com","rule_ids":[942100],"severity":"critical","msg":"SQL Injection Attack Detected via libinjection","uri":"/?id=1%27%20OR%20%271%27=%271"}
```

## Network layout

`decoy` sits on an internal network; nginx and Traefik sit on others. The subnets below are Docker defaults for this stack — adjust to your own if you changed them. Get the current values with:

```bash
docker network inspect decoy proxy honeypot-int \
  | jq -r '.[] | "\(.Name)  \(.IPAM.Config[].Subnet)"'
```

| Network | Typical subnet | Containers |
|---|---|---|
| `decoy` | `172.22.0.0/16` | `decoy` (+ nginx, so nginx can reach `decoy:8080`) |
| `honeypot-int` | `172.31.50.0/24` | nginx, plus ModSecurity in the classic setup |
| `proxy` | `172.30.0.0/24` | Traefik |

The request path is:

```
inline:  client -> Traefik (proxy) -> nginx -> decoy (decoy)
classic: client -> Traefik (proxy) -> ModSecurity -> nginx (honeypot-int) -> decoy (decoy)
```

Each hop must append the client IP to `X-Forwarded-For` and must not replace it with its own address. nginx then resolves the real client with `real_ip_*` (see **Client IP** below).


## Layout

```
decoy/
  main.go
  sync.go                 "decoy sync" subcommand
  waf.go                  inline WAF
  internal/               config, log, util
  go.mod
  go.sum
  Dockerfile
  nginx.conf              replacement config for the honeypot nginx
  docker-compose.yml      service to merge into honeypot-web-stack
  skins/
    _common/              routes for every host
      config.json
      templates/login.html
      files/              .env, .git/config, .git/HEAD
    proxmox/config.json   one folder per hostname group
    ...
```

## Install

1. Unzip so that the folder is `/opt/docker/containers/honeypot-web/decoy/`.
2. Back up the current `nginx.conf`, then replace it with `decoy/nginx.conf`.
3. Check the `set_real_ip_from` subnets against your Traefik and WAF networks.
4. Merge `docker-compose.yml` into the stack's compose file and add the `decoy` network to nginx. Keep nginx's existing networks.
5. Start it:

```bash
cd /opt/docker/containers/honeypot-web
docker compose up -d --build
docker compose restart nginx
docker compose logs -f decoy
```

## Check

Run from the host, with your honeypot's public name:

**These requests get you banned.** `/.env` and the login POST match `local/honeypot-bait`, which bans for 72 hours (default setting). Test from an address you can afford to lose or that CrowdSec whitelists, and remove the ban afterwards:

```bash
docker exec <crowdsec-container> cscli decisions delete --ip <your-ip>
```

```bash
curl -i -H 'Host: pve.example.com' https://honeypot.example.com/
curl -i https://honeypot.example.com/.env
curl -i -d 'user=test&password=test' https://honeypot.example.com/login
```

A `Host` header override only works if Traefik routes that name to the honeypot.

Then confirm that the client IP in the nginx access log and in the `decoy` log is the real one, not a Traefik or WAF container. A wrong IP can make CrowdSec ban your own proxy. See **Client IP** below for the fix and verification.

## Client IP

`decoy` logs `r.Header.Get("X-Real-IP")` as `ip`. If nginx (or the WAF) sets `X-Real-IP` to its own address instead of the real client, the log shows a private Docker IP such as `172.31.50.2` — and CrowdSec would then ban your own proxy. Confirm the field is the real client before relying on the bans:

```bash
sudo tail -1 decoy-logs/decoy.log | jq '{ip, xff: .headers["X-Forwarded-For"]}'
```

If `ip` is a private Docker address, configure `real_ip` in the nginx (and WAF) that sits between Traefik and `decoy`.

### nginx.conf

Add before the `server` block (or in the `http` block):

```nginx
# Trust the hops in front of nginx. Use the subnets from `docker network inspect`
# for your stack; the values below match the defaults in "Network layout".
set_real_ip_from 172.30.0.0/24;    # proxy (Traefik)
set_real_ip_from 172.31.50.0/24;   # honeypot-int (WAF/nginx peers)
set_real_ip_from 172.22.0.0/16;    # decoy network
real_ip_header X-Forwarded-For;
real_ip_recursive on;
```

In the `location` that proxies to `decoy`:

```nginx
location / {
    proxy_pass http://decoy:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;            # now the real client
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```
With `real_ip_recursive on`, nginx walks `X-Forwarded-For` from the right, skipping any address in `set_real_ip_from`, and uses the first untrusted IP as `$remote_addr`. `proxy_set_header X-Real-IP $remote_addr` then sends that client IP to `decoy`.

### Classic setup: ModSecurity as a separate container

The WAF is the hop that sets the wrong `X-Real-IP` in that case. Give the WAF the same `set_real_ip_from` block for Traefik's subnet (`172.30.0.0/24`) and make sure it forwards `X-Forwarded-For` unchanged. Changing only the honeypot nginx is not enough — nginx can only forward what the WAF sent.

```bash
# Which containers are on which networks
docker ps --format '{{.Names}}\t{{.Networks}}' | grep -E 'waf|modsec|nginx|traefik|decoy'
```
List all IPs of all running docker containers

```bash
# Reference: https://stackoverflow.com/a/36883565/109747
docker inspect --format='{{.Name}} - {{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' $(docker ps -aq)

# Reference: https://stackoverflow.com/a/63023383/109747
docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}} %tab% {{.Name}}' $(docker ps -aq) \
  | sed 's#%tab%#\t#g' | sed 's#/##g' | sort -t . -k 1,1n -k 2,2n -k 3,3n -k 4,4n
```

If `waf` is a separate container on `honeypot-int`, fix its config, not the honeypot nginx's.

### Traefik forwardedHeaders (optional)

Traefik appends the client IP to `X-Forwarded-For` only for trusted peers. If it appends for every peer, `X-Forwarded-For` can end up with the client IP duplicated (`172.66.147.243, 172.66.147.243`). That is cosmetic — `real_ip_recursive` still resolves it — but you can stop it by listing the WAF/nginx subnet:

```yaml
# traefik.yml
entryPoints:
  websecure:
    forwardedHeaders:
      trustedIPs:
        - 172.31.50.0/24   # honeypot-int (WAF/nginx)
        - 172.22.0.0/16    # decoy
```
### Verify

```bash
docker compose restart nginx
# or: docker exec <nginx-container> nginx -s reload

curl -s https://honeypot.example.com/ > /dev/null
sudo tail -1 decoy-logs/decoy.log | jq '{ip, host, uri, xff: .headers["X-Forwarded-For"]}'
```

Expected: `ip` is the public client address, `xff` still shows the chain. If `ip` is still `172.31.50.2`, the `set_real_ip_from` list is missing the subnet the previous hop is on — re-run `docker network inspect` and add it. Use the public hostname routed through Traefik; `decoy` does not publish port 8080 to the host.


## Configuration

All settings are environment variables. The table shows application defaults; `docker-compose.yml` overrides several of them, including `SKINS_DIR`, `NAMES_FILE`, and `DECOY_LOG_HEADER_ALLOWLIST`.

| Variable | 	Default	 | Meaning |
|:---|:---:|:---|
| SKINS_DIR  | `skins` | Skins directory |
| NAMES_FILE | unset | Path to names.json; unset turns the name list off |
| UNMATCHED	 | ""	| Skin for a listed name that matches no hosts regex: empty = fallback, rotate = a fixed pick per name (changes if skins are added or removed), or a skin name |
| DECOY_LOG_ENABLED |	true | Write request logs to file; false = stdout |
| DECOY_LOG	| /var/log/decoy/decoy.log | Log file path |
| DECOY_LOG_MAX_BYTES |10485760 | Rotate when the active file exceeds this; 0 = no rotation |
| DECOY_LOG_MAX_FILES |5 |	Rotated backups to keep |
| DECOY_LOG_BODY_BYTES |	2048 |	Max body bytes to log; 0 = don't log body |
| DECOY_LOG_HEADERS	| false | Log request headers (`Authorization`, `Cookie`, `Proxy-Authorization` redacted) |
| DECOY_LOG_HEADER_ALLOWLIST | unset | Comma-separated header names to log instead of all; setting it implies headers are logged |
| DECOY_PATH_FALLBACK |	false |	Route unmatched hosts by path across skins |
| DECOY_WAF |	true |	Inline CRS detection; set false with ModSecurity in front |

### Note
`DECOY_LOG_HEADERS=true` logs every request header (with `Authorization`,
`Cookie`, and `Proxy-Authorization` redacted).

To log only a few headers, set `DECOY_LOG_HEADER_ALLOWLIST` to a comma-separated list, for example `User-Agent,Referer,X-Forwarded-For,Content-Type`. A non-empty allowlist enables header logging by itself.

`DECOY_LOG_HEADERS=true` with no allowlist logs the full set. Header names are matched case-insensitively and written in canonical form in the log. But `Authorization`, `Cookie`, and `Proxy-Authorization` are always redacted.

## Skins

Each folder in `skins/` holds a `config.json`.

| Field | Meaning |
|---|---|
| `hosts` | Regexes matched against the hostname, case-insensitive |
| `headers` | Headers added to the skin's responses |
| `routes` | Ordered list, first match wins |
| `default` | Used when no route or file matches. Only `_common`'s default is used |

Route fields:

| Field | Meaning |
|---|---|
| `path` | Regex that must match the whole path |
| `method` | `GET`, `POST`, ... Empty means any |
| `status` | HTTP status, 200 if omitted |
| `headers` | Response headers, override the skin's |
| `file` | Template from `templates/` |
| `body` | Inline body, used when `file` is not set |
| `vars` | Values passed to the template as `.Vars` |
| `nolog` | Do not write a request line for this route |

Request handling has two levels. First, a skin is selected:

1. Host listed in names.json → that skin (match: names), or _common if the name is listed but unassigned (match: fallback)
2. First skin (alphabetical by folder) whose hosts regex matches (match: hosts)
3. If DECOY_PATH_FALLBACK=true: first skin whose route matches the path (match: path)
4. _common

Then, for the selected skin s, a route is resolved:

1. `s`'s routes
2. If DECOY_PATH_FALLBACK=true and no route matched: other skins' routes by path
3. _common's routes
4. Static files: s's files/, then _common/files/
5. _common's default

A skin looks for a template in its own `templates/` first, then in `_common/templates/`.

## zz-default in skins

To send every unknown host, including raw IPs, to one product, add ".*" to the hosts of a skin. Skins are checked alphabetically, so put it in a folder that sorts last, such as zz-default, or it will take over hosts meant for later skins.

```json
{
  "hosts": [".*"],
  "routes": [ ... ]
}
```

With zz-default present, leave DECOY_PATH_FALLBACK at its default (false). Then handle's route == nil falls straight to _common.Default — no directory-order surprises.

```yaml
    environment:
      SKINS_DIR: /skins
      NAMES_FILE: /names/names.json.example
      UNMATCHED: ""
      DECOY_LOG_ENABLED: "true"
      DECOY_LOG: /var/log/decoy/decoy.log
      DECOY_LOG_MAX_BYTES: "10485760"
      DECOY_LOG_MAX_FILES: "5"
      DECOY_LOG_BODY_BYTES: "2048"
      DECOY_LOG_HEADERS: "false"
      DECOY_PATH_FALLBACK: "false"
      DECOY_WAF: "true"
      DECOY_WAF_RULES_FILE: /waf/custom-rules.conf
```

## Add a skin

Save as `skins/nas/config.json`:

```json
{
  "hosts": ["^(nas|storage)\\."],
  "routes": [
    {
      "method": "POST", "path": "/|/login", "status": 401, "file": "login.html",
      "headers": { "Content-Type": "text/html" },
      "vars": {
        "title": "NAS Login", "error": "Wrong username or password.",
        "action": "/login", "button": "Sign in",
        "fields": [
          { "type": "text", "name": "user", "placeholder": "Username", "autofocus": true },
          { "type": "password", "name": "pass", "placeholder": "Password" }
        ]
      }
    },
    {
      "path": "/|/login", "file": "login.html",
      "headers": { "Content-Type": "text/html" },
      "vars": {
        "title": "NAS Login",
        "action": "/login", "button": "Sign in",
        "fields": [
          { "type": "text", "name": "user", "placeholder": "Username", "autofocus": true },
          { "type": "password", "name": "pass", "placeholder": "Password" }
        ]
      }
    }
  ]
}
```

`vars` understood by `login.html`: `title`, `heading`, `generator`, `error`, `error_prefix`, `action`, `button`, `fields`. A field of type `select` takes `options` with `value` and `label`.

## Hostnames from Traefik (optional)

`decoy sync` collects hostnames and writes `names.json.example`. `decoy` reads only that file, so it never sees private keys or the Traefik API.

| Source | Flag | Notes |
|---|---|---|
| Certificates | `-acme /acme.json` | Includes names of your real services. Wildcards are skipped |
| PEM folders | `-certs /certs/x` (repeatable) | Unexpired server certificates, including your real services |
| Traefik API | `-traefik http://traefik:8080` | Needs the API enabled and reachable. `-service honeypot` limits it to honeypot routers |

Other flags: `-out` (default `/names/names.json.example`) and `-every 5m` (without it, sync runs once).

Typical folders for `-certs` (check your own volume mounts):

| Software | Folder |
|---|:---|
| Caddy | `<data>/caddy/certificates` |
| Nginx Proxy Manager | its `letsencrypt` folder, plus `data/custom_ssl` for uploaded certificates |
| certbot / plain nginx | `/etc/letsencrypt` |

Sync runs as root with all capabilities dropped, so it cannot read files that are closed to other users and owned by someone else (a native Caddy install, for example). Run `decoy-sync` as that user instead.

`docker-compose.yml` has all three variants. For option A, set `TRAEFIK_ACME_FILE` to the absolute path of an existing host `acme.json` before starting Compose; the bind mount is configured to fail if the file is missing rather than creating a directory. Or switch to option B and check the service and network names.

Settings on `decoy`:

| Variable | Meaning |
|---|---|
| `NAMES_FILE` | Path to `names.json.example`. Unset turns the feature off |
| `UNMATCHED` | Skin for a listed name that matches no `hosts` regex: empty = fallback, `rotate` = a fixed pick per name (changes if skins are added or removed), or a skin name |

`decoy` logs each assignment (`name git.example.com -> (fallback)`) and marks requests with `listed_host`.

Here's a sample names.json: a flat JSON list of hostnames. All of them match a skin except git.example.com, which shows what UNMATCHED does.

```json
[
  "cloud.example.com",
  "git.example.com",
  "grafana.example.com",
  "jenkins.example.com",
  "opnsense.example.com",
  "pfsense.example.com",
  "pma.example.com",
  "portainer.example.com",
  "pve.example.com"
]
```
decoy-sync overwrites this file in the decoy-names volume. To maintain the list by hand, don't run decoy-sync. Instead, mount your file into decoy and point NAMES_FILE at it:

```yaml
volumes:
  - ./decoy/skins:/skins:ro
  - ./decoy/names:/names:ro    # folder containing names.json
```
## Routing for unknown hosts

Without a catch-all skin, unmatched hosts go to skins/_common. With zz-default (hosts: [".*"]) present, they go to zz-default instead.

What _common serves for a request that reaches it:

Unmatched hosts go to skins/_common, the fallback. What they see depends on the path:

| Request |	Response |
|-- |--|
| /	| Plain "It works" page |
| /login | Grafana login |
| /index.php | pfSense login |
| /phpmyadmin, wp-login.php, /.env and other bait paths	| The matching fake page or file |
| Anything else	 | "It works", status 200 |

UNMATCHED changes this only for names listed in names.json that match no skin:

| UNMATCHED	| A listed name like git.example.com | An unlisted host or raw IP |
|-- |-- |-- |
| empty	| _common | _common |
| rotate | One skin, picked by its name| _common |
| proxmox (any skin name) | That skin	| _common |

With DECOY_PATH_FALLBACK=true, an unlisted host whose path matches a skin's route goes to that skin instead of _common.

A skin assigned via `UNMATCHED` is checked first for every request. Its routes are tried first; if none match and `DECOY_PATH_FALLBACK=true`, matching routes in other skins are tried before `_common`'s routes. Otherwise the request falls through to `_common`'s routes, then static files and the `_common` default.

## Reload

Changes under `skins/` are picked up within about 2 seconds. If the new config is invalid (bad JSON, unknown field, broken regex or template), the old one stays active:

```bash
docker compose logs decoy | grep -E 'reload'
```

At startup an invalid config stops the container, so check the log after editing while it is down.

Changes to the Go code need `docker compose up -d --build decoy`.

## Logs
nginx keeps writing /var/log/honeypot/access.log in the same format, so the existing CrowdSec parser still applies.

decoy writes one JSON line per request, plus a `waf` line when the inline WAF matches. With the Compose settings (DECOY_LOG_ENABLED=true), records go to /var/log/decoy/decoy.log in the decoy-logs volume; with file logging disabled, records go to stdout. The Compose file sets a 10 MiB limit and keeps five rotated files.

The app runs as UID/GID 65532. Choose one of these volume strategies and keep docker-compose.yml in sync with it:

Option A — bind mount (read logs on the host):
```yaml
volumes:
  - ./decoy-logs:/var/log/decoy
```

```bash
mkdir -p decoy-logs
sudo chown 65532:65532 decoy-logs
```
Option B — named volume + one-shot initializer:

```yaml
volumes:
  - decoy-logs:/var/log/decoy
```
In CrowdSec's compose file mount the decoy-logs volume externally:

```yaml
services:
  crowdsec:
    volumes:
      - decoy-logs:/var/log/decoy:ro

volumes:
  decoy-logs:
    external: true
    name: honeypot-stack_decoy-logs   # confirm with: docker volume ls
```

```yaml
  decoy-log-init:
    image: busybox
    user: "0"
    command: ["sh", "-c", "mkdir -p /var/log/decoy && chown 65532:65532 /var/log/decoy"]
    volumes:
      - decoy-logs:/var/log/decoy
    restart: "no"

  decoy:
    depends_on:
      decoy-log-init:
        condition: service_completed_successfully
```

Option A is simpler and lets you tail the log on the host. Option B keeps the log in a named volume managed by Docker. Don't describe both in the same deployment — pick one.

```json
{"time":"2026-12-26T15:00:00Z","ip":"203.0.113.7","skin":"grafana","host":"grafana.example.com","method":"POST","uri":"/login","status":401,"ua":"curl/8.5.0","form":{"user":"admin","password":"test"}}
```

These logs contain submitted passwords. Real users who reach the honeypot by mistake would be recorded too, so restrict access and set log rotation.

## Limits

- Form bodies are read up to 64 KiB and each logged value is cut at 512 bytes. nginx logs bodies up to 1 MB.
- `body` holds at most `DECOY_LOG_BODY_BYTES`. `body_bytes` is the size the client declared, or -1 if unknown (chunked).
- There is no database backend. Another tool can manage skins by writing the JSON files.

## Verify
```bash
# 1. Parse all configs
for f in skins/*/config.json; do
  python3 -m json.tool "$f" > /dev/null && echo "OK  $f" || echo "BAD $f"
done

docker compose up -d --build --force-recreate decoy

# 3. Check logs for load errors
docker compose logs decoy | grep -E "fatal|reload|error" | head

# 4. Routing
docker exec <nginx-container> wget -qO- --header='Host: 192.168.1.50' http://decoy:8080/ | head -1
docker exec <nginx-container> wget -qO- --header='Host: 192.168.1.50' http://decoy:8080/.env | head -1
docker exec <nginx-container> wget -qO- --header='Host: grafana.example.com' http://decoy:8080/login | head -1

# 5. New log fields
sudo tail -20 decoy-logs/decoy.log | jq -r 'select(.event=="request") | "\(.skin)\t\(.listed_host)\t\(.match)\t\(.host)\t\(.uri)\t\(.status)"'
```
Expected:
| Request	| skin	| listed_host	| match |
|---|:---:|:---:|---|
| 192.168.1.50 /	 | zz-default	| false | hosts |
| 192.168.1.50 /.env | zz-default	| false	 | hosts |
| grafana.example.com /login | grafana | false | hosts |
| listed name → assigned skin	| that skin	 | true	 | names |
| listed name → unassigned		 | _common | true | fallback |
| no match (with PathFallback on) | path skin	| false	| path |

## Docker Images
- [mp0185/decoy](https://hub.docker.com/r/mp0185/decoy)

## License
MIT — see [LICENSE](LICENSE).

[Coraza](https://github.com/corazawaf/coraza). - License: [Apache-2.0](https://github.com/corazawaf/coraza/blob/master/LICENSE).
