# decoy

A config-driven HTTP honeypot responder written in Go (standard library only). It runs behind nginx and serves fake login pages and bait files defined in JSON, reloading them without a restart.

```
Traefik -> ModSecurity (CRS) -> nginx (access log) -> decoy (:8080)
                                      |
                                   CrowdSec -> Traefik bouncer
```

## Layout

```
decoy/
  main.go
  go.mod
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

1. Unzip so that the folder is `/opt/docker/containers/honeypot-web-stack/decoy/`.
2. Back up the current `nginx.conf`, then replace it with `decoy/nginx.conf`.
3. Check the `set_real_ip_from` subnets against your Traefik and WAF networks.
4. Merge `docker-compose.yml` into the stack's compose file and add the `decoy` network to nginx. Keep nginx's existing networks.
5. Start it:

```bash
cd /opt/docker/containers/honeypot-web-stack
docker compose up -d --build
docker compose restart nginx
docker compose logs -f decoy
```

## Check

Run from the host, with your honeypot's public name:

**These requests get you banned.** `/.env` and the login POST match `local/honeypot-bait`, which bans for 72 hours. Test from an address you can afford to lose or that CrowdSec whitelists, and remove the ban afterwards:

```bash
docker exec <crowdsec-container> cscli decisions delete --ip <your-ip>
```

```bash
curl -i -H 'Host: pve.example.com' https://honeypot.example.com/
curl -i https://honeypot.example.com/.env
curl -i -d 'user=test&password=test' https://honeypot.example.com/login
```

A `Host` header override only works if Traefik routes that name to the honeypot.

Then confirm that the client IP in the nginx access log and in the `decoy` log is the real one, not a Traefik or WAF container. A wrong IP can make CrowdSec ban your own proxy.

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

Request handling order:

1. The first skin (alphabetical by folder) whose `hosts` matches
2. That skin's routes
3. `_common` routes
4. Static files: the skin's `files/`, then `_common/files/`
5. `_common`'s `default`

A skin looks for a template in its own `templates/` first, then in `_common/templates/`.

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

Other flags: `-out` (default `/names/names.json`) and `-every 5m` (without it, sync runs once).

Typical folders for `-certs` (check your own volume mounts):

| Software | Folder |
|---|---|
| Caddy | `<data>/caddy/certificates` |
| Nginx Proxy Manager | its `letsencrypt` folder, plus `data/custom_ssl` for uploaded certificates |
| certbot / plain nginx | `/etc/letsencrypt` |

Sync runs as root with all capabilities dropped, so it cannot read files that are closed to other users and owned by someone else (a native Caddy install, for example). Run `decoy-sync` as that user instead.

`docker-compose.yml` has all three variants. Set the `acme.json` path, or switch to option B and check the service and network names.

Settings on `decoy`:

| Variable | Meaning |
|---|---|
| `NAMES_FILE` | Path to `names.json.example`. Unset turns the feature off |
| `UNMATCHED` | Skin for a listed name that matches no `hosts` regex: empty = fallback, `rotate` = a fixed pick per name (changes if skins are added or removed), or a skin name |

`decoy` logs each assignment (`name git.example.com -> (fallback)`) and marks requests with `known_host`.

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

# if using bind mount for decoy-logs - to read logs on the host

```bash
mkdir -p decoy-logs
sudo chown 65532:65532 decoy-logs
```

Unmatched hosts go to skins/_common, the fallback. What they see depends on the path:

| Request |	Response |
|-- |--|
| /	| Plain "It works" page |
| /login |	Grafana login |
| /index.php |	pfSense login |
| /phpmyadmin, wp-login.php, /.env and other bait paths	| The matching fake page or file |
| Anything else	 | "It works", status 200 |

UNMATCHED changes this only for names listed in names.json that match no skin:

| UNMATCHED	| A listed name like git.example.com | An unlisted host or raw IP |
|-- |-- |-- |
| empty	| _common | _common |
| rotate | One skin, picked by its name| _common |
| proxmox (any skin name) | That skin	| _common |

A skin assigned this way takes over /, /login and /index.php. All other paths still come from _common.

To send every unknown host, including raw IPs, to one product, add ".*" to the hosts of a skin. Skins are checked alphabetically, so put it in a folder that sorts last, such as zz-default, or it will take over hosts meant for later skins.

## Reload

Changes under `skins/` are picked up within about 2 seconds. If the new config is invalid (bad JSON, unknown field, broken regex or template), the old one stays active:

```bash
docker compose logs decoy | grep -E 'reload'
```

At startup an invalid config stops the container, so check the log after editing while it is down.

Changes to `cmd/decoy/main.go` need `docker compose up -d --build decoy`.

## Logs

nginx keeps writing `/var/log/honeypot/access.log` in the same format, so the existing CrowdSec parser still applies.

`decoy` writes one JSON line per request. With the Compose settings (`DECOY_LOG_ENABLED=true`), records go to `/var/log/decoy/decoy.log` in the `decoy-logs` named volume; with file logging disabled, records go to stdout. The Compose file sets a 10 MiB limit and keeps five rotated files.

The app runs as UID/GID `65532`. The one-shot `decoy-log-init` service assigns the log volume to that user before `decoy` starts, allowing it to create and rotate the log file. Keep this service and `decoy`'s `depends_on` entry when adapting the Compose configuration; if you change the log volume or runtime user, update the initializer's ownership command accordingly.

```json
{"time":"2026-12-26T15:00:00Z","ip":"203.0.113.7","skin":"grafana","host":"grafana.example.com","method":"POST","uri":"/login","status":401,"ua":"curl/8.5.0","form":{"user":"admin","password":"test"}}
```

These logs contain submitted passwords. Real users who reach the honeypot by mistake would be recorded too, so restrict access and set log rotation.

## Limits

- Form bodies are read up to 64 KB and each logged value is cut at 512 bytes. nginx logs bodies up to 1 MB.
- There is no database backend. Another tool can manage skins by writing the JSON files.


## License
MIT — see [LICENSE](LICENSE).