# voodu-caddy

Official Voodu ingress plugin, backed by [Caddy](https://caddyserver.com)'s
Admin API.

The plugin reconciles `ingress` manifests — one `host` → `service:port`
route per manifest — into a Caddy config loaded atomically via `POST
/load`. Automatic HTTPS via Let's Encrypt is a TLS-enabled knob away.

## Install

```sh
voodu plugins:install github.com/thadeu/voodu-caddy
```

The `install` script pulls the `ghcr.io/thadeu/voodu-caddy:<version>`
image and runs it as a `voodu-caddy` container on the `voodu0` docker
network (shared with Voodu-managed apps). Ports `:80` / `:443` are
published for ingress; the Admin API is published to `127.0.0.1:2019`
on the host only, matching the security posture of the old
systemd-based setup.

### The image

The image is Caddy 2.11 with two modules that stock Caddy lacks, built
by the `Dockerfile` of this repository and published by the release
workflow for amd64 and arm64:

| Module | For |
|---|---|
| `caddy-l4` | `tcp {}` ingresses: TCP with TLS, routed by SNI |
| `caddy-dns/cloudflare` | the DNS-01 challenge, for wildcard certificates |

### Install settings

The controller runs the install hook with its own environment, so a
variable set in the shell of `voodu plugins:install` does not reach it.
Put the settings in `/opt/voodu/caddy/install.env` on the host, one
`VAR=value` per line. Each install reads this file.

To roll back to stock Caddy, which serves HTTP ingresses only:

```sh
echo 'CADDY_IMAGE=caddy:2.8' >> /opt/voodu/caddy/install.env
voodu plugins:install github.com/thadeu/voodu-caddy
```

The routes and certificates live on the host (`/opt/voodu/caddy`), so
a change of image keeps them. Each install replaces the container, so
the HTTP ingress of the host stops for a few seconds.

### TCP ports

A `tcp {}` ingress needs its public port published. List the ports in
`VOODU_CADDY_TCP_PORTS` in `install.env`, comma separated. Empty
publishes none:

```sh
echo 'VOODU_CADDY_TCP_PORTS=7419' >> /opt/voodu/caddy/install.env
voodu plugins:install github.com/thadeu/voodu-caddy
```

The container uses `--restart=unless-stopped`, so the docker daemon
restores it across reboots without needing a systemd unit.

Running Caddy on `voodu0` (instead of on the host directly) is what
lets it resolve upstream container names via docker's embedded DNS.
Apps deployed through the controller join `voodu0` automatically
(`DeploymentHandler` defaults `Network = "voodu0"` when the manifest
doesn't specify one).

### Resource limits

The container runs with a cgroup memory cap. Without one it inherits
the host's entire RAM as its ceiling — `docker stats` then reads
`14.03MiB / 3.758GiB`, where the denominator is the machine, not a
budget. A leak or a burst of connections would compete with the apps
Caddy is supposed to be fronting, and the kernel would pick the OOM
victim by heuristic rather than by policy.

| Variable | Default | What it does |
|---|---|---|
| `VOODU_CADDY_MEMORY` | `256m` | Hard cap. Exceeding it kills the container; `--restart unless-stopped` brings it back. |
| `VOODU_CADDY_MEMORY_SWAP` | same as `VOODU_CADDY_MEMORY` | Memory **plus** swap. Equal values mean no swap at all. |
| `VOODU_CADDY_MEMORY_RESERVATION` | `64m` | Soft floor. Under host pressure the kernel reclaims toward this before touching processes that declared nothing. |
| `VOODU_CADDY_CPUS` | unset | CPU cap (`--cpus`). Uncapped by default. |

`256m` is roughly 18x an idle Caddy's ~14 MiB, which leaves room for
the TLS session cache, per-connection buffers and quic-go's receive
windows under real traffic. Raise it on a busy edge:

```sh
VOODU_CADDY_MEMORY=512m voodu plugins:install github.com/thadeu/voodu-caddy
```

Swap is pinned off on purpose: a swapping reverse proxy adds latency
to every request routed through it, so a fast OOM and restart beats a
slow-motion outage. Hosts without kernel swap accounting log a docker
warning and apply the memory cap alone — that is correct degraded
behaviour, not a failure.

CPU is uncapped by default because the failure modes are not
symmetric. Memory exhaustion takes the host down; CPU contention only
makes it slow, and throttling the ingress proxy during a traffic spike
degrades every app behind it at the worst possible moment. Opt in with
`VOODU_CADDY_CPUS=1.5` when Caddy shares a box with a latency-sensitive
workload.

To change the cap on a **running** container without an ingress
outage, skip the re-install and update the cgroup in place:

```sh
docker update --memory 512m --memory-swap 512m voodu-caddy
```

That survives restarts (docker persists `HostConfig`), but a later
`voodu plugins:install` re-creates the container from the script's
defaults — so export the env var too if the change should be
permanent.

Check headroom at any time:

```sh
docker stats --no-stream voodu-caddy
```

## Usage

The plugin is invoked by the Voodu controller, not directly by users.
Operators interact with it through `ingress` manifests.

```sh
voodu apply -f ingress.hcl -a prod
```

The controller exports `VOODU_INGRESS_*` env vars and calls the
plugin's `apply` command. The plugin writes the route to
`/opt/voodu/caddy/routes/<app>.json` and POSTs a rebuilt config to
Caddy's Admin API.

## Upstream resolution

`host` and `service` are required on every ingress. `port` is optional
— when omitted, the controller fills it in by looking up a matching
`service "<name>" {}` block (takes `port`) or, failing that, a
`deployment "<name>" {}` block (takes the container side of the first
entry in `ports = [...]`).

The target must exist in the controller's store at reconcile time. An
ingress that names a non-applied service/deployment is marked transient
and retried on backoff — apply the deployment first, then the ingress,
or apply both in the same `voodu apply -f` call. Typos eventually
surface as a non-recoverable error once retries exhaust.

This also means port-in-two-places duplication goes away for the
common case:

```hcl
deployment "api" {
  image = "ghcr.io/you/api:latest"
  ports = ["3000"]
}

ingress "api" {
  host    = "api.example.com"
  service = "api"
  # port inferred: 3000
}
```

## TLS profiles

Four shapes of `tls {}` are supported. All share `host`, `service`,
and optionally `port` at the outer `ingress` block — what differs is
the TLS block.

### 1. HTTP only — no `tls` block

```hcl
ingress "api" {
  host    = "api.internal"
  service = "api"
  port    = 3000
}
```

Caddy serves plain HTTP on `:80`, upstream `api:3000`. Use for internal
services, dev, or setups where something in front (LB, CDN) already
terminates TLS.

### 2. Public TLS via Let's Encrypt (ACME HTTP-01)

```hcl
ingress "api" {
  host    = "api.clowk.in"
  service = "api"
  port    = 3000

  tls {
    enabled  = true
    provider = "letsencrypt"
    email    = "ops@clowk.in"
  }
}
```

Finite, known list of hosts. Caddy issues a cert over HTTP-01 on boot;
HTTP→HTTPS redirect is automatic. Multiple ingresses sharing `email`
reuse the same ACME account (policies are grouped by `(provider,
email, on_demand)` in `internal/ingress/config.go`).

**Does not support wildcards.** HTTP-01 cannot validate `*.example.com`
— use profile 4 for wildcard.

### 3. Internal CA (self-signed by Caddy)

```hcl
ingress "api" {
  host    = "api.dev.local"
  service = "api"
  port    = 3000

  tls {
    enabled  = true
    provider = "internal"
  }
}
```

Caddy mints its own root CA and issues a cert locally. Browsers warn
until the CA is trusted. Useful for dev/staging without a public
domain.

### 4. On-demand TLS with `ask` callback (multi-tenant wildcard)

```hcl
ingress "tenants" {
  host    = "*.clowk.in"
  service = "app"
  port    = 3000

  tls {
    enabled   = true
    provider  = "letsencrypt"
    email     = "ssl@clowk.in"
    on_demand = true
    ask       = "http://app:3000/internal/allow_domain"
  }
}
```

The only profile that accepts true wildcards. No cert is minted
upfront. When a new SNI hits `:443`, Caddy calls `ask` with
`?domain=<hostname>` — your app returns `200` if the hostname is a
valid tenant, `404` otherwise. Only approved hostnames trigger ACME
issuance.

`ask` is **required** when `on_demand = true`. Without it the plugin
would be an open cert-issuance proxy and would hit Let's Encrypt rate
limits in minutes. The app endpoint is your responsibility — in Rails,
something like:

```ruby
# app/controllers/internal_controller.rb
def allow_domain
  domain = params[:domain]
  return head :ok if Tenant.exists?(custom_domain: domain)
  head :not_found
end
```

### Combining profiles

Canonical multi-tenant setup: a fixed marketing/API host plus a
wildcard for customer subdomains, both sharing one ACME account.

```hcl
ingress "api" {
  host    = "api.clowk.in"
  service = "api"
  port    = 3000
  tls { enabled = true  provider = "letsencrypt"  email = "ssl@clowk.in" }
}

ingress "tenants" {
  host    = "*.clowk.in"
  service = "app"
  port    = 3000
  tls {
    enabled   = true
    provider  = "letsencrypt"
    email     = "ssl@clowk.in"
    on_demand = true
    ask       = "http://app:3000/internal/allow_domain"
  }
}
```

## TCP with TLS, chosen by SNI

An ingress with a `tcp {}` block is a TCP route, not an HTTP route.
Caddy listens on the `listen` port with the layer4 app, ends TLS, picks
the route by the name that the client sends in the TLS handshake (SNI),
and proxies plain TCP to the upstreams. Many hosts share one port, one
route each, and a name with no route gets no handshake.

```hcl
ingress "cloud" "paris-roma" {
  host    = "paris--roma.eu-de-1.anway.clowk.in"
  service = "paris-roma"
  port    = 7419

  tcp {
    listen = 7419
  }

  tls {}
}
```

- `tls {}` is required, because SNI exists only in a TLS handshake.
- The host must be exact. Wildcards and on-demand TLS are refused, so a
  name that reaches the port cannot mint a certificate.
- `location {}` blocks are refused, because TCP has no paths.
- The certificate of each host comes from the same provider as an HTTP
  route: Let's Encrypt by default, or `provider = "internal"`.
- The controller sends the route as `VOODU_INGRESS_TCP_LISTEN`. A
  controller that does not know `tcp {}` sends an HTTP route, as before.

## The client IP

Every app gets the visitor's address alone in `X-Forwarded-For`:

| The request comes from | `X-Forwarded-For` |
|---|---|
| the visitor (Cloudflare DNS only, or no Cloudflare) | the address of the connection |
| Cloudflare's proxy | `CF-Connecting-IP`, the visitor behind it |

`CF-Connecting-IP` counts only when the connection comes from a
[Cloudflare range](https://www.cloudflare.com/ips/), because anybody can
write it. The list is in `internal/ingress/client_ip.go`, and hosts of
both kinds can share one server.

`proxy.trust_cloudflare: false` turns this off. `proxy.trusted_proxies`
takes the addresses of another proxy of yours, and then
`X-Forwarded-For` from it counts too.

## Server settings

The controller sends them with `settings`. A server that never got any
runs as before.

```json
{
  "version": 3,
  "traffic": { "enabled": true, "ip_mode": "full" },
  "proxy": { "trust_cloudflare": true, "trusted_proxies": [] },
  "https_redirect": false
}
```

| Setting | Effect |
|---|---|
| `traffic.enabled` | writes `logs/traffic.log` |
| `traffic.ip_mode` | `full`, `short` (without the last part, /24 and /48) or `off` |
| `https_redirect` | 308 from `http://` to `https://`, for hosts with TLS |

### The logs

| File | Has the visitor's IP | Rolls | Kept |
|---|---|---|---|
| `access.log` | no | at 100 MB | 5 files, 7 days |
| `traffic.log` | yes | every 15 minutes | 4 files, about one hour |

`traffic.log` is a buffer between Caddy and the controller, with mode
0600. Each line has `ts`, `status`, `size`, `duration`, `ua` and
`request.{client_ip,method,host,uri}`. No log has the query string,
headers or cookies. Turning the log off deletes its files.

## The firewall (WAF)

`waf` replaces every rule at once:

```json
{
  "version": 12,
  "mode": "block",
  "protected_hosts": ["console.example.com"],
  "rules": [
    {
      "id": "admin",
      "action": "block",
      "hosts": [],
      "when": [
        { "field": "path", "op": "starts_with", "values": ["/admin"] },
        { "field": "country", "op": "is_not", "values": ["BR"] }
      ]
    }
  ]
}
```

| Field | Operators |
|---|---|
| `ip` (ranges too), `country`, `method` | `is`, `is_not` |
| `host`, `path`, `browser` (the User-Agent) | `is`, `is_not`, `starts_with`, `ends_with`, `contains`, `not_contains`, `matches`, `not_matches` |
| `proxy` (only `cloudflare`) | `is`, `is_not` |

- Every condition must be true. Any value of a condition is enough.
- `*.example.com`, in `hosts` or in a `host` condition with `is` or `is_not`,
  is `example.com` and everything under it, however deep.
- `matches` takes a regular expression ([RE2 syntax](https://github.com/google/re2/wiki/Syntax)).
  It ignores case, and finds the pattern anywhere unless it has `^` or `$`.
- `status` answers `waf_schema`, the version of the rules that it reads. `host`,
  the wildcards and the last comparisons need 2.
- From top to bottom, the first `allow` or `block` decides. `record` only
  marks the request. `slow_down` runs last and answers 429 above
  `limit: { "requests": 100, "window_seconds": 60 }`, counted per
  IPv4 address or IPv6 /64.
- `mode`: `off`, `record` (nothing is blocked) or `block`.
- `/.well-known/acme-challenge/` and `protected_hosts` never go through
  the rules.
- The rule that decided is in `traffic.log` as `waf: "block:admin"`.
- Every `record` rule that matched is there too, as `waf_seen: ",id,id"`.
- Country rules need `country-<YYYY-MM>.mmdb` in `$VOODU_GEO_DIR`
  (default `/opt/voodu/traffic/geo`). Without it they stay out, and
  `status` says so.

**A bad rule never stops a deploy.** Caddy refuses a config as a whole, so
`waf` keeps the rules in use when it refuses the new ones. If the rules in
use stop working, for example with an image that lacks the modules, the
next reload leaves the firewall out, publishes the routes, and `status`
says why.

The rules read the path, the method, the address and the User-Agent. They
do not read the body, so they do not stop SQL injection or XSS.

## What is not supported (yet)

| Case                                           | Status |
|------------------------------------------------|--------|
| DNS-01 wildcard without on-demand              | ❌     |
| On-demand without an `ask` endpoint            | ❌ (by design — see below) |
| Path/header/method matchers beyond `host`      | ❌     |
| Redirects / rewrites                           | ❌     |
| Middleware (rate-limit, basic auth, headers)   | ❌     |

**Why no "allow all" shortcut for on-demand:** it is tempting to skip
the `ask` callback when the tenancy check is implicit (single-app
installs, trusted infra). We deliberately do not support this. Early
experience on the reference stack showed SSL activation races and
rate-limit hits when there was no gate — the app-driven `ask` plus a
retry job was the only configuration that stayed green. Keeping `ask`
required pushes operators toward the pattern that actually works.

## Commands

| Command  | Env (primary)                                             | Effect |
|----------|-----------------------------------------------------------|--------|
| `apply`  | `VOODU_APP`, `VOODU_INGRESS_HOST`, `VOODU_INGRESS_SERVICE` | upsert route + reload Caddy |
| `remove` | `VOODU_APP`                                               | delete route + reload Caddy |
| `list`   | —                                                         | JSON list of routes on disk |
| `reload` | —                                                         | rebuild Caddy config from on-disk state |
| `settings` | `VOODU_CADDY_SETTINGS` (JSON)                           | replace the server settings + reload Caddy |
| `waf`    | `VOODU_CADDY_WAF` (JSON)                                  | replace the firewall rules + reload Caddy |
| `status` | —                                                         | settings and firewall in use, rules left out and why |

A JSON longer than 128 KB does not fit in a variable: put it in a file and
set `VOODU_CADDY_WAF_FILE` or `VOODU_CADDY_SETTINGS_FILE`.

Every command emits a JSON envelope on stdout:

```json
{"status": "ok", "data": { "url": "https://api.example.com", ... }}
```

## State

```
/opt/voodu/caddy/
├── bin/          # plugin binary + command wrappers
├── routes/       # one <app>.json per ingress
├── settings.json # server settings (absent until `settings` runs)
├── waf.json      # firewall rules (absent until `waf` runs)
├── logs/         # access.log, and traffic.log when it is on
├── data/         # bind-mounted to /data in container (ACME certs, autosave)
└── config/       # bind-mounted to /config (empty.json bootstrap)
```

`reload` rebuilds the full Caddy config from these files and replaces
the running config atomically. On container restart, `caddy run
--resume` re-plays the last accepted config from the bind-mounted
data dir — so ingress comes back up without the plugin doing anything.

## Development

```sh
make build            # bin/voodu-caddy
make test             # unit + e2e (spawns binary against httptest)
make cross            # dist/voodu-caddy_linux_{amd64,arm64}
```

The end-to-end test (`cmd/voodu-caddy/main_test.go`) builds the
binary, spins up a mock Admin API with `httptest`, and walks the
full `apply → list → remove` cycle.

`internal/ingress/caddy_test.go` runs the generated config in a real
Caddy. It needs a binary with the modules of the `Dockerfile`, and is
skipped without one:

```sh
VOODU_TEST_CADDY=/path/to/caddy go test ./internal/ingress
```

## Releasing a new version

A release starts from a commit subject on `main`:

| Subject | Version |
|---|---|
| `tag(patch): fix the retry` | `v1.0.7` → `v1.0.8` |
| `tag(minor): add DNS-01` | `v1.0.7` → `v1.1.0` |
| `tag(major): drop Caddy 2.8` | `v1.0.7` → `v2.0.0` |
| `tag(1.2.3): an exact version` | `v1.2.3` |

Do not edit the version in `plugin.yml`. Once CI is green:

1. `tag.yml` runs `script/tag`, which sets the version in a commit of
   its own and pushes the tag of that commit.
2. `release.yml` tests it, pushes the image
   `ghcr.io/thadeu/voodu-caddy:<version>` and publishes the binaries.
3. `main` gets the new `plugin.yml` last. An install clones `main` and
   downloads the version that it names, so that version always exists.

From a clean, up-to-date `main`, `make tag patch|minor|major` does the
same. If a release fails, run its failed jobs again on GitHub: a new
push does not retry it.

A server gets the new version with `voodu plugins:install`. The
`install` hook downloads the binary only when its `--version` is not the
one in `plugin.yml`.

To test a fork's release without touching the canonical repo, export
`VOODU_CADDY_RELEASE_REPO=your/fork` before calling
`voodu plugins:install`.

## License

Elastic License 2.0 — see [LICENSE](LICENSE).
