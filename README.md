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
write it. The list is in `internal/ingress/client_ip.go`. There is
nothing to configure, and hosts of both kinds can share one server.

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

Every command emits a JSON envelope on stdout:

```json
{"status": "ok", "data": { "url": "https://api.example.com", ... }}
```

## State

```
/opt/voodu/caddy/
├── bin/          # plugin binary + command wrappers
├── routes/       # one <app>.json per ingress
├── data/         # bind-mounted to /data in container (ACME certs, autosave)
└── config/       # bind-mounted to /config (empty.json bootstrap)
```

`reload` rebuilds the full Caddy config from `routes/` and replaces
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

## Releasing a new version

`voodu plugins:install thadeu/voodu-caddy` clones this repo and runs
the `install` script — which downloads the plugin binary from GitHub
Releases matching the `version:` field in `plugin.yml`. So publishing
a new version is three steps:

1. **Bump `plugin.yml`:**

   ```yaml
   # plugin.yml
   name: caddy
   version: 1.1.0   # ← bump here
   ```

2. **Commit and tag** — the tag must be `v` + the exact `plugin.yml`
   version, or the release workflow refuses to publish:

   ```sh
   git commit -am "release v1.1.0"
   git tag v1.1.0
   git push && git push --tags
   ```

3. **Wait for GitHub Actions** — `.github/workflows/release.yml` runs
   the tests, builds the image and pushes it as
   `ghcr.io/thadeu/voodu-caddy:<version>`, then runs `make cross` and
   uploads `voodu-caddy_linux_amd64` and `voodu-caddy_linux_arm64` to
   the release. Once green, existing and
   new installs that run `voodu plugins:install` will pull the new
   binary (the `install` hook is idempotent — it re-downloads only
   when the on-disk binary's `--version` does not match `plugin.yml`).

To test a fork's release without touching the canonical repo, export
`VOODU_CADDY_RELEASE_REPO=your/fork` before calling
`voodu plugins:install`.

## License

Elastic License 2.0 — see [LICENSE](LICENSE).
