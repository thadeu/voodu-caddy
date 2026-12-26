package ingress

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

// AccessLogPath is the file (INSIDE the Caddy container) the access log
// is written to. The install script bind-mounts /var/log/caddy from the
// host's $VOODU_CADDY_STATE_DIR/logs, so the host sees the file at
//
//	$VOODU_CADDY_STATE_DIR/logs/access.log    (default /opt/voodu/caddy/logs/access.log)
//
// That host-side path is the contract the voodu controller's ingress
// sampler tails. If this path or the mount changes, both sides must
// move in lockstep.
const AccessLogPath = "/var/log/caddy/access.log"

// State is everything on disk that shapes the Caddy config.
type State struct {
	Routes   []Route
	Settings Settings
	WAF      WAF

	// CountryDB is the path of the country database inside the container.
	// Empty leaves the country rules out.
	CountryDB string

	// Now decides which rules expired. Zero means the current time.
	Now time.Time
}

// BuildCaddyConfig is Build for a server that has routes and nothing else.
func BuildCaddyConfig(routes []Route) map[string]any {
	return Build(State{Routes: routes})
}

// Build turns the state into the blob accepted by Caddy's POST /load.
// Shape:
//
//	{
//	  "admin":   { ... },
//	  "logging": { ... access log writer ... },
//	  "apps": {
//	    "http": {
//	      "servers": {
//	        "voodu": {
//	          "listen": [":80", ":443"],
//	          "routes": [ ... one per ingress ... ],
//	          "logs":   { ... enables access logging ... }
//	        }
//	      }
//	    },
//	    "tls": {
//	      "automation": {
//	        "policies":  [ ... per-(issuer,email,on_demand) ... ],
//	        "on_demand": { "ask": "<callback URL>" }
//	      }
//	    }
//	  }
//	}
//
// The single "voodu" server owns both ports. Caddy auto-selects HTTPS
// when a route has TLS configured; auto-https also injects the HTTP→HTTPS
// redirect. On-demand TLS is wired via a global `on_demand.ask` gate
// plus per-policy `on_demand: true` subjects — this is what lets a
// single wildcard route (`*.tenant.example.com`) serve arbitrary
// subdomains with per-tenant cert issuance gated by the app.
//
// Access logging is always on, JSON encoded, written to AccessLogPath.
// The voodu controller's ingress sampler tails that file to derive
// per-pod HTTP metrics (p50/p95/p99 latency, request count, error rate)
// that the WebUI surfaces as stat cards on `app`-kind pods. Disabling
// access logs would silently break that pipeline; if an operator really
// needs to opt out, the right move is a future plugin env flag
// (VOODU_CADDY_DISABLE_ACCESS_LOG=true) wired through BuildCaddyConfig.
func Build(state State) map[string]any {
	routes := state.Routes

	var tcpRoutes, webRoutes []Route

	for _, r := range routes {
		if r.IsTCP() {
			tcpRoutes = append(tcpRoutes, r)

			continue
		}

		webRoutes = append(webRoutes, r)
	}

	httpRoutes := orderedHTTPRoutes(webRoutes)

	if state.Settings.HTTPSRedirect {
		httpRoutes = append(httpsRedirectRoutes(webRoutes), httpRoutes...)
	}

	cfg := map[string]any{
		// Admin API must be re-declared on every /load because Caddy
		// replaces the full config atomically. Omitting it would let the
		// default (localhost:2019) take over — which, inside the
		// container, is loopback-only and docker's -p 127.0.0.1:2019:2019
		// mapping can't reach it. 0.0.0.0:2019 is safe because docker only
		// exposes the port on the host's loopback.
		"admin": map[string]any{
			"listen": "0.0.0.0:2019",
		},
		// Top-level access logging — JSON to file, rolled at 100MB,
		// keep 5 generations for up to 7 days. The "include" filter
		// catches lines tagged http.log.access.<server> (Caddy emits
		// each server's access logs under that namespace), keeping the
		// file restricted to request lines — startup/config events
		// stay on the default stderr stream so this file is parseable
		// as one-JSON-per-line without filtering downstream.
		"logging": map[string]any{
			"logs": map[string]any{
				"access": map[string]any{
					"writer": map[string]any{
						"output":         "file",
						"filename":       AccessLogPath,
						"roll":           true,
						"roll_size_mb":   100,
						"roll_keep":      5,
						"roll_keep_days": 7,
					},
					// Encoder = filter-wrapping-json. We strip every field
					// the voodu ingress sampler doesn't read, keeping the
					// log ~75% smaller on disk + faster to parse:
					//
					//   - request.host + request.uri + request.method survive
					//     (host maps the line to a deployment, uri drives
					//     the asset-vs-page classifier on the controller,
					//     method is kept for debugging + future filter rules)
					//   - duration, size, status survive (the actual metrics)
					//   - ts + msg survive (debugging without extra cost)
					//
					// The query string goes: an OAuth callback or a magic
					// link carries its token there, and this file stays on
					// disk for days.
					//
					// Removed because nothing in the pipeline reads them:
					// headers, cookies, TLS info, remote/client IPs,
					// resp_headers, bytes_read, user_id, logger, level.
					// Headers + cookies alone often dominate line size,
					// especially with long User-Agent / Cookie pairs.
					//
					// IMPORTANT: if you re-introduce a metric that needs
					// one of the removed fields (e.g. per-IP rate-limit
					// signal needs remote_ip), DELETE its entry from the
					// `fields` map below. The format choice is fully
					// reversible via Caddy's POST /load.
					"encoder": map[string]any{
						"format": "filter",
						"wrap":   map[string]any{"format": "json"},
						"fields": map[string]any{
							"request>headers":     map[string]any{"filter": "delete"},
							"request>cookies":     map[string]any{"filter": "delete"},
							"request>tls":         map[string]any{"filter": "delete"},
							"request>remote_ip":   map[string]any{"filter": "delete"},
							"request>remote_port": map[string]any{"filter": "delete"},
							"request>client_ip":   map[string]any{"filter": "delete"},
							"request>proto":       map[string]any{"filter": "delete"},
							"request>uri":         withoutQuery(),
							"resp_headers":        map[string]any{"filter": "delete"},
							"bytes_read":          map[string]any{"filter": "delete"},
							"user_id":             map[string]any{"filter": "delete"},
						},
					},
					"include": []string{"http.log.access"},
				},
			},
		},
		"apps": map[string]any{
			"http": map[string]any{
				"servers": map[string]any{
					"voodu": map[string]any{
						"listen": []string{":80", ":443"},
						"routes": httpRoutes,
						// Empty `logs` block = enable access logging with
						// Caddy defaults; lines flow to the "access" logger
						// declared above (matched via the include filter
						// on http.log.access.voodu).
						"logs": map[string]any{},
						// 502/503/504 from the proxy get the edge error page
						// (errors.go) instead of an empty body.
						"errors": errorsConfig(),
					},
				},
			},
		},
	}

	apps := cfg["apps"].(map[string]any)
	server := apps["http"].(map[string]any)["servers"].(map[string]any)["voodu"].(map[string]any)

	addWAF(server, state)
	trustProxies(server, state.Settings.Proxy)

	if state.Settings.Traffic.Enabled {
		addTrafficLog(cfg, server, state.Settings.Traffic)
	}

	// Caddy 2.10+ does not get a certificate for a host that a managed
	// wildcard covers, and waits for the wildcard certificate. An
	// on-demand wildcard never gets one, so an explicit host below it
	// (hallel.clowk.dev under *.clowk.dev) had no certificate at all.
	// Skipping the on-demand wildcards keeps them out of the managed
	// names; the on-demand policy still issues their subdomains at the
	// handshake.
	if skip := onDemandWildcards(routes); len(skip) > 0 {
		server["automatic_https"] = map[string]any{"skip_certificates": skip}
	}

	if tls := tlsAppConfig(routes); tls != nil {
		apps["tls"] = tls
	}

	if len(tcpRoutes) > 0 {
		apps["layer4"] = layer4AppConfig(tcpRoutes)
	}

	return cfg
}

// addWAF puts the firewall before every route of the server.
func addWAF(server map[string]any, state State) {
	if state.WAF.Mode != WAFRecord && state.WAF.Mode != WAFBlock {
		return
	}

	now := state.Now

	if now.IsZero() {
		now = time.Now()
	}

	rules, _ := state.WAF.Active(state.CountryDB, now)

	if len(rules) == 0 {
		return
	}

	routes := server["routes"].([]map[string]any)

	errors := server["errors"].(map[string]any)
	errors["routes"] = append(errors["routes"].([]map[string]any), refusalRoutes()...)

	server["routes"] = append([]map[string]any{wafRoute(state.WAF, rules, state.CountryDB)}, routes...)
}

// withoutQuery is the log filter that cuts the query string from the URI.
func withoutQuery() map[string]any {
	return map[string]any{"filter": "regexp", "regexp": `\?.*`, "value": ""}
}

// layer4AppConfig builds the `apps.layer4` block for TCP routes: one
// server for each listen port, and in it one route for each host. A
// route matches the SNI of the TLS handshake, ends TLS with the
// certificate that the tls app manages for that host, and proxies plain
// TCP to the upstreams. A name with no route gets no TLS handshake.
// Needs the caddy-l4 module, which the voodu-caddy image carries.
func layer4AppConfig(routes []Route) map[string]any {
	byPort := map[int][]map[string]any{}

	var ports []int

	for _, r := range routes {
		if _, seen := byPort[r.TCPListen]; !seen {
			ports = append(ports, r.TCPListen)
		}

		byPort[r.TCPListen] = append(byPort[r.TCPListen], layer4Route(r))
	}

	sort.Ints(ports)

	servers := map[string]any{}

	for _, port := range ports {
		servers[fmt.Sprintf("tcp-%d", port)] = map[string]any{
			"listen": []string{fmt.Sprintf(":%d", port)},
			"routes": byPort[port],
		}
	}

	return map[string]any{"servers": servers}
}

func layer4Route(r Route) map[string]any {
	upstreams := r.Upstreams

	if len(upstreams) == 0 && r.Upstream != "" {
		upstreams = []string{r.Upstream}
	}

	dials := make([]map[string]any, 0, len(upstreams))

	for _, u := range upstreams {
		dials = append(dials, map[string]any{"dial": []string{u}})
	}

	proxy := map[string]any{
		"handler":   "proxy",
		"upstreams": dials,
	}

	if len(dials) > 1 {
		policy := r.LBPolicy

		if policy == "" {
			policy = "round_robin"
		}

		proxy["load_balancing"] = map[string]any{
			"selection": map[string]any{"policy": policy},
		}
	}

	// The proxy sends plain TCP, so it cannot speak HTTP/2 for the
	// upstream. Offer only http/1.1 in ALPN: when Caddy offers h2, an
	// HTTP/2 client (Go, curl) sends h2 frames to an HTTP/1.1 upstream
	// and the request fails.
	terminate := map[string]any{
		"handler":             "tls",
		"connection_policies": []map[string]any{{"alpn": []string{"http/1.1"}}},
	}

	return map[string]any{
		"match": []map[string]any{
			{"tls": map[string]any{"sni": []string{r.Host}}},
		},
		"handle": []map[string]any{
			terminate,
			proxy,
		},
	}
}

// orderedHTTPRoutes expands the routes into Caddy routes and orders them
// so the first match is the right one. Hosts keep the order of
// sortRoutes (an exact host before a wildcard that covers it). Inside
// one host, shared by several apps (each with its own locations), the
// longest path comes first and the catch-all comes last: otherwise the
// catch-all of "api" would take /v3/newCall of "turbo", because "api"
// sorts first by name.
func orderedHTTPRoutes(routes []Route) []map[string]any {
	type entry struct {
		host  string
		path  int
		route map[string]any
	}

	var entries []entry

	hostOrder := map[string]int{}

	for _, r := range routes {
		if _, seen := hostOrder[r.Host]; !seen {
			hostOrder[r.Host] = len(hostOrder)
		}

		paths := r.Locations

		if len(paths) == 0 {
			paths = []Location{{Path: "/"}}
		}

		for i, route := range caddyRoutesFor(r) {
			entries = append(entries, entry{host: r.Host, path: pathRank(paths[i].Path), route: route})
		}
	}

	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].host != entries[j].host {
			return hostOrder[entries[i].host] < hostOrder[entries[j].host]
		}

		return entries[i].path > entries[j].path
	})

	out := make([]map[string]any, 0, len(entries))

	for _, e := range entries {
		out = append(out, e.route)
	}

	return out
}

// pathRank is the length of a location path; the catch-all ("" or "/")
// ranks lowest, so it comes after every real path of its host.
func pathRank(path string) int {
	path = strings.TrimRight(path, "/")

	if path == "" {
		return -1
	}

	return len(path)
}

// caddyRoutesFor expands a Route into one or more Caddy routes. Without
// Locations, a single catch-all route matches the host. With
// Locations, each entry becomes its own route with a path matcher, in
// declaration order. Caddy walks routes top-to-bottom and the first
// match wins (`terminal: true`), so more specific prefixes should come
// first — the controller preserves declaration order, callers declare
// the most specific prefix first.
func caddyRoutesFor(r Route) []map[string]any {
	if len(r.Locations) == 0 {
		return []map[string]any{hostRoute(r)}
	}

	out := make([]map[string]any, 0, len(r.Locations))

	for _, loc := range r.Locations {
		out = append(out, locationRoute(r, loc))
	}

	return out
}

// hostRoute is the catch-all shape: match on host only, reverse_proxy
// everything. Pinned to the fields we actually use so accidental drift
// is loud. Host header is preserved by Caddy v2's reverse_proxy default,
// so we don't set it explicitly — the on-demand ask gate reads the SNI,
// not the upstream Host, so this is safe for multi-tenant routes too.
func hostRoute(r Route) map[string]any {
	return map[string]any{
		"match": []map[string]any{
			{"host": []string{r.Host}},
		},
		"handle":   []map[string]any{reverseProxyHandler(r)},
		"terminal": true,
	}
}

// locationRoute matches host + path prefix. Caddy's path matcher uses
// shell globs, so "/api/v1" matches only exactly that. To match both
// the exact prefix and everything under it ("/api/v1/foo"), we emit
// both patterns. Strip rewrites the request to remove the prefix
// before the upstream sees it.
func locationRoute(r Route, loc Location) map[string]any {
	// A root path or empty string is a catch-all under this host — same
	// shape as hostRoute, so fall through to that.
	if loc.Path == "" || loc.Path == "/" {
		return hostRoute(r)
	}

	match := map[string]any{
		"host": []string{r.Host},
		"path": pathPatterns(loc.Path),
	}

	handlers := []map[string]any{}

	if loc.Strip {
		handlers = append(handlers, map[string]any{
			"handler":           "rewrite",
			"strip_path_prefix": loc.Path,
		})
	}

	handlers = append(handlers, reverseProxyHandler(r))

	return map[string]any{
		"match":    []map[string]any{match},
		"handle":   handlers,
		"terminal": true,
	}
}

// singleUpstreamTryDuration is how long a single-upstream route holds a
// request while its only upstream is down (a pod being replaced).
const singleUpstreamTryDuration = "30s"

// reverseProxyHandler builds a Caddy reverse_proxy block for r.
//
// Upstream selection:
//
//   - If Upstreams has 2+ entries, emit one dial per replica plus
//     load_balancing.selection_policy (default "round_robin").
//   - If Upstreams has exactly 1 entry, emit that, with try_duration so a
//     pod replaced in place is waited for instead of a 503.
//   - Otherwise fall back to r.Upstream (legacy single-upstream path,
//     still used by older controllers that predate replica awareness).
//
// Active health checks are wired only when LBInterval is set. The probe
// path falls back to "/" — Caddy's default — when HealthCheckPath is
// empty. Passive observation is always on (Caddy default).
func reverseProxyHandler(r Route) map[string]any {
	upstreams := r.Upstreams
	if len(upstreams) == 0 && r.Upstream != "" {
		upstreams = []string{r.Upstream}
	}

	dials := make([]map[string]any, 0, len(upstreams))
	for _, u := range upstreams {
		dials = append(dials, map[string]any{"dial": u})
	}

	h := map[string]any{
		"handler":   "reverse_proxy",
		"upstreams": dials,
		"headers":   forwardedHeaders(),
	}

	// One upstream is the route of a deployment that replaces its pod in
	// place (a pinned host port: no surge). Between the old container going
	// and the new one answering /up, the only upstream is down, and Caddy
	// answered 503 at once. Holding the request instead — retry every 250ms
	// for up to 30s — turns the deploy into one slow page, not an error.
	if len(upstreams) == 1 {
		h["load_balancing"] = map[string]any{
			"try_duration": singleUpstreamTryDuration,
			"try_interval": "250ms",
		}
	}

	if len(upstreams) > 1 {
		policy := r.LBPolicy
		if policy == "" {
			policy = "round_robin"
		}

		// A route with several upstreams exists mostly for the moment one of
		// them is going away: a rolling deploy publishes old+new, then
		// removes the old. Caddy's own defaults do nothing with that —
		// try_duration 0 means a refused dial is a 502 for that request,
		// and without a passive check the dead upstream stays in rotation,
		// so half the traffic fails until the next republish. These
		// defaults make the hand-off invisible: retry the other upstream
		// for up to 5s, and park an upstream that failed for 10s.
		h["load_balancing"] = map[string]any{
			"selection_policy": map[string]any{"policy": policy},
			"retries":          3,
			"try_duration":     "5s",
			"try_interval":     "250ms",
		}
	}

	if len(upstreams) > 1 || r.LBInterval != "" {
		hc := map[string]any{}

		if len(upstreams) > 1 {
			hc["passive"] = map[string]any{
				"fail_duration": "10s",
				"max_fails":     1,
			}
		}

		if r.LBInterval != "" {
			path := r.HealthCheckPath
			if path == "" {
				path = "/"
			}

			hc["active"] = map[string]any{
				"uri":      path,
				"interval": r.LBInterval,
				"timeout":  r.LBInterval,
			}
		}

		h["health_checks"] = hc
	}

	return h
}

// pathPatterns expands "/api/v1" into ["/api/v1", "/api/v1/*"] so both
// the exact prefix and everything beneath it match. Without the second
// pattern, "/api/v1/foo" would not match.
func pathPatterns(p string) []string {
	return []string{p, p + "/*"}
}

// tlsAppConfig assembles the whole `apps.tls` block. Returns nil when
// no route needs TLS at all (pure HTTP fleet).
func tlsAppConfig(routes []Route) map[string]any {
	policies := append(tlsPolicies(routes), internalTCPPolicies(routes)...)
	ask := onDemandAsk(routes)
	automate := tcpHosts(routes)

	sortPoliciesBySpecificity(policies)

	if len(policies) == 0 && ask == "" && len(automate) == 0 {
		return nil
	}

	automation := map[string]any{}

	if len(policies) > 0 {
		automation["policies"] = policies
	}

	if ask != "" {
		// The on-demand gate is global: a single URL approves every
		// on-demand issuance. We take the first non-empty Ask; the plugin
		// boundary enforces that all on-demand routes agree. Caddy 2.11
		// refuses the old `ask` field, so the gate is the `http`
		// permission module, which Caddy 2.8 also reads.
		automation["on_demand"] = map[string]any{
			"permission": map[string]any{
				"module":   "http",
				"endpoint": ask,
			},
		}
	}

	out := map[string]any{"automation": automation}

	// The http app manages the certificates of its own hosts. A TCP host
	// is not in the http app, so the tls app must be told to keep a
	// certificate for it, or the layer4 tls handler has none to serve.
	if len(automate) > 0 {
		out["certificates"] = map[string]any{"automate": automate}
	}

	return out
}

// tcpHosts lists the hosts of TCP routes, once each, in route order.
func tcpHosts(routes []Route) []string {
	seen := map[string]bool{}

	var hosts []string

	for _, r := range routes {
		if !r.IsTCP() || seen[r.Host] {
			continue
		}

		seen[r.Host] = true
		hosts = append(hosts, r.Host)
	}

	return hosts
}

// internalTCPPolicies gives the TCP hosts with the "internal" provider
// Caddy's own CA. An HTTP route with that provider gets it through the
// http app's automatic HTTPS; a TCP host has no such path.
func internalTCPPolicies(routes []Route) []map[string]any {
	var hosts []string

	for _, r := range routes {
		if r.IsTCP() && r.TLSProvider == "internal" {
			hosts = append(hosts, r.Host)
		}
	}

	if len(hosts) == 0 {
		return nil
	}

	return []map[string]any{{
		"subjects": hosts,
		"issuers":  []map[string]any{{"module": "internal"}},
	}}
}

// onDemandWildcards returns the sorted wildcard hosts of on-demand HTTP
// routes, without duplicates.
func onDemandWildcards(routes []Route) []string {
	seen := map[string]bool{}

	for _, r := range routes {
		if r.IsTCP() || !r.OnDemand || !strings.HasPrefix(r.Host, "*.") {
			continue
		}

		seen[r.Host] = true
	}

	out := make([]string, 0, len(seen))

	for host := range seen {
		out = append(out, host)
	}

	sort.Strings(out)

	return out
}

// onDemandAsk returns the first non-empty TLSAsk on any on-demand route.
// Caddy supports only one global ask endpoint; callers are expected to
// point every on-demand route at the same URL.
func onDemandAsk(routes []Route) string {
	for _, r := range routes {
		if r.OnDemand && r.TLSAsk != "" {
			return r.TLSAsk
		}
	}

	return ""
}

// tlsPolicies groups routes into automation policies, one per
// (provider, email, on_demand) triple. Routes without a provider and
// without on-demand contribute nothing (HTTP-only or Caddy-internal).
//
// Iteration order is stable: policies appear in the order of the first
// route that contributed to each group, so generated config blobs are
// deterministic for a given Routes slice (which List() already sorts).
func tlsPolicies(routes []Route) []map[string]any {
	type key struct {
		provider string
		email    string
		onDemand bool
	}

	grouped := map[key][]string{}

	var order []key

	for _, r := range routes {
		acme := r.TLSProvider != "" && r.TLSProvider != "internal"

		if !acme && !r.OnDemand {
			continue
		}

		k := key{provider: r.TLSProvider, email: r.TLSEmail, onDemand: r.OnDemand}

		if _, seen := grouped[k]; !seen {
			order = append(order, k)
		}

		if !slices.Contains(grouped[k], r.Host) {
			grouped[k] = append(grouped[k], r.Host)
		}
	}

	out := make([]map[string]any, 0, len(order))

	for _, k := range order {
		policy := map[string]any{
			"subjects": grouped[k],
		}

		if k.onDemand {
			policy["on_demand"] = true
		}

		if k.provider != "" && k.provider != "internal" {
			policy["issuers"] = []map[string]any{acmeIssuer(k.provider, k.email)}
		}

		out = append(out, policy)
	}

	sortPoliciesBySpecificity(out)

	return out
}

// sortPoliciesBySpecificity orders policies so the one with the most
// specific subject comes first. Caddy picks the FIRST automation
// policy whose subjects match a name, so an on-demand wildcard such as
// `*.*.clowk.dev` listed before an exact `console.voodu.clowk.dev`
// captures that host: issuance then goes through the wildcard owner's
// `ask` endpoint, which knows nothing about the console, answers 403,
// and every TLS handshake fails with "internal error" while the
// explicit policy below it is never consulted. Same rule the Caddyfile
// adapter applies. Stable, so equally specific policies keep the order
// of the routes that produced them.
func sortPoliciesBySpecificity(policies []map[string]any) {
	sort.SliceStable(policies, func(i, j int) bool {
		wi, li := policySpecificity(policies[i])
		wj, lj := policySpecificity(policies[j])

		if wi != wj {
			return wi < wj
		}

		return li > lj
	})
}

// policySpecificity returns (fewest wildcards, most labels) across a
// policy's subjects — the best subject decides, since one exact host
// in a group is enough for that group to deserve first look.
func policySpecificity(policy map[string]any) (wildcards, labels int) {
	subjects, _ := policy["subjects"].([]string)

	wildcards, labels = 1<<30, 0

	for _, s := range subjects {
		w := strings.Count(s, "*")
		l := strings.Count(s, ".") + 1

		if w < wildcards || (w == wildcards && l > labels) {
			wildcards, labels = w, l
		}
	}

	return wildcards, labels
}

// acmeIssuer returns the Caddy issuer blob for a provider name. Today
// only "letsencrypt" has real handling; unknown providers fall back to
// a plain ACME entry so operators can add new providers in HCL without
// the plugin blocking them.
func acmeIssuer(provider, email string) map[string]any {
	issuer := map[string]any{
		"module": "acme",
	}

	if email != "" {
		issuer["email"] = email
	}

	// letsencrypt is Caddy's default directory, so leaving "ca" empty is
	// equivalent — but being explicit helps when operators read dumps.
	if provider == "letsencrypt" {
		issuer["ca"] = "https://acme-v02.api.letsencrypt.org/directory"
	}

	return issuer
}

// UpstreamForPort composes a host:port upstream from a service name and
// a port. Today we resolve service name literally — it's expected to be
// reachable as a DNS name inside the Docker network (that's how Gokku's
// networking works). If the port is zero, default to 80 (HTTP plaintext
// between ingress and upstream is fine since both are on the same host).
func UpstreamForPort(service string, port int) (string, error) {
	if service == "" {
		return "", fmt.Errorf("service is required")
	}

	if port <= 0 {
		port = 80
	}

	return fmt.Sprintf("%s:%d", service, port), nil
}
