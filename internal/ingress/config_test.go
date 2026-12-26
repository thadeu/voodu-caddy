package ingress

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestBuildCaddyConfig_Basic(t *testing.T) {
	cfg := BuildCaddyConfig([]Route{
		{App: "api", Host: "api.example.com", Upstream: "api:3000"},
	})

	blob := marshal(t, cfg)

	// Admin API must always be present — /load replaces the whole config
	// atomically, so if we omit it Caddy resets admin to loopback-only and
	// the plugin can't talk back.
	mustContain(t, blob, `"admin":{"listen":"0.0.0.0:2019"}`)
	mustContain(t, blob, `"listen":[":80",":443"]`)
	mustContain(t, blob, `"host":["api.example.com"]`)
	mustContain(t, blob, `"dial":"api:3000"`)
	mustContain(t, blob, `"handler":"reverse_proxy"`)

	// No TLS policies when no ACME routes.
	if strings.Contains(blob, `"automation"`) {
		t.Errorf("unexpected tls automation without acme routes: %s", blob)
	}
}

// TestBuildCaddyConfig_AccessLogAlwaysOn pins the access-log contract
// the voodu controller's ingress sampler depends on. If any of these
// asserts break, the HTTP metrics pipeline downstream silently stops
// producing data (the sampler would tail an empty/missing file).
func TestBuildCaddyConfig_AccessLogAlwaysOn(t *testing.T) {
	// Even with zero routes (clean install, no apps applied yet) we
	// want the logging block present — first request to any future
	// route gets captured without a config reapply.
	blob := marshal(t, BuildCaddyConfig(nil))

	// Top-level logger named "access" writes the file Caddy needs to
	// hit. Inside the container this is /var/log/caddy/access.log;
	// install bind-mounts the host's $STATE_DIR/logs to that path so
	// the controller can tail it from outside the container.
	mustContain(t, blob, `"logging":`)
	mustContain(t, blob, `"access":`)
	mustContain(t, blob, `"filename":"/var/log/caddy/access.log"`)
	mustContain(t, blob, `"output":"file"`)
	mustContain(t, blob, `"format":"json"`)

	// `include` filters the access logger to request lines only.
	// Without it, this file would also collect default/info chatter
	// from startup + config events, breaking line-by-line JSON parsing.
	mustContain(t, blob, `"include":["http.log.access"]`)

	// Rolling config — caps disk usage so a busy site doesn't fill the
	// volume between operator inspections.
	mustContain(t, blob, `"roll":true`)
	mustContain(t, blob, `"roll_size_mb":100`)

	// Server's `logs` block (empty {}) is what flips access logging ON
	// for the voodu server — without it the top-level "access" logger
	// would exist but never receive lines.
	mustContain(t, blob, `"voodu":{`)
	mustContain(t, blob, `"logs":{}`)

	// Filter-format encoder strips heavyweight fields the controller
	// sampler never reads (headers, cookies, TLS, IPs, resp_headers).
	// Saves ~75% on log line size + corresponding parse cost
	// downstream. Each REMOVED field is asserted individually so a
	// future "let's keep headers for debugging" change has to also
	// touch this test — making the trade-off explicit.
	mustContain(t, blob, `"format":"filter"`)
	// Note: Go's json.Marshal HTML-escapes '>' inside string keys
	// as `>` (interpreted by Caddy as '>' before the encoder
	// reads the field path). Asserting the on-the-wire form here
	// so the test reflects what actually ships to /load.
	mustContain(t, blob, "\"request\\u003eheaders\":{\"filter\":\"delete\"}")
	mustContain(t, blob, "\"request\\u003ecookies\":{\"filter\":\"delete\"}")
	mustContain(t, blob, "\"request\\u003etls\":{\"filter\":\"delete\"}")
	mustContain(t, blob, "\"request\\u003eremote_ip\":{\"filter\":\"delete\"}")
	mustContain(t, blob, `"resp_headers":{"filter":"delete"}`)

	// The query string can carry an OAuth token or a magic link.
	mustContain(t, blob, "\"request\\u003euri\":{\"filter\":\"regexp\",\"regexp\":\"\\\\?.*\",\"value\":\"\"}")

	// What MUST survive the filter (sampler reads these — removing any
	// silently breaks the HTTP metrics pipeline):
	if !strings.Contains(blob, `"wrap":{"format":"json"}`) {
		t.Fatalf("filter encoder must wrap json (controller sampler is line-by-line JSON parser): %s", blob)
	}
}

// TestAccessLogPath_Stable pins the path constant so a careless rename
// can't drift the contract between this plugin and the controller's
// sampler. Both sides hard-code this; one moving without the other
// silently kills HTTP metrics.
func TestAccessLogPath_Stable(t *testing.T) {
	if AccessLogPath != "/var/log/caddy/access.log" {
		t.Fatalf("AccessLogPath changed to %q — controller sampler must update its tail path in lockstep", AccessLogPath)
	}
}

func TestBuildCaddyConfig_TLSGroupsByProviderAndEmail(t *testing.T) {
	routes := []Route{
		{App: "api", Host: "api.x.com", Upstream: "api:3000", TLSProvider: "letsencrypt", TLSEmail: "ops@x.com"},
		{App: "web", Host: "x.com", Upstream: "web:8080", TLSProvider: "letsencrypt", TLSEmail: "ops@x.com"},
		{App: "admin", Host: "admin.x.com", Upstream: "admin:9000", TLSProvider: "letsencrypt", TLSEmail: "sec@x.com"},
		{App: "local", Host: "local.x.com", Upstream: "local:80"},
	}

	blob := marshal(t, BuildCaddyConfig(routes))

	// Two policies expected: one shared by api+web (ops@), one for admin (sec@).
	// local.x.com contributes none since it has no provider.
	if !strings.Contains(blob, `"ops@x.com"`) {
		t.Errorf("ops@ email missing: %s", blob)
	}

	if !strings.Contains(blob, `"sec@x.com"`) {
		t.Errorf("sec@ email missing: %s", blob)
	}

	if !strings.Contains(blob, "acme-v02.api.letsencrypt.org") {
		t.Errorf("letsencrypt CA endpoint missing: %s", blob)
	}
}

func TestBuildCaddyConfig_InternalProviderSkipsPolicy(t *testing.T) {
	cfg := BuildCaddyConfig([]Route{
		{App: "api", Host: "dev.local", Upstream: "api:80", TLSProvider: "internal"},
	})

	blob := marshal(t, cfg)

	// "internal" is Caddy's self-signed; no automation policy needed.
	if strings.Contains(blob, `"automation"`) {
		t.Errorf("internal provider should not produce automation block: %s", blob)
	}
}

func TestBuildCaddyConfig_OnDemandWildcard(t *testing.T) {
	routes := []Route{
		{
			App:         "tenants",
			Host:        "*.clowk.in",
			Upstream:    "app:3000",
			TLSProvider: "letsencrypt",
			TLSEmail:    "ssl@clowk.dev",
			OnDemand:    true,
			TLSAsk:      "http://app:3000/internal/allow_domain",
		},
	}

	blob := marshal(t, BuildCaddyConfig(routes))

	mustContain(t, blob, `"host":["*.clowk.in"]`)
	mustContain(t, blob, `"on_demand":true`)
	mustContain(t, blob, `"permission":{"endpoint":"http://app:3000/internal/allow_domain","module":"http"}`)
	mustContain(t, blob, `"ssl@clowk.dev"`)

	// Wildcard subject still gets issued via the configured ACME provider —
	// that's the whole point of on-demand + letsencrypt (no DNS-01 needed).
	mustContain(t, blob, `"subjects":["*.clowk.in"]`)
}

func TestBuildCaddyConfig_OnDemandAndStaticCoexist(t *testing.T) {
	routes := []Route{
		{App: "api", Host: "api.clowk.in", Upstream: "api:3000", TLSProvider: "letsencrypt", TLSEmail: "ssl@clowk.dev"},
		{
			App: "tenants", Host: "*.clowk.in", Upstream: "app:3000",
			TLSProvider: "letsencrypt", TLSEmail: "ssl@clowk.dev",
			OnDemand: true, TLSAsk: "http://app:3000/internal/allow_domain",
		},
	}

	blob := marshal(t, BuildCaddyConfig(routes))

	// Two separate policies: static (ACME only) and on-demand (ACME + ask).
	// Shared email means the same ACME account is reused across both.
	if strings.Count(blob, `"subjects":`) != 2 {
		t.Errorf("expected 2 policy subjects blocks, got:\n%s", blob)
	}

	if !strings.Contains(blob, `"on_demand":true`) {
		t.Errorf("on-demand policy flag missing: %s", blob)
	}

	// The ask URL is global under automation.on_demand.ask, not inside a policy.
	mustContain(t, blob, `"automation":{`)
	mustContain(t, blob, `"permission":{"endpoint":"http://app:3000/internal/allow_domain","module":"http"}`)
}

func TestBuildCaddyConfig_OnDemandWithoutProviderEmitsPolicy(t *testing.T) {
	routes := []Route{
		{
			App: "tenants", Host: "*.example.com", Upstream: "app:80",
			OnDemand: true, TLSAsk: "http://app/ask",
		},
	}

	blob := marshal(t, BuildCaddyConfig(routes))

	// Even without an explicit provider, on-demand still needs a policy
	// so Caddy picks up the on_demand flag for these subjects.
	mustContain(t, blob, `"on_demand":true`)
	mustContain(t, blob, `"subjects":["*.example.com"]`)
}

func TestBuildCaddyConfig_LocationsPreserveAndStrip(t *testing.T) {
	routes := []Route{
		{
			App:      "api",
			Host:     "api.example.com",
			Upstream: "api:3000",
			Locations: []Location{
				{Path: "/api/v1"},
				{Path: "/api/v2"},
			},
		},
		{
			App:      "docs",
			Host:     "example.com",
			Upstream: "docs:80",
			Locations: []Location{
				{Path: "/docs/voodu", Strip: true},
			},
		},
	}

	blob := marshal(t, BuildCaddyConfig(routes))

	// Two routes for api (v1, v2) + one for docs → 3 routes total under
	// the voodu server. Each emits its own "terminal":true entry, so
	// count those as a proxy for route count.
	if got := strings.Count(blob, `"terminal":true`); got != 3 {
		t.Errorf("expected 3 terminal routes (2 api locations + 1 docs), got %d: %s", got, blob)
	}

	// Both patterns emitted per location — exact prefix + subpaths.
	mustContain(t, blob, `"path":["/api/v1","/api/v1/*"]`)
	mustContain(t, blob, `"path":["/api/v2","/api/v2/*"]`)
	mustContain(t, blob, `"path":["/docs/voodu","/docs/voodu/*"]`)

	// Strip emits a rewrite handler BEFORE reverse_proxy.
	mustContain(t, blob, `"strip_path_prefix":"/docs/voodu"`)

	// Non-strip locations must NOT get a rewrite handler (otherwise the
	// upstream would see a mangled URI).
	if strings.Contains(blob, `"strip_path_prefix":"/api/v1"`) {
		t.Errorf("unexpected rewrite on non-strip location: %s", blob)
	}
}

func TestBuildCaddyConfig_RootPathIsCatchAll(t *testing.T) {
	// path = "/" or "" collapses to a host-only route. Keeps the HCL
	// `location { path = "/" }` shape equivalent to omitting location
	// entirely, without surprising the operator.
	routes := []Route{
		{
			App: "api", Host: "api.example.com", Upstream: "api:3000",
			Locations: []Location{{Path: "/"}},
		},
	}

	blob := marshal(t, BuildCaddyConfig(routes))

	if strings.Contains(blob, `"path"`) {
		t.Errorf("root path should not emit a path matcher: %s", blob)
	}

	mustContain(t, blob, `"host":["api.example.com"]`)
}

func TestBuildCaddyConfig_VersionedAPIFanOut(t *testing.T) {
	// Two services sharing a host, each owning a path prefix — the
	// canonical versioned-API example from the docs.
	routes := []Route{
		{
			App: "api-v1", Host: "api.example.com", Upstream: "api-v1:3000",
			Locations: []Location{{Path: "/api/v1"}},
		},
		{
			App: "api-v2", Host: "api.example.com", Upstream: "api-v2:3000",
			Locations: []Location{{Path: "/api/v2"}},
		},
	}

	blob := marshal(t, BuildCaddyConfig(routes))

	mustContain(t, blob, `"dial":"api-v1:3000"`)
	mustContain(t, blob, `"dial":"api-v2:3000"`)
	mustContain(t, blob, `"path":["/api/v1","/api/v1/*"]`)
	mustContain(t, blob, `"path":["/api/v2","/api/v2/*"]`)
}

func TestBuildCaddyConfig_SharedHostLongestPathFirst(t *testing.T) {
	// api owns the host (no location) and turbo takes one path of it.
	// api sorts first by name, so without the order its catch-all would
	// take /v3/newCall too.
	routes := []Route{
		{App: "ws-api", Host: "52.67.32.220", Upstream: "api:8080", TLSProvider: "letsencrypt", TLSEmail: "ops@x.com"},
		{
			App: "ws-turbo", Host: "52.67.32.220", Upstream: "turbo:8090",
			TLSProvider: "letsencrypt", TLSEmail: "ops@x.com",
			Locations: []Location{{Path: "/v3"}, {Path: "/v3/newCall"}},
		},
	}

	blob := marshal(t, BuildCaddyConfig(routes))

	newCall := strings.Index(blob, `"path":["/v3/newCall","/v3/newCall/*"]`)
	v3 := strings.Index(blob, `"path":["/v3","/v3/*"]`)
	api := strings.Index(blob, `"dial":"api:8080"`)

	if newCall < 0 || v3 < 0 || api < 0 {
		t.Fatalf("missing routes: %s", blob)
	}

	if !(newCall < v3 && v3 < api) {
		t.Errorf("want /v3/newCall, then /v3, then the catch-all of api: %s", blob)
	}

	if strings.Count(blob, `"52.67.32.220"`) != 4 {
		t.Errorf("the host must be once in the tls policy (3 routes + 1 subject): %s", blob)
	}
}

func TestBuildCaddyConfig_MultiUpstreamEmitsLBPolicy(t *testing.T) {
	// Replicas = 2 → two dials + selection_policy. Default policy is
	// round_robin when the operator didn't set one explicitly.
	routes := []Route{
		{
			App:       "api",
			Host:      "api.example.com",
			Upstreams: []string{"api-0:3000", "api-1:3000"},
		},
	}

	blob := marshal(t, BuildCaddyConfig(routes))

	mustContain(t, blob, `"dial":"api-0:3000"`)
	mustContain(t, blob, `"dial":"api-1:3000"`)
	mustContain(t, blob, `"selection_policy":{"policy":"round_robin"}`)
	// The hand-off defaults: a refused dial is retried on the other upstream
	// instead of surfacing as a 502, and the dead one leaves rotation.
	mustContain(t, blob, `"try_duration":"5s"`)
	mustContain(t, blob, `"retries":3`)
	mustContain(t, blob, `"passive":{"fail_duration":"10s","max_fails":1}`)
}

func TestBuildCaddyConfig_MultiUpstreamHonorsLBPolicy(t *testing.T) {
	routes := []Route{
		{
			App:       "api",
			Host:      "api.example.com",
			Upstreams: []string{"api-0:3000", "api-1:3000"},
			LBPolicy:  "least_conn",
		},
	}

	blob := marshal(t, BuildCaddyConfig(routes))

	mustContain(t, blob, `"selection_policy":{"policy":"least_conn"}`)
}

func TestBuildCaddyConfig_SingleUpstreamHoldsRequestsDuringSwap(t *testing.T) {
	// A single-replica deployment that replaces its pod in place has no
	// upstream for a moment. The route waits for it instead of a 503, and
	// carries no selection policy (there is nothing to choose between).
	routes := []Route{
		{App: "api", Host: "api.example.com", Upstream: "api:3000"},
	}

	blob := marshal(t, BuildCaddyConfig(routes))

	mustContain(t, blob, `"try_duration":"30s"`)
	mustContain(t, blob, `"try_interval":"250ms"`)

	if strings.Contains(blob, `"selection_policy"`) {
		t.Errorf("single-upstream route should not carry a selection policy: %s", blob)
	}

	if strings.Contains(blob, `"health_checks"`) {
		t.Errorf("single-upstream route without an interval should not carry health_checks: %s", blob)
	}
}

func TestBuildCaddyConfig_ActiveHealthCheckFromInterval(t *testing.T) {
	routes := []Route{
		{
			App:             "api",
			Host:            "api.example.com",
			Upstreams:       []string{"api-0:3000", "api-1:3000"},
			LBInterval:      "5s",
			HealthCheckPath: "/healthz",
		},
	}

	blob := marshal(t, BuildCaddyConfig(routes))

	mustContain(t, blob, `"health_checks":{"active":{`)
	mustContain(t, blob, `"uri":"/healthz"`)
	mustContain(t, blob, `"interval":"5s"`)
}

func TestBuildCaddyConfig_ActiveHealthCheckDefaultsPath(t *testing.T) {
	// LBInterval without HealthCheckPath → probe "/" (Caddy's own
	// default). We fill it in explicitly so the config dump is
	// self-describing.
	routes := []Route{
		{
			App:        "api",
			Host:       "api.example.com",
			Upstreams:  []string{"api-0:3000"},
			LBInterval: "10s",
		},
	}

	blob := marshal(t, BuildCaddyConfig(routes))

	mustContain(t, blob, `"uri":"/"`)
	mustContain(t, blob, `"interval":"10s"`)
}

func TestBuildCaddyConfig_NoHCWhenIntervalOmitted(t *testing.T) {
	routes := []Route{
		{App: "api", Host: "api.example.com", Upstreams: []string{"api-0:3000", "api-1:3000"}},
	}

	blob := marshal(t, BuildCaddyConfig(routes))

	// Passive observation is always on for a multi-upstream route (it is
	// what takes a retired replica out of rotation); ACTIVE probing is the
	// opt-in that LBInterval turns on.
	if strings.Contains(blob, `"active"`) {
		t.Errorf("no LBInterval should produce no active HC block: %s", blob)
	}

	mustContain(t, blob, `"passive"`)
}

func TestUpstreamForPort(t *testing.T) {
	up, err := UpstreamForPort("api", 3000)
	if err != nil || up != "api:3000" {
		t.Errorf("got (%q, %v)", up, err)
	}

	// Zero port defaults to 80 — accessories listening on stdin docker
	// don't always expose a port explicitly.
	up, _ = UpstreamForPort("api", 0)
	if up != "api:80" {
		t.Errorf("default port: %q", up)
	}

	if _, err := UpstreamForPort("", 80); err == nil {
		t.Error("empty service should error")
	}
}

func marshal(t *testing.T, v any) string {
	t.Helper()

	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}

	return string(b)
}

func mustContain(t *testing.T, blob, substr string) {
	t.Helper()

	if !strings.Contains(blob, substr) {
		t.Errorf("missing %q in:\n%s", substr, blob)
	}
}

// Caddy uses the FIRST automation policy whose subjects match, so an
// on-demand wildcard declared before an exact host would swallow it and
// route its issuance through the wildcard owner's ask endpoint. The
// exact host must come out first regardless of route order.
func TestBuildCaddyConfig_ExactHostPolicyPrecedesOnDemandWildcard(t *testing.T) {
	routes := []Route{
		{
			App: "clowk-web", Host: "*.clowk.dev", Upstream: "web:3000",
			TLSProvider: "letsencrypt", TLSEmail: "ssl@clowk.dev",
			OnDemand: true, TLSAsk: "http://web.clowk:3000/internal/allow_domain",
		},
		{
			App: "clowk-web", Host: "*.*.clowk.dev", Upstream: "web:3000",
			TLSProvider: "letsencrypt", TLSEmail: "ssl@clowk.dev",
			OnDemand: true, TLSAsk: "http://web.clowk:3000/internal/allow_domain",
		},
		{
			App: "vdui-web", Host: "console.voodu.clowk.dev", Upstream: "web:3000",
			TLSProvider: "letsencrypt", TLSEmail: "ops@clowk.in",
		},
	}

	policies := tlsPolicies(routes)

	if len(policies) != 2 {
		t.Fatalf("expected 2 policies, got %d", len(policies))
	}

	first, _ := policies[0]["subjects"].([]string)

	if len(first) != 1 || first[0] != "console.voodu.clowk.dev" {
		t.Fatalf("exact host must be the first policy, got %v", first)
	}

	if _, onDemand := policies[0]["on_demand"]; onDemand {
		t.Fatalf("exact host policy must not be on-demand")
	}

	second, _ := policies[1]["subjects"].([]string)

	if strings.Join(second, ",") != "*.clowk.dev,*.*.clowk.dev" {
		t.Fatalf("wildcard group should keep route order, got %v", second)
	}
}

func TestPolicySpecificity(t *testing.T) {
	cases := []struct {
		subjects  []string
		wildcards int
		labels    int
	}{
		{[]string{"console.voodu.clowk.dev"}, 0, 4},
		{[]string{"*.clowk.dev", "*.*.clowk.dev"}, 1, 3},
		{[]string{"*.*.clowk.dev"}, 2, 4},
		{[]string{"*.clowk.dev", "api.clowk.dev"}, 0, 3},
		{nil, 1 << 30, 0},
	}

	for _, c := range cases {
		w, l := policySpecificity(map[string]any{"subjects": c.subjects})

		if w != c.wildcards || l != c.labels {
			t.Errorf("%v: got (%d,%d), want (%d,%d)", c.subjects, w, l, c.wildcards, c.labels)
		}
	}
}

// Caddy 2.10+ skips the certificate of a host under a managed wildcard.
// An on-demand wildcard never gets a certificate, so the explicit host
// must stay managed and the on-demand wildcards must be skipped.
func TestBuildCaddyConfig_SkipsOnDemandWildcardCertificates(t *testing.T) {
	routes := []Route{
		{
			App: "clowk-web", Host: "*.clowk.dev", Upstream: "web:3000",
			TLSProvider: "letsencrypt", TLSEmail: "ssl@clowk.dev",
			OnDemand: true, TLSAsk: "http://web.clowk:3000/internal/allow_domain",
		},
		{
			App: "clowk-web2", Host: "*.clowk.dev", Upstream: "web:3000",
			TLSProvider: "letsencrypt", TLSEmail: "ssl@clowk.dev",
			OnDemand: true, TLSAsk: "http://web.clowk:3000/internal/allow_domain",
		},
		{
			App: "clowk-web", Host: "*.*.clowk.dev", Upstream: "web:3000",
			TLSProvider: "letsencrypt", TLSEmail: "ssl@clowk.dev",
			OnDemand: true, TLSAsk: "http://web.clowk:3000/internal/allow_domain",
		},
		{
			App: "hallel", Host: "hallel.clowk.dev", Upstream: "hallel:3000",
			TLSProvider: "letsencrypt", TLSEmail: "ssl@clowk.dev",
		},
	}

	blob := marshal(t, BuildCaddyConfig(routes))

	mustContain(t, blob, `"automatic_https":{"skip_certificates":["*.*.clowk.dev","*.clowk.dev"]}`)
}

func TestBuildCaddyConfig_NoSkipWithoutOnDemandWildcard(t *testing.T) {
	routes := []Route{
		{App: "hallel", Host: "hallel.clowk.dev", Upstream: "hallel:3000", TLSProvider: "letsencrypt", TLSEmail: "ssl@clowk.dev"},
	}

	blob := marshal(t, BuildCaddyConfig(routes))

	if strings.Contains(blob, "skip_certificates") {
		t.Fatalf("no on-demand wildcard, no skip: %s", blob)
	}
}

func TestBuildCaddyConfig_EdgeErrorPageFor502To504(t *testing.T) {
	routes := []Route{
		{App: "api", Host: "api.example.com", Upstream: "api:3000"},
	}

	blob := marshal(t, BuildCaddyConfig(routes))

	mustContain(t, blob, `"errors":{"routes"`)
	mustContain(t, blob, `{http.error.status_code} \u003e= 502`)
	mustContain(t, blob, `"status_code":"{http.error.status_code}"`)
	mustContain(t, blob, `Voltamos em instantes`)
	mustContain(t, blob, `"Retry-After":["5"]`)
}
