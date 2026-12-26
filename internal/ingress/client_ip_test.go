package ingress

import (
	"net/netip"
	"testing"
)

func vooduServer(t *testing.T, routes []Route) map[string]any {
	t.Helper()

	apps := BuildCaddyConfig(routes)["apps"].(map[string]any)
	servers := apps["http"].(map[string]any)["servers"].(map[string]any)

	return servers["voodu"].(map[string]any)
}

func TestBuildCaddyConfig_TrustsOnlyCloudflare(t *testing.T) {
	blob := marshal(t, vooduServer(t, []Route{{App: "api", Host: "api.example.com", Upstream: "api:3000"}}))

	mustContain(t, blob, `"trusted_proxies":{"ranges":["173.245.48.0/20",`)
	mustContain(t, blob, `"source":"static"`)

	// X-Forwarded-For stays out: Cloudflare appends to the one that the
	// visitor sent, so its first entry can be made up.
	mustContain(t, blob, `"client_ip_headers":["CF-Connecting-IP"]`)
}

func TestCloudflareRanges_AreValidAndPublic(t *testing.T) {
	seen := map[string]bool{}

	for _, r := range cloudflareRanges {
		prefix, err := netip.ParsePrefix(r)
		if err != nil {
			t.Fatalf("range %q: %v", r, err)
		}

		if prefix != prefix.Masked() {
			t.Errorf("range %q has host bits set", r)
		}

		if seen[r] {
			t.Errorf("range %q is listed twice", r)
		}

		seen[r] = true

		// The docker gateway and the voodu mesh are private. Trusting them
		// would let any container choose its client address.
		if addr := prefix.Addr(); addr.IsPrivate() || addr.IsLoopback() || prefix.Bits() == 0 {
			t.Errorf("range %q is not a public Cloudflare range", r)
		}
	}
}

func TestBuildCaddyConfig_EveryRouteSendsTheClientIP(t *testing.T) {
	want := `"headers":{"request":{"set":{` +
		`"X-Forwarded-For":["{http.vars.client_ip}"],` +
		`"X-Forwarded-Host":["{http.request.hostport}"],` +
		`"X-Forwarded-Proto":["{http.request.scheme}"]}}}`

	cases := map[string]Route{
		"single upstream": {App: "a", Host: "a.example.com", Upstream: "a:1"},
		"replicas":        {App: "a", Host: "a.example.com", Upstreams: []string{"a:1", "a:2"}, LBInterval: "5s"},
		"location":        {App: "a", Host: "a.example.com", Upstream: "a:1", Locations: []Location{{Path: "/api", Strip: true}}},
		"on-demand":       {App: "a", Host: "*.example.com", Upstream: "a:1", OnDemand: true, TLSProvider: "letsencrypt", TLSAsk: "http://a:1/ask"},
	}

	for name, route := range cases {
		t.Run(name, func(t *testing.T) {
			mustContain(t, marshal(t, vooduServer(t, []Route{route})), want)
		})
	}
}
