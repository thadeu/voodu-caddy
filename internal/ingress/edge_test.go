package ingress

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func webRoute(host string) Route {
	return Route{App: "app", Host: host, Upstream: "app:80", TLSProvider: "letsencrypt"}
}

func TestBuild_ZeroSettingsChangeNothing(t *testing.T) {
	routes := []Route{webRoute("a.test")}

	got := marshal(t, Build(State{Routes: routes, WAF: WAF{Mode: WAFOff}}))

	if got != marshal(t, BuildCaddyConfig(routes)) {
		t.Fatal("a server without settings must keep its config")
	}

	for _, absent := range []string{TrafficLogPath, "log_append", "308", "waf"} {
		if strings.Contains(got, absent) {
			t.Errorf("config has %q", absent)
		}
	}
}

func TestBuild_TrafficLogByIPMode(t *testing.T) {
	cases := map[string]string{
		IPFull:  "",
		IPShort: `"request\u003eclient_ip":{"filter":"ip_mask","ipv4_cidr":24,"ipv6_cidr":48}`,
		IPOff:   `"request\u003eclient_ip":{"filter":"delete"}`,
	}

	for mode, want := range cases {
		cfg := Build(State{Settings: Settings{Traffic: TrafficSettings{Enabled: true, IPMode: mode}}})
		log := marshal(t, cfg["logging"].(map[string]any)["logs"].(map[string]any)["traffic"])

		mustContain(t, log, `"filename":"/var/log/caddy/traffic.log"`)
		mustContain(t, log, `"mode":"0600"`)

		if want == "" && strings.Contains(log, "client_ip") {
			t.Errorf("%s: the address must stay whole: %s", mode, log)
		}

		mustContain(t, log, want)
	}
}

func TestBuild_TrustedProxies(t *testing.T) {
	off := false

	none := marshal(t, Build(State{Settings: Settings{Proxy: ProxySettings{TrustCloudflare: &off}}}))

	if strings.Contains(none, "trusted_proxies") {
		t.Error("no trusted proxy was asked for")
	}

	own := marshal(t, Build(State{Settings: Settings{Proxy: ProxySettings{
		TrustCloudflare: &off, TrustedProxies: []string{"10.0.0.0/24"},
	}}}))

	mustContain(t, own, `"client_ip_headers":["X-Forwarded-For"]`)
	mustContain(t, own, `"ranges":["10.0.0.0/24"]`)
}

func TestBuild_HTTPSRedirectOnlyForTLSHosts(t *testing.T) {
	plain := Route{App: "plain", Host: "plain.test", Upstream: "plain:80"}

	blob := marshal(t, httpsRedirectRoutes([]Route{webRoute("a.test"), plain}))

	mustContain(t, blob, `"host":["a.test"]`)
	mustContain(t, blob, `"status_code":"308"`)

	if httpsRedirectRoutes([]Route{plain}) != nil {
		t.Error("a host without TLS has nowhere to go")
	}
}

func TestSettings_Validate(t *testing.T) {
	bad := []Settings{
		{Traffic: TrafficSettings{IPMode: "half"}},
		{Proxy: ProxySettings{TrustedProxies: []string{"10.0.0"}}},
	}

	for _, s := range bad {
		if s.Validate() == nil {
			t.Errorf("%+v must be refused", s)
		}
	}
}

func TestWAF_Validate(t *testing.T) {
	when := func(field, op string, values ...string) []Condition {
		return []Condition{{Field: field, Op: op, Values: values}}
	}

	bad := map[string]Rule{
		"no condition":     {ID: "a", Action: ActionBlock},
		"no value":         {ID: "a", Action: ActionBlock, When: when("path", "is")},
		"glob in a path":   {ID: "a", Action: ActionBlock, When: when("path", "is", "/a*")},
		"escape in a path": {ID: "a", Action: ActionBlock, When: when("path", "is", "/%2e")},
		"relative path":    {ID: "a", Action: ActionBlock, When: when("path", "starts_with", "admin")},
		"placeholder":      {ID: "a", Action: ActionBlock, When: when("path", "is", "/{x}")},
		"address":          {ID: "a", Action: ActionBlock, When: when("ip", "is", "999.1.1.1")},
		"country":          {ID: "a", Action: ActionBlock, When: when("country", "is", "Brazil")},
		"field":            {ID: "a", Action: ActionBlock, When: when("cookie", "is", "x")},
		"operator":         {ID: "a", Action: ActionBlock, When: when("ip", "contains", "1.1.1.1")},
		"action":           {ID: "a", Action: "drop", When: when("ip", "is", "1.1.1.1")},
		"id":               {ID: "a b", Action: ActionBlock, When: when("ip", "is", "1.1.1.1")},
		"no limit":         {ID: "a", Action: ActionSlow},
		"glob in a host":   {ID: "a", Action: ActionBlock, When: when("ip", "is", "1.1.1.1"), Hosts: []string{"api.*.test"}},
	}

	for name, rule := range bad {
		if (WAF{Mode: WAFBlock, Rules: []Rule{rule}}).Validate() == nil {
			t.Errorf("%s: must be refused", name)
		}
	}

	good := Rule{ID: "a", Action: ActionBlock, When: when("ip", "is", "1.1.1.1", "2001:db8::/32")}

	if err := (WAF{Mode: WAFBlock, Rules: []Rule{good}}).Validate(); err != nil {
		t.Error(err)
	}

	if (WAF{Mode: WAFBlock, Rules: []Rule{good, good}}).Validate() == nil {
		t.Error("the same id twice must be refused")
	}
}

func TestWAF_Active(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	past, future := now.Add(-time.Second), now.Add(time.Hour)

	country := []Condition{{Field: "country", Op: "is", Values: []string{"CN"}}}
	address := []Condition{{Field: "ip", Op: "is", Values: []string{"1.1.1.1"}}}

	waf := WAF{Rules: []Rule{
		{ID: "old", When: address, ExpiresAt: &past},
		{ID: "new", When: address, ExpiresAt: &future},
		{ID: "geo", When: country},
	}}

	active, inactive := waf.Active("", now)

	if len(active) != 1 || active[0].ID != "new" {
		t.Errorf("active: %+v", active)
	}

	if len(inactive) != 2 || inactive[1].Reason != "no country database on this server" {
		t.Errorf("inactive: %+v", inactive)
	}

	if active, _ := waf.Active("/db.mmdb", now); len(active) != 2 {
		t.Errorf("with a database the country rule runs: %+v", active)
	}
}

func TestBuild_WAFRunsFirstAndSkipsProtectedHosts(t *testing.T) {
	cfg := Build(State{
		Routes: []Route{webRoute("a.test")},
		WAF: WAF{
			Mode:           WAFBlock,
			ProtectedHosts: []string{"panel.test"},
			Rules: []Rule{{ID: "env", Action: ActionBlock, When: []Condition{
				{Field: "path", Op: "is", Values: []string{"/.env"}},
			}}},
		},
	})

	routes := cfg["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)["voodu"].(map[string]any)["routes"].([]map[string]any)

	first := marshal(t, routes[0])

	mustContain(t, first, `"handler":"subroute"`)
	mustContain(t, first, `{"path":["/.well-known/acme-challenge/*"]},{"host":["panel.test"]}`)
}

func TestCountryDB_NewestMonth(t *testing.T) {
	dir := t.TempDir()

	if CountryDB(dir) != "" || CountryDB(filepath.Join(dir, "absent")) != "" {
		t.Error("no file means no database")
	}

	for _, name := range []string{"country-2026-12.mmdb", "country-2027-01.mmdb", "country-2027-02.mmdb.tmp"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if got := CountryDB(dir); got != "/var/lib/voodu/geo/country-2027-01.mmdb" {
		t.Errorf("got %s", got)
	}
}
