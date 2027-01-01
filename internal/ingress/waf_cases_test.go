package ingress

import (
	"encoding/json"
	"net/http"
	"os"
	"testing"
)

// waf_cases.json is shared with voodu-webui, which tests a rule on the last
// 24 hours before anybody turns it on. That test is worth something only
// if it says what Caddy will do. Change the file in both projects.

type wafCases struct {
	Matches []struct {
		Name    string    `json:"name"`
		When    Condition `json:"when"`
		Match   bool      `json:"match"`
		Request struct {
			Host, Path, IP, Method, Agent string
		} `json:"request"`
	} `json:"matches"`

	Refused []struct {
		Name string    `json:"name"`
		When Condition `json:"when"`
	} `json:"refused"`
}

func readWAFCases(t *testing.T) wafCases {
	t.Helper()

	raw, err := os.ReadFile("testdata/waf_cases.json")
	if err != nil {
		t.Fatal(err)
	}

	var cases wafCases

	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}

	return cases
}

func TestWAFCases_Validation(t *testing.T) {
	cases := readWAFCases(t)

	for _, tc := range cases.Matches {
		if err := tc.When.validate(); err != nil {
			t.Errorf("%s: %v", tc.Name, err)
		}
	}

	for _, tc := range cases.Refused {
		if tc.When.validate() == nil {
			t.Errorf("%s: accepted", tc.Name)
		}
	}
}

func TestRealCaddy_WAFCases(t *testing.T) {
	c := startCaddy(t)
	app := upstream(t)

	for _, tc := range readWAFCases(t).Matches {
		err := c.load(State{
			Routes:    []Route{{App: "a", Host: "a.test", Upstream: app}},
			CountryDB: "test",
			WAF: WAF{Mode: WAFBlock, Rules: []Rule{
				{ID: "case", Action: ActionBlock, When: []Condition{tc.When}},
			}},
		})
		if err != nil {
			t.Fatalf("%s: %v", tc.Name, err)
		}

		path, ip, method := tc.Request.Path, tc.Request.IP, tc.Request.Method

		host := tc.Request.Host

		if host == "" {
			host = "a.test"
		}

		if path == "" {
			path = "/"
		}

		if ip == "" {
			ip = brazil
		}

		if method == "" {
			method = http.MethodGet
		}

		if got := c.request(method, host, path, ip, "User-Agent", tc.Request.Agent).StatusCode == 403; got != tc.Match {
			t.Errorf("%s: matched %v, want %v", tc.Name, got, tc.Match)
		}
	}
}

// The console keeps only the name of a browser, so it cannot answer these and
// they are not in the shared file.
func TestRealCaddy_WholeUserAgent(t *testing.T) {
	c := startCaddy(t)
	app := upstream(t)

	for _, tc := range []struct {
		op, value, agent string
		match            bool
	}{
		{"is", "Mozilla/5.0", "mozilla/5.0", true},
		{"is", "Mozilla/5.0", "Mozilla/5.0 (X11)", false},
		{"is_not", "Mozilla/5.0", "curl/8", true},
		{"starts_with", "python-", "python-requests/2", true},
		{"starts_with", "python-", "x python-requests/2", false},
		{"ends_with", "(+bot)", "Crawler/1 (+bot)", true},
		{"matches", `curl/[0-7]\.`, "curl/7.88", true},
		{"matches", `curl/[0-7]\.`, "curl/8.5", false},
		{"not_matches", "^Mozilla", "curl/8.5", true},
	} {
		err := c.load(State{
			Routes: []Route{{App: "a", Host: "a.test", Upstream: app}},
			WAF: WAF{Mode: WAFBlock, Rules: []Rule{{
				ID: "agent", Action: ActionBlock,
				When: []Condition{{Field: "browser", Op: tc.op, Values: []string{tc.value}}},
			}}},
		})
		if err != nil {
			t.Fatal(err)
		}

		if got := c.get("a.test", "/", brazil, "User-Agent", tc.agent).StatusCode == 403; got != tc.match {
			t.Errorf("%s %q on %q: matched %v", tc.op, tc.value, tc.agent, got)
		}
	}
}

// One rule for a domain and everything under it, in the hosts of the rule and
// with another condition beside it.
func TestRealCaddy_WildcardHosts(t *testing.T) {
	c := startCaddy(t)
	app := upstream(t)

	abroad := []Condition{{Field: "country", Op: "is_not", Values: []string{"BR"}}}

	err := c.load(State{
		Routes: []Route{
			{App: "a", Host: "eime.test", Upstream: app},
			{App: "b", Host: "*.eime.test", Upstream: app},
			{App: "c", Host: "api.sandbox.eime.test", Upstream: app},
			{App: "d", Host: "other.test", Upstream: app},
		},
		CountryDB: "test",
		WAF: WAF{Mode: WAFBlock, Rules: []Rule{
			{ID: "abroad", Action: ActionBlock, When: abroad, Hosts: []string{"*.eime.test", "plain.test"}},
			{ID: "limit", Action: ActionSlow, Hosts: []string{"*.other.test"}, Limit: &Limit{Requests: 1, WindowSeconds: 60}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, host := range []string{"eime.test", "api.eime.test", "api.sandbox.eime.test", "plain.test"} {
		if got := c.get(host, "/", netherlands).StatusCode; got != 403 {
			t.Errorf("%s from abroad: %d", host, got)
		}

		if got := c.get(host, "/", brazil).StatusCode; got == 403 {
			t.Errorf("%s from Brazil is refused", host)
		}
	}

	if got := c.get("other.test", "/", netherlands).StatusCode; got != 200 {
		t.Errorf("another domain: %d", got)
	}

	if got := c.get("other.test", "/", netherlands).StatusCode; got != 429 {
		t.Errorf("a limit on a wildcard: %d", got)
	}
}
