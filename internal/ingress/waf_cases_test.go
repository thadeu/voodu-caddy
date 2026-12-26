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
			Path, IP, Method, Agent string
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

		if path == "" {
			path = "/"
		}

		if ip == "" {
			ip = brazil
		}

		if method == "" {
			method = http.MethodGet
		}

		if got := c.request(method, "a.test", path, ip, "User-Agent", tc.Request.Agent).StatusCode == 403; got != tc.Match {
			t.Errorf("%s: matched %v, want %v", tc.Name, got, tc.Match)
		}
	}
}
