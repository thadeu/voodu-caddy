package ingress

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thadeu/voodu-caddy/internal/caddyapi"
)

// These tests run the generated config in a real Caddy, because only
// Caddy knows if a config is valid and what it does. They need a binary
// with the modules of the Dockerfile:
//
//	VOODU_TEST_CADDY=/path/to/caddy go test ./internal/ingress
//
// testdata/country.mmdb is a small database made for these tests. It has
// the layout of the DB-IP Lite and GeoLite2 files.

const (
	brazil      = "200.147.3.157"
	netherlands = "185.220.101.1"
	china       = "114.114.114.114"
	private     = "192.168.7.7"
)

type realCaddy struct {
	t     *testing.T
	dir   string
	admin string
	port  string
}

func freePort(t *testing.T) string {
	t.Helper()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	defer l.Close()

	return fmt.Sprint(l.Addr().(*net.TCPAddr).Port)
}

func startCaddy(t *testing.T) *realCaddy {
	t.Helper()

	binary := os.Getenv("VOODU_TEST_CADDY")

	if binary == "" {
		t.Skip("VOODU_TEST_CADDY is not set")
	}

	c := &realCaddy{t: t, dir: t.TempDir(), admin: "127.0.0.1:" + freePort(t), port: freePort(t)}

	config := filepath.Join(c.dir, "empty.json")

	if err := os.WriteFile(config, []byte(`{"admin":{"listen":"`+c.admin+`"}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(binary, "run", "--config", config)
	cmd.Env = append(os.Environ(), "HOME="+c.dir, "XDG_DATA_HOME="+c.dir, "XDG_CONFIG_HOME="+c.dir)

	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})

	for range 50 {
		if resp, err := http.Get("http://" + c.admin + "/config/"); err == nil {
			resp.Body.Close()

			return c
		}

		time.Sleep(100 * time.Millisecond)
	}

	t.Fatal("Caddy did not start")

	return nil
}

// load sends the state with the ports and paths of the test. Loopback is
// a trusted proxy, so a test can choose the visitor's address.
func (c *realCaddy) load(state State) error {
	state.Settings.Proxy.TrustedProxies = []string{"127.0.0.1"}

	return c.loadAsIs(state)
}

// loadAsIs keeps the trusted proxies of the state.
func (c *realCaddy) loadAsIs(state State) error {
	c.t.Helper()

	if state.CountryDB != "" {
		path, err := filepath.Abs("testdata/country.mmdb")
		if err != nil {
			return err
		}

		state.CountryDB = path
	}

	cfg := Build(state)
	cfg["admin"] = map[string]any{"listen": c.admin}

	server := cfg["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)["voodu"].(map[string]any)
	server["listen"] = []string{"127.0.0.1:" + c.port}
	server["automatic_https"] = map[string]any{"disable": true}

	raw, _ := json.Marshal(cfg)
	raw = bytes.ReplaceAll(raw, []byte("/var/log/caddy"), []byte(c.dir))

	return caddyapi.New("http://" + c.admin).Load(json.RawMessage(raw))
}

func (c *realCaddy) get(host, path, ip string, headers ...string) *http.Response {
	c.t.Helper()

	return c.request(http.MethodGet, host, path, ip, headers...)
}

func (c *realCaddy) request(method, host, path, ip string, headers ...string) *http.Response {
	c.t.Helper()

	req, err := http.NewRequest(method, "http://127.0.0.1:"+c.port+path, nil)
	if err != nil {
		c.t.Fatal(err)
	}

	req.Host = host
	req.Header.Set("X-Forwarded-For", ip)

	for i := 0; i < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}

	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		c.t.Fatal(err)
	}

	resp.Body.Close()

	return resp
}

func (c *realCaddy) lines(name string) []map[string]any {
	c.t.Helper()

	time.Sleep(100 * time.Millisecond)

	raw, err := os.ReadFile(filepath.Join(c.dir, name))
	if err != nil {
		c.t.Fatal(err)
	}

	var out []map[string]any

	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var entry map[string]any

		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			c.t.Fatalf("%s: %v in %s", name, err, line)
		}

		out = append(out, entry)
	}

	return out
}

func upstream(t *testing.T) string {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/own-403" {
			w.WriteHeader(http.StatusForbidden)
		}

		fmt.Fprint(w, "app")
	}))
	t.Cleanup(app.Close)

	return strings.TrimPrefix(app.URL, "http://")
}

func TestRealCaddy_Logs(t *testing.T) {
	c := startCaddy(t)

	state := State{
		Routes:   []Route{{App: "a", Host: "a.test", Upstream: upstream(t)}},
		Settings: Settings{Traffic: TrafficSettings{Enabled: true}},
	}

	if err := c.load(state); err != nil {
		t.Fatal(err)
	}

	c.get("a.test", "/callback?token=secret", brazil, "User-Agent", "Mozilla/5.0")

	line := c.lines("traffic.log")[0]
	request := line["request"].(map[string]any)

	if request["client_ip"] != brazil || request["uri"] != "/callback" || line["ua"] != "Mozilla/5.0" {
		t.Errorf("traffic line: %v", line)
	}

	if _, has := request["headers"]; has {
		t.Errorf("headers in the traffic log: %v", request)
	}

	info, _ := os.Stat(filepath.Join(c.dir, "traffic.log"))

	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", info.Mode())
	}

	access := c.lines("access.log")[0]

	if raw := fmt.Sprint(access); strings.Contains(raw, brazil) || strings.Contains(raw, "secret") || strings.Contains(raw, "Mozilla") {
		t.Errorf("access line: %v", access)
	}

	state.Settings.Traffic.IPMode = IPShort

	if err := c.load(state); err != nil {
		t.Fatal(err)
	}

	c.get("a.test", "/", brazil)

	lines := c.lines("traffic.log")

	if got := lines[len(lines)-1]["request"].(map[string]any)["client_ip"]; got != "200.147.3.0" {
		t.Errorf("short address: %v", got)
	}
}

// Each option of the traffic log, seen in the line that a request leaves.
func TestRealCaddy_TrafficSettings(t *testing.T) {
	c := startCaddy(t)
	route := Route{App: "a", Host: "a.test", Upstream: upstream(t)}

	for mode, want := range map[string]any{IPFull: brazil, IPShort: "200.147.3.0", IPOff: nil} {
		if err := c.load(State{Routes: []Route{route}, Settings: Settings{Traffic: TrafficSettings{Enabled: true, IPMode: mode}}}); err != nil {
			t.Fatal(err)
		}

		c.get("a.test", "/"+mode, brazil)

		lines := c.lines("traffic.log")
		request := lines[len(lines)-1]["request"].(map[string]any)

		if request["uri"] != "/"+mode || request["client_ip"] != want {
			t.Errorf("ip_mode %s: %v", mode, request)
		}

		if raw := fmt.Sprint(lines[len(lines)-1]); mode != IPFull && strings.Contains(raw, brazil) {
			t.Errorf("ip_mode %s left the address: %s", mode, raw)
		}
	}

	before := len(c.lines("traffic.log"))

	if err := c.load(State{Routes: []Route{route}}); err != nil {
		t.Fatal(err)
	}

	if got := c.get("a.test", "/off", brazil).StatusCode; got != http.StatusOK {
		t.Errorf("the site stopped with the log: %d", got)
	}

	if got := len(c.lines("traffic.log")); got != before {
		t.Errorf("%d lines after turning off, %d before", got, before)
	}
}

// Who may name the visitor. The test itself is the peer, so it stands for
// Cloudflare when loopback is one of its ranges.
func TestRealCaddy_TrustedProxies(t *testing.T) {
	ranges := cloudflareRanges
	cloudflareRanges = append([]string{"127.0.0.0/8"}, ranges...)

	t.Cleanup(func() { cloudflareRanges = ranges })

	c := startCaddy(t)
	route := Route{App: "a", Host: "a.test", Upstream: upstream(t)}
	yes, no := true, false

	cases := []struct {
		name  string
		proxy ProxySettings
		want  string
	}{
		{"Cloudflare is trusted unless turned off", ProxySettings{}, brazil},
		{"Cloudflare on", ProxySettings{TrustCloudflare: &yes}, brazil},
		{"nobody", ProxySettings{TrustCloudflare: &no}, "127.0.0.1"},
		{"my proxy", ProxySettings{TrustCloudflare: &no, TrustedProxies: []string{"127.0.0.1"}}, china},
		{"another proxy", ProxySettings{TrustCloudflare: &no, TrustedProxies: []string{"10.0.0.0/24"}}, "127.0.0.1"},
	}

	for _, tc := range cases {
		settings := Settings{Traffic: TrafficSettings{Enabled: true}, Proxy: tc.proxy}

		if err := c.loadAsIs(State{Routes: []Route{route}, Settings: settings}); err != nil {
			t.Fatal(err)
		}

		c.get("a.test", "/", china, "CF-Connecting-IP", brazil)

		lines := c.lines("traffic.log")

		if got := lines[len(lines)-1]["request"].(map[string]any)["client_ip"]; got != tc.want {
			t.Errorf("%s: %v, want %s", tc.name, got, tc.want)
		}
	}
}

func TestRealCaddy_HTTPSRedirect(t *testing.T) {
	c := startCaddy(t)

	route := webRoute("a.test")
	route.Upstream = upstream(t)

	if err := c.load(State{Routes: []Route{route}, Settings: Settings{HTTPSRedirect: true}}); err != nil {
		t.Fatal(err)
	}

	resp := c.get("a.test", "/x?y=1", brazil)

	if resp.StatusCode != http.StatusPermanentRedirect || resp.Header.Get("Location") != "https://a.test/x?y=1" {
		t.Errorf("%d %s", resp.StatusCode, resp.Header.Get("Location"))
	}

	if got := c.get("a.test", "/x", brazil, "X-Forwarded-Proto", "https").StatusCode; got != http.StatusOK {
		t.Errorf("behind a proxy that has HTTPS: %d", got)
	}

	if got := c.get("a.test", "/.well-known/acme-challenge/x", brazil).StatusCode; got == http.StatusPermanentRedirect {
		t.Error("the certificate check was redirected")
	}

	if err := c.load(State{Routes: []Route{route}}); err != nil {
		t.Fatal(err)
	}

	if got := c.get("a.test", "/x", brazil).StatusCode; got != http.StatusOK {
		t.Errorf("turned off: %d", got)
	}
}

func TestRealCaddy_WAF(t *testing.T) {
	c := startCaddy(t)

	is := func(field, op string, values ...string) Condition {
		return Condition{Field: field, Op: op, Values: values}
	}

	state := State{
		Routes: []Route{
			{App: "a", Host: "a.test", Upstream: upstream(t)},
			{App: "p", Host: "panel.test", Upstream: upstream(t)},
		},
		Settings:  Settings{Traffic: TrafficSettings{Enabled: true}},
		CountryDB: "test",
		WAF: WAF{
			Mode:           WAFBlock,
			ProtectedHosts: []string{"panel.test"},
			Rules: []Rule{
				{ID: "office", Action: ActionAllow, When: []Condition{is("ip", "is", "203.0.113.0/24")}},
				{ID: "seen", Action: ActionRecord, When: []Condition{is("country", "is", "CN", "RU")}},
				{ID: "asia", Action: ActionRecord, When: []Condition{is("country", "is", "CN", "JP")}},
				{ID: "env", Action: ActionBlock, When: []Condition{is("path", "is", "/.env", "/wp-login.php")}},
				{ID: "tool", Action: ActionBlock, When: []Condition{is("browser", "contains", "sqlmap", "nikto")}},
				{ID: "admin", Action: ActionBlock, When: []Condition{
					is("path", "starts_with", "/admin"),
					is("path", "is_not", "/admin/health"),
					is("country", "is_not", "BR"),
				}},
				{ID: "other", Action: ActionBlock, Hosts: []string{"b.test"}, When: []Condition{is("method", "is", "GET")}},
				{ID: "api", Action: ActionSlow, Limit: &Limit{Requests: 3, WindowSeconds: 60}, When: []Condition{is("path", "starts_with", "/api")}},
			},
		},
	}

	if err := c.load(state); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name, host, path, ip, agent string
		status                      int
		rule                        string
	}{
		{"home", "a.test", "/", netherlands, "", 200, ""},
		{"exact path", "a.test", "/.env", brazil, "", 403, "block:env"},
		{"escaped", "a.test", "/%2eenv", brazil, "", 403, "block:env"},
		{"upper case", "a.test", "/.ENV", brazil, "", 403, "block:env"},
		{"double slash", "a.test", "//.env", brazil, "", 403, "block:env"},
		{"dot segment", "a.test", "/./.env", brazil, "", 403, "block:env"},
		{"parameter", "a.test", "/.env;x", brazil, "", 200, ""},
		{"escaped slash", "a.test", "/x/%2e%2e/.env", brazil, "", 403, "block:env"},
		{"allowed first", "a.test", "/.env", "203.0.113.9", "", 200, "allow:office"},
		{"tool", "a.test", "/", brazil, "SQLMap/1.7", 403, "block:tool"},
		{"admin from Brazil", "a.test", "/admin", brazil, "", 200, ""},
		{"admin from abroad", "a.test", "/admin/users", netherlands, "", 403, "block:admin"},
		{"second path condition", "a.test", "/admin/health", netherlands, "", 200, ""},
		{"unknown country", "a.test", "/admin", private, "", 200, ""},
		{"panel", "panel.test", "/.env", brazil, "", 200, ""},
		{"certificate check", "a.test", "/.well-known/acme-challenge/x", brazil, "sqlmap", 200, ""},
		{"record", "a.test", "/", china, "", 200, ""},
		{"record, then block", "a.test", "/.env", china, "", 403, "block:env"},
		{"the app's own 403", "a.test", "/own-403", brazil, "", 403, ""},
	}

	for _, tc := range cases {
		if got := c.get(tc.host, tc.path, tc.ip, "User-Agent", tc.agent).StatusCode; got != tc.status {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.status)
		}

		lines := c.lines("traffic.log")
		last := lines[len(lines)-1]
		rule, _ := last["waf"].(string)

		if rule != tc.rule {
			t.Errorf("%s: logged %q, want %q", tc.name, rule, tc.rule)
		}

		seen, _ := last["waf_seen"].(string)

		if want := map[bool]string{true: ",seen,asia"}[tc.ip == china]; seen != want {
			t.Errorf("%s: waf_seen is %q, want %q", tc.name, seen, want)
		}
	}

	var statuses []int

	for range 5 {
		statuses = append(statuses, c.get("a.test", "/api/x", netherlands).StatusCode)
	}

	if fmt.Sprint(statuses) != "[200 200 200 429 429]" {
		t.Errorf("limit: %v", statuses)
	}

	lines := c.lines("traffic.log")

	if lines[len(lines)-1]["waf"] != "slow_down:api" || lines[len(lines)-3]["waf"] != nil {
		t.Errorf("limit log: %v", lines[len(lines)-3:])
	}

	if err := c.load(state); err != nil {
		t.Fatal(err)
	}

	if got := c.get("a.test", "/api/x", netherlands).StatusCode; got != 429 {
		t.Errorf("after a reload: %d", got)
	}

	for range 5 {
		if got := c.get("a.test", "/api/x", "203.0.113.9").StatusCode; got != 200 {
			t.Errorf("an allowed address was limited: %d", got)
		}
	}

	limited := func(ip string) bool { return c.get("a.test", "/api/x", ip).StatusCode == 429 }

	networks := map[string][]string{
		"full":        {"2804:14c:0:1:a::1", "2804:14c:0:1:b::1", "2804:14c:0:1:c::1", "2804:14c:0:1::9"},
		"zeros":       {"2a01:4f8::1:2:3:4", "2a01:4f8::5:6:7:8", "2a01:4f8:0:0:1::1", "2a01:4f8::2"},
		"fourth zero": {"2a01:4f9:7::1", "2a01:4f9:7::2:1", "2a01:4f9:7::3", "2a01:4f9:7::a:b:c:d"},
	}

	for name, ips := range networks {
		var got []bool

		for _, ip := range ips {
			got = append(got, limited(ip))
		}

		if fmt.Sprint(got) != "[false false false true]" {
			t.Errorf("IPv6 /64, %s: %v", name, got)
		}
	}

	if limited("2804:14c:0:2::1") || limited("8.8.8.8") {
		t.Error("another network shares the limit")
	}

	state.WAF.Mode = WAFRecord

	if err := c.load(state); err != nil {
		t.Fatal(err)
	}

	if got := c.get("a.test", "/.env", brazil).StatusCode; got != 200 {
		t.Errorf("record mode blocked: %d", got)
	}

	lines = c.lines("traffic.log")

	if lines[len(lines)-1]["waf"] != "record:env" {
		t.Errorf("record log: %v", lines[len(lines)-1])
	}
}

func TestRealCaddy_AcceptsEveryField(t *testing.T) {
	c := startCaddy(t)

	values := map[string]string{"ip": "10.0.0.0/8", "method": "GET", "path": "/a", "browser": "a.b(c", "proxy": "cloudflare", "country": "BR", "host": "a.test"}

	var rules []Rule

	for field, ops := range conditionOps {
		for _, op := range ops {
			value := values[field]

			if strings.HasSuffix(op, "matches") {
				value = `^a{1,2}|b\.c$`
			}

			rules = append(rules, Rule{
				ID: field + "_" + op, Action: ActionBlock,
				When: []Condition{{Field: field, Op: op, Values: []string{value}}},
			})
		}
	}

	waf := WAF{Mode: WAFBlock, Rules: rules}

	if err := waf.Validate(); err != nil {
		t.Fatal(err)
	}

	if err := c.load(State{WAF: waf, CountryDB: "test"}); err != nil {
		t.Fatal(err)
	}
}
