package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// adminMock is a Caddy Admin API that keeps every config, and refuses the
// ones that contain a given text.
type adminMock struct {
	*httptest.Server

	mu     sync.Mutex
	refuse string
	all    []map[string]any
}

func newAdminMock(t *testing.T) *adminMock {
	t.Helper()

	mock := &adminMock{}

	mock.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/load" {
			http.NotFound(w, r)

			return
		}

		raw, _ := io.ReadAll(r.Body)

		mock.mu.Lock()
		defer mock.mu.Unlock()

		if mock.refuse != "" && strings.Contains(string(raw), mock.refuse) {
			http.Error(w, "unknown module", http.StatusBadRequest)

			return
		}

		var cfg map[string]any
		_ = json.Unmarshal(raw, &cfg)
		mock.all = append(mock.all, cfg)
	}))
	t.Cleanup(mock.Close)

	return mock
}

func (m *adminMock) loads() []map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()

	return slices.Clone(m.all)
}

func (m *adminMock) refuseText(text string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.refuse = text
}

type edgePlugin struct {
	t        *testing.T
	admin    *adminMock
	bin      string
	stateDir string
}

func newEdgePlugin(t *testing.T) *edgePlugin {
	return &edgePlugin{t: t, admin: newAdminMock(t), bin: buildPluginBinary(t), stateDir: t.TempDir()}
}

func (p *edgePlugin) run(command string, env map[string]string) envelope {
	p.t.Helper()

	full := map[string]string{
		"VOODU_CADDY_ADMIN_URL": p.admin.URL,
		"VOODU_CADDY_STATE_DIR": p.stateDir,
		"VOODU_GEO_DIR":         p.stateDir,
	}

	for k, v := range env {
		full[k] = v
	}

	cmd := exec.Command(p.bin, command)
	cmd.Env = envSlice(full)

	out, _ := cmd.Output()

	var answer envelope

	if err := json.Unmarshal(out, &answer); err != nil {
		p.t.Fatalf("%s: %v in %q", command, err, out)
	}

	return answer
}

func (p *edgePlugin) apply(app string) envelope {
	return p.run("apply", map[string]string{
		"VOODU_APP": app, "VOODU_INGRESS_HOST": app + ".test", "VOODU_INGRESS_SERVICE": app, "VOODU_INGRESS_PORT": "80",
	})
}

func (p *edgePlugin) status() map[string]any {
	return p.run("status", nil).Data.(map[string]any)
}

const blockEnv = `{"version":7,"mode":"block","rules":[{"id":"env","action":"block","when":[{"field":"path","op":"is","values":["/.env"]}]}]}`

func TestSettings_SurviveTheNextDeploy(t *testing.T) {
	p := newEdgePlugin(t)

	answer := p.run("settings", map[string]string{envSettings: `{"version":3,"traffic":{"enabled":true,"ip_mode":"short"}}`})

	if answer.Status != "ok" || answer.Data.(map[string]any)["settings_version"] != float64(3) {
		t.Fatalf("settings: %+v", answer)
	}

	p.apply("web")

	loads := p.admin.loads()

	if last := marshalJSON(t, loads[len(loads)-1]); !strings.Contains(last, "traffic.log") || !strings.Contains(last, "web.test") {
		t.Errorf("the deploy lost the settings: %s", last)
	}
}

func TestSettings_OffDeletesTheAddresses(t *testing.T) {
	p := newEdgePlugin(t)
	logs := filepath.Join(p.stateDir, "logs")

	if err := os.MkdirAll(logs, 0o755); err != nil {
		t.Fatal(err)
	}

	write := func() {
		for _, name := range []string{"access.log", "traffic.log", "traffic-2026-12-26T10-00-00.000-time.log"} {
			if err := os.WriteFile(filepath.Join(logs, name), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}

	names := func() string {
		entries, _ := os.ReadDir(logs)

		var out []string

		for _, e := range entries {
			out = append(out, e.Name())
		}

		return strings.Join(out, " ")
	}

	write()
	p.run("settings", map[string]string{envSettings: `{"traffic":{"enabled":true,"ip_mode":"off"}}`})

	if names() != "access.log traffic.log" {
		t.Errorf("ip off: %s", names())
	}

	write()
	p.run("settings", map[string]string{envSettings: `{"traffic":{"enabled":false}}`})

	if names() != "access.log" {
		t.Errorf("traffic off: %s", names())
	}
}

func TestWAF_RefusedChangeKeepsTheOldRules(t *testing.T) {
	p := newEdgePlugin(t)

	if answer := p.run("waf", map[string]string{envWAF: blockEnv}); answer.Status != "ok" {
		t.Fatalf("waf: %+v", answer)
	}

	bad := map[string]string{
		"invalid rule":  `{"version":8,"mode":"block","rules":[{"id":"x","action":"block","when":[]}]}`,
		"unknown field": `{"version":8,"mode":"block","rulez":[]}`,
		"not JSON":      `{`,
	}

	for name, raw := range bad {
		if answer := p.run("waf", map[string]string{envWAF: raw}); answer.Status != "error" {
			t.Errorf("%s: %+v", name, answer)
		}
	}

	p.admin.refuseText("/new")

	refused := strings.ReplaceAll(strings.ReplaceAll(blockEnv, "/.env", "/new"), "7", "9")

	if answer := p.run("waf", map[string]string{envWAF: refused}); answer.Status != "error" {
		t.Errorf("refused by Caddy: %+v", answer)
	}

	if got := p.status()["waf_version"]; got != float64(7) {
		t.Errorf("version %v, want the last good one", got)
	}
}

// A deploy must publish its route even when Caddy cannot run the WAF.
func TestApply_WorksWithoutTheWAF(t *testing.T) {
	p := newEdgePlugin(t)

	p.run("waf", map[string]string{envWAF: blockEnv})
	p.admin.refuseText("voodu_waf_limit")

	if answer := p.apply("web"); answer.Status != "ok" {
		t.Fatalf("the WAF stopped a deploy: %+v", answer)
	}

	loads := p.admin.loads()

	if last := marshalJSON(t, loads[len(loads)-1]); !strings.Contains(last, "web.test") {
		t.Errorf("route not published: %s", last)
	}

	if reason, _ := p.status()["degraded"].(string); !strings.Contains(reason, "the WAF is off") {
		t.Errorf("status must say that the WAF is off: %q", reason)
	}

	p.admin.refuseText("")
	p.run("reload", nil)

	if reason := p.status()["degraded"]; reason != nil {
		t.Errorf("still degraded: %v", reason)
	}
}

func TestApply_RefusedRouteIsStillAnError(t *testing.T) {
	p := newEdgePlugin(t)
	p.admin.refuseText("web.test")

	if answer := p.apply("web"); answer.Status != "error" {
		t.Errorf("%+v", answer)
	}
}

func TestStatus_CountryRuleWithoutDatabase(t *testing.T) {
	p := newEdgePlugin(t)

	p.run("waf", map[string]string{envWAF: `{"version":1,"mode":"block","rules":[{"id":"cn","action":"block","when":[{"field":"country","op":"is","values":["CN"]}]}]}`})

	if raw := marshalJSON(t, p.status()); !strings.Contains(raw, "no country database on this server") {
		t.Errorf("status: %s", raw)
	}
}

// Commands of concurrent deploys must not lose each other's routes.
func TestApply_Concurrent(t *testing.T) {
	p := newEdgePlugin(t)

	var wg sync.WaitGroup

	for _, app := range []string{"a", "b", "c", "d", "e", "f"} {
		wg.Go(func() { p.apply(app) })
	}

	wg.Wait()

	loads := p.admin.loads()
	last := marshalJSON(t, loads[len(loads)-1])

	for _, host := range []string{"a.test", "f.test"} {
		if !strings.Contains(last, host) {
			t.Errorf("the last config has no %s", host)
		}
	}
}

func TestWAF_FromAFile(t *testing.T) {
	p := newEdgePlugin(t)
	path := filepath.Join(t.TempDir(), "waf.json")

	if err := os.WriteFile(path, []byte(blockEnv), 0o600); err != nil {
		t.Fatal(err)
	}

	if answer := p.run("waf", map[string]string{envWAF + "_FILE": path}); answer.Status != "ok" {
		t.Errorf("%+v", answer)
	}

	if answer := p.run("waf", map[string]string{envWAF + "_FILE": path + ".absent"}); answer.Status != "error" {
		t.Errorf("%+v", answer)
	}
}
