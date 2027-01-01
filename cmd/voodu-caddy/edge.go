package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/thadeu/voodu-caddy/internal/caddyapi"
	"github.com/thadeu/voodu-caddy/internal/ingress"
)

const (
	envSettings   = "VOODU_CADDY_SETTINGS"
	envWAF        = "VOODU_CADDY_WAF"
	envGeoDir     = "VOODU_GEO_DIR"
	defaultGeoDir = "/opt/voodu/traffic/geo"
)

// edgeStatus is what `settings`, `waf` and `status` answer.
type edgeStatus struct {
	SettingsVersion int64  `json:"settings_version"`
	WAFVersion      int64  `json:"waf_version"`
	WAFMode         string `json:"waf_mode"`

	// WAFSchema tells a console which rules it can send here.
	WAFSchema int `json:"waf_schema"`

	Inactive  []ingress.Inactive `json:"inactive_rules,omitempty"`
	CountryDB string             `json:"country_db,omitempty"`

	// Degraded says why the last reload left the WAF or the settings out.
	Degraded string `json:"degraded,omitempty"`
}

// readState loads everything that shapes the config from disk.
func readState(store *ingress.Store) (ingress.State, error) {
	var (
		state ingress.State
		err   error
	)

	if state.Routes, err = store.List(); err != nil {
		return state, err
	}

	if state.Settings, err = store.Settings(); err != nil {
		return state, err
	}

	if state.WAF, err = store.WAF(); err != nil {
		return state, err
	}

	state.CountryDB = ingress.CountryDB(geoDir())

	return state, nil
}

func geoDir() string {
	if dir := os.Getenv(envGeoDir); dir != "" {
		return dir
	}

	return defaultGeoDir
}

// cmdSettings applies new settings. They reach the disk only after Caddy
// accepts them, so a refused change leaves the server as it was.
func cmdSettings(store *ingress.Store, client *caddyapi.Client) error {
	var settings ingress.Settings

	if err := decodeEnv(envSettings, &settings); err != nil {
		return err
	}

	if err := settings.Validate(); err != nil {
		return err
	}

	state, err := readState(store)
	if err != nil {
		return err
	}

	state.Settings = settings

	if err := client.Load(ingress.Build(state)); err != nil {
		return err
	}

	if err := store.PutSettings(settings); err != nil {
		return err
	}

	if !settings.Traffic.Enabled || settings.Traffic.IPMode == ingress.IPOff {
		if err := removeTrafficLogs(store, settings.Traffic.Enabled); err != nil {
			return err
		}
	}

	return emitStatus(store, state, "")
}

// cmdWAF applies new firewall rules, with the same promise.
func cmdWAF(store *ingress.Store, client *caddyapi.Client) error {
	var waf ingress.WAF

	if err := decodeEnv(envWAF, &waf); err != nil {
		return err
	}

	if err := waf.Validate(); err != nil {
		return err
	}

	state, err := readState(store)
	if err != nil {
		return err
	}

	state.WAF = waf

	if err := client.Load(ingress.Build(state)); err != nil {
		return err
	}

	if err := store.PutWAF(waf); err != nil {
		return err
	}

	return emitStatus(store, state, "")
}

func cmdStatus(store *ingress.Store) error {
	state, err := readState(store)
	if err != nil {
		return err
	}

	degraded, err := store.Degraded()
	if err != nil {
		return err
	}

	emit(envelope{Status: "ok", Data: statusOf(state, degraded)})

	return nil
}

func emitStatus(store *ingress.Store, state ingress.State, degraded string) error {
	if err := store.PutDegraded(degraded); err != nil {
		return err
	}

	emit(envelope{Status: "ok", Data: statusOf(state, degraded)})

	return nil
}

func statusOf(state ingress.State, degraded string) edgeStatus {
	_, inactive := state.WAF.Active(state.CountryDB, time.Now())

	status := edgeStatus{
		SettingsVersion: state.Settings.Version,
		WAFVersion:      state.WAF.Version,
		WAFMode:         state.WAF.Mode,
		WAFSchema:       ingress.WAFSchema,
		Inactive:        inactive,
		Degraded:        degraded,
	}

	if state.CountryDB != "" {
		status.CountryDB = filepath.Base(state.CountryDB)
	}

	return status
}

// removeTrafficLogs deletes the traffic logs that hold addresses. With
// the log still on, the open file stays: Caddy writes to it, and its old
// lines leave with the next rolls.
func removeTrafficLogs(store *ingress.Store, stillOn bool) error {
	paths, err := filepath.Glob(filepath.Join(store.Root, "logs", "traffic*.log"))
	if err != nil {
		return err
	}

	for _, path := range paths {
		if stillOn && filepath.Base(path) == "traffic.log" {
			continue
		}

		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}

	return nil
}

// decodeEnv reads JSON from an environment variable, or from the file that
// <name>_FILE names: Linux takes at most 128 KB in one variable, and a long
// list of addresses has more. An unknown field is an error: it is an option
// that this version would silently ignore.
func decodeEnv(name string, out any) error {
	raw := []byte(os.Getenv(name))

	if path := os.Getenv(name + "_FILE"); path != "" {
		content, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("%s_FILE: %w", name, err)
		}

		raw = content
	}

	if len(raw) == 0 {
		return fmt.Errorf("%s not set", name)
	}

	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(out); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}

	return nil
}

// reload rebuilds the full Caddy config from disk and POSTs /load. It's
// the single convergence primitive — every subcommand that changes a
// route calls this.
//
// Caddy refuses a config as a whole. A firewall that worked yesterday can
// be refused today (an image without its modules), and it must not stop a
// deploy from publishing its route. So a refused config is sent again
// without the firewall, and then without the settings. `status` says so.
func reload(store *ingress.Store, client *caddyapi.Client) error {
	state, err := readState(store)
	if err != nil {
		return err
	}

	refused := client.Load(ingress.Build(state))

	if refused == nil {
		return store.PutDegraded("")
	}

	if !caddyapi.Refused(refused) {
		return refused
	}

	withoutWAF := state
	withoutWAF.WAF = ingress.WAF{}

	routesOnly := withoutWAF
	routesOnly.Settings = ingress.Settings{Proxy: state.Settings.Proxy}

	attempts := []struct {
		lost  string
		state ingress.State
	}{
		{"the WAF is off", withoutWAF},
		{"the WAF and the traffic settings are off", routesOnly},
	}

	for _, attempt := range attempts {
		if client.Load(ingress.Build(attempt.state)) == nil {
			reason := fmt.Sprintf("%s, because Caddy refused the config: %v", attempt.lost, refused)
			fmt.Fprintln(os.Stderr, "voodu-caddy:", reason)

			return store.PutDegraded(reason)
		}
	}

	return refused
}

// lock makes one command at a time change the state. Two at once would
// both send a full config, and the older one could win.
func lock(root string) (func(), error) {
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, err
	}

	file, err := os.OpenFile(filepath.Join(root, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}

	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err != nil {
		return nil, errors.Join(err, file.Close())
	}

	return func() { _ = file.Close() }, nil
}
