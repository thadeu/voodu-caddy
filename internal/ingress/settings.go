package ingress

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
)

// IP modes of the traffic log.
const (
	IPFull  = "full"
	IPShort = "short"
	IPOff   = "off"
)

// Settings are the server-wide options that the controller sends with
// `settings`. They live next to the routes, so every reload applies them.
type Settings struct {
	// Version is the controller's revision. The plugin only echoes it.
	Version int64 `json:"version"`

	Traffic TrafficSettings `json:"traffic"`
	Proxy   ProxySettings   `json:"proxy"`

	// HTTPSRedirect answers 308 to http:// on every host that has TLS.
	HTTPSRedirect bool `json:"https_redirect"`
}

// TrafficSettings turn the traffic log on. See traffic.go.
type TrafficSettings struct {
	Enabled bool   `json:"enabled"`
	IPMode  string `json:"ip_mode,omitempty"`
}

// ProxySettings say which peers may name the visitor's address.
type ProxySettings struct {
	// TrustCloudflare is a pointer because it is on unless it is turned off.
	TrustCloudflare *bool    `json:"trust_cloudflare,omitempty"`
	TrustedProxies  []string `json:"trusted_proxies,omitempty"`
}

// CloudflareTrusted reports whether CF-Connecting-IP counts.
func (p ProxySettings) CloudflareTrusted() bool {
	return p.TrustCloudflare == nil || *p.TrustCloudflare
}

// Validate refuses what Caddy would refuse later with a less clear error.
func (s Settings) Validate() error {
	if !slices.Contains([]string{"", IPFull, IPShort, IPOff}, s.Traffic.IPMode) {
		return fmt.Errorf("settings: ip_mode %q is not full, short or off", s.Traffic.IPMode)
	}

	for _, address := range s.Proxy.TrustedProxies {
		if !isAddress(address) {
			return fmt.Errorf("settings: trusted proxy %q is not an IP address or a range", address)
		}
	}

	return nil
}

// isAddress reports whether value is an IP address or a CIDR range.
func isAddress(value string) bool {
	if _, err := netip.ParseAddr(value); err == nil {
		return true
	}

	_, err := netip.ParsePrefix(value)

	return err == nil
}

func (s *Store) settingsPath() string { return filepath.Join(s.Root, "settings.json") }

// Settings reads the saved settings. A missing file is the zero value:
// the behavior of a server that never got any.
func (s *Store) Settings() (Settings, error) {
	var out Settings

	err := readJSON(s.settingsPath(), &out)

	return out, err
}

// PutSettings saves the settings.
func (s *Store) PutSettings(settings Settings) error {
	if err := settings.Validate(); err != nil {
		return err
	}

	return s.writeJSON(s.settingsPath(), settings)
}

// readJSON decodes path into out. A missing file leaves out as it is.
func readJSON(path string, out any) error {
	raw, err := os.ReadFile(path)

	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}

	if err != nil {
		return err
	}

	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("parse %s: %w", filepath.Base(path), err)
	}

	return nil
}

func (s *Store) writeJSON(path string, value any) error {
	if err := os.MkdirAll(s.Root, 0o755); err != nil {
		return err
	}

	blob, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}

	return atomicWrite(path, blob, 0o600)
}

// degraded is the note that a reload leaves when it had to give up the
// firewall or the settings.
type degraded struct {
	Reason string `json:"reason"`
}

func (s *Store) degradedPath() string { return filepath.Join(s.Root, "degraded.json") }

// Degraded returns the note, or "" when everything is on.
func (s *Store) Degraded() (string, error) {
	var note degraded

	err := readJSON(s.degradedPath(), &note)

	return note.Reason, err
}

// PutDegraded writes the note, and removes it for "".
func (s *Store) PutDegraded(reason string) error {
	if reason != "" {
		return s.writeJSON(s.degradedPath(), degraded{Reason: reason})
	}

	err := os.Remove(s.degradedPath())

	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}

	return err
}
