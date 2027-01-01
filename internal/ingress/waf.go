package ingress

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// WAF modes.
const (
	WAFOff    = "off"
	WAFRecord = "record"
	WAFBlock  = "block"
)

// Actions of a WAF rule.
const (
	ActionAllow  = "allow"
	ActionBlock  = "block"
	ActionRecord = "record"
	ActionSlow   = "slow_down"
)

// WAF is the firewall that the controller sends with `waf`.
type WAF struct {
	// Version is the controller's revision. The plugin only echoes it.
	Version int64 `json:"version"`

	// Mode is off, record (rules match and nothing is blocked) or block.
	Mode string `json:"mode"`

	// ProtectedHosts never pass through the WAF. The controller puts the
	// panel here, so a rule cannot lock its author out.
	ProtectedHosts []string `json:"protected_hosts,omitempty"`

	// Rules run from top to bottom. See wafRoutes for the order.
	Rules []Rule `json:"rules,omitempty"`
}

// Rule matches when every condition is true and the host is one of Hosts
// (none means all). A host may be a wildcard, see hostPattern.
type Rule struct {
	ID        string      `json:"id"`
	Name      string      `json:"name,omitempty"`
	When      []Condition `json:"when"`
	Hosts     []string    `json:"hosts,omitempty"`
	Action    string      `json:"action"`
	ExpiresAt *time.Time  `json:"expires_at,omitempty"`

	// Limit is the allowance of each address, for slow_down.
	Limit *Limit `json:"limit,omitempty"`
}

// Limit is a number of requests in a window.
type Limit struct {
	Requests      int `json:"requests"`
	WindowSeconds int `json:"window_seconds"`
}

// Condition compares one field with a list of values. Any value is enough.
type Condition struct {
	Field  string   `json:"field"`
	Op     string   `json:"op"`
	Values []string `json:"values"`
}

// Inactive is a rule left out of the config, and why.
type Inactive struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

// WAFSchema is the version of the rules that this plugin reads, and `status`
// answers it. One rule that the plugin cannot read refuses them all, so a
// console leaves out what is newer than this number.
//
//	1  the first one
//	2  the field host, wildcards in hosts, and every comparison of textOps
const WAFSchema = 2

// textOps are the comparisons of a field that is free text.
var textOps = []string{
	"is", "is_not", "starts_with", "ends_with", "contains", "not_contains", "matches", "not_matches",
}

// conditionOps lists the comparisons of each field. A console that compares
// the name of a country sends the codes that it found.
var conditionOps = map[string][]string{
	"ip":      {"is", "is_not"},
	"country": {"is", "is_not"},
	"method":  {"is", "is_not"},
	"host":    textOps,
	"path":    textOps,
	"browser": textOps,
	"proxy":   {"is", "is_not"},
}

// opposites gives the comparison that each negation turns around.
var opposites = map[string]string{
	"is_not":       "is",
	"not_contains": "contains",
	"not_matches":  "matches",
}

var (
	ruleID      = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	countryCode = regexp.MustCompile(`^[A-Z]{2}$`)
	methodName  = regexp.MustCompile(`^[A-Z]{1,20}$`)
)

const (
	maxRules   = 200
	maxValues  = 1000
	maxPattern = 500
)

// Validate refuses the whole WAF on the first bad rule. One rule that
// Caddy cannot read makes it refuse the entire config, routes included.
func (w WAF) Validate() error {
	if !slices.Contains([]string{WAFOff, WAFRecord, WAFBlock}, w.Mode) {
		return fmt.Errorf("waf: mode %q is not off, record or block", w.Mode)
	}

	if len(w.Rules) > maxRules {
		return fmt.Errorf("waf: %d rules, the limit is %d", len(w.Rules), maxRules)
	}

	seen := map[string]bool{}

	for _, rule := range w.Rules {
		if seen[rule.ID] {
			return fmt.Errorf("waf: rule id %q is used twice", rule.ID)
		}

		seen[rule.ID] = true

		if err := rule.validate(); err != nil {
			return fmt.Errorf("waf: rule %q: %w", rule.ID, err)
		}
	}

	return nil
}

func (r Rule) validate() error {
	if !ruleID.MatchString(r.ID) {
		return fmt.Errorf("the id takes letters, digits, - and _")
	}

	if !slices.Contains([]string{ActionAllow, ActionBlock, ActionRecord, ActionSlow}, r.Action) {
		return fmt.Errorf("action %q does not exist", r.Action)
	}

	if r.Action == ActionSlow && (r.Limit == nil || r.Limit.Requests < 1 || r.Limit.WindowSeconds < 1) {
		return fmt.Errorf("slow_down needs a limit and a window")
	}

	// A rule without conditions matches every request. That is right for
	// a limit, and an accident for anything else.
	if len(r.When) == 0 && r.Action != ActionSlow {
		return fmt.Errorf("a rule needs a condition")
	}

	for _, host := range r.Hosts {
		if !isHost(host) {
			return fmt.Errorf("%q is not a host or a wildcard", host)
		}
	}

	for _, condition := range r.When {
		if err := condition.validate(); err != nil {
			return err
		}
	}

	return nil
}

func (c Condition) validate() error {
	ops, known := conditionOps[c.Field]

	if !known {
		return fmt.Errorf("field %q does not exist", c.Field)
	}

	if !slices.Contains(ops, c.Op) {
		return fmt.Errorf("%s does not take %q", c.Field, c.Op)
	}

	if len(c.Values) == 0 || len(c.Values) > maxValues {
		return fmt.Errorf("%s needs from 1 to %d values", c.Field, maxValues)
	}

	for _, value := range c.Values {
		if !c.accepts(value) {
			return fmt.Errorf("%q is not a valid %s", value, c.Field)
		}
	}

	return nil
}

// accepts checks one value. A path takes no glob or escape character:
// Caddy would read it as a pattern and match something else.
func (c Condition) accepts(value string) bool {
	if c.base() == "matches" {
		return isPattern(value)
	}

	switch c.Field {
	case "ip":
		return isAddress(value)
	case "country":
		return countryCode.MatchString(value)
	case "method":
		return methodName.MatchString(value)
	case "path":
		if value == "" || strings.ContainsAny(value, `*?[]\%{}`) {
			return false
		}

		return c.base() == "contains" || c.Op == "ends_with" || strings.HasPrefix(value, "/")
	case "host":
		if c.base() == "is" {
			return isHost(value)
		}

		return isHostText(value)
	case "proxy":
		return value == "cloudflare"
	default:
		return strings.TrimSpace(value) != "" && len(value) <= 200
	}
}

// base is the comparison without its negation.
func (c Condition) base() string {
	if op, negated := opposites[c.Op]; negated {
		return op
	}

	return c.Op
}

// isPattern says if Caddy can compile the value. Each one is compiled alone:
// "a)|(b" is valid only inside the group that anyOf puts around it.
func isPattern(value string) bool {
	if strings.TrimSpace(value) == "" || len(value) > maxPattern {
		return false
	}

	_, err := regexp.Compile(value)

	return err == nil
}

// isHost accepts a name, or a wildcard for everything under one.
func isHost(value string) bool {
	return isHostText(strings.TrimPrefix(value, "*."))
}

// isHostText refuses what no host has. Caddy would read { as a placeholder.
func isHostText(value string) bool {
	return value != "" && len(value) <= 253 && !strings.ContainsAny(value, "*{}/\\ \t\r\n")
}

// Active returns the rules that can run now, and the ones left out.
func (w WAF) Active(geoDB string, now time.Time) ([]Rule, []Inactive) {
	var (
		active   []Rule
		inactive []Inactive
	)

	for _, rule := range w.Rules {
		switch {
		case rule.ExpiresAt != nil && !rule.ExpiresAt.After(now):
			inactive = append(inactive, Inactive{ID: rule.ID, Reason: "expired"})
		case geoDB == "" && rule.uses("country"):
			inactive = append(inactive, Inactive{ID: rule.ID, Reason: "no country database on this server"})
		default:
			active = append(active, rule)
		}
	}

	return active, inactive
}

func (r Rule) uses(field string) bool {
	return slices.ContainsFunc(r.When, func(c Condition) bool { return c.Field == field })
}

// wafRoute runs the rules before any app route.
//
// Allow and block rules share a group, so the first one that matches
// decides. A record rule stands outside the group: it marks the request
// and the next rules still run. The limits run last, because a request
// that another rule blocks should not spend the allowance, and skip what
// an allow rule let through.
func wafRoute(waf WAF, rules []Rule, geoDB string) map[string]any {
	var decide, limits []map[string]any

	if slices.ContainsFunc(rules, func(r Rule) bool { return r.Action == ActionRecord }) {
		decide = append(decide, map[string]any{"handle": []map[string]any{logAppend(logKeySeen, phSeen)}})
	}

	for _, rule := range rules {
		if rule.Action == ActionSlow {
			if waf.Mode == WAFBlock {
				limits = append(limits, limitRoute(rule, geoDB))
			}

			continue
		}

		decide = append(decide, decisionRoute(waf.Mode, rule, geoDB))
	}

	exempt := []map[string]any{{"path": []string{acmeChallengePath}}}

	if len(waf.ProtectedHosts) > 0 {
		exempt = append(exempt, map[string]any{"host": waf.ProtectedHosts})
	}

	if len(limits) > 0 {
		decide = append(decide, map[string]any{"handle": []map[string]any{visitorHandler()}})
	}

	return map[string]any{
		"match": []map[string]any{{"not": exempt}},
		"handle": []map[string]any{{
			"handler": "subroute",
			"routes":  append(decide, limits...),
		}},
	}
}

func decisionRoute(mode string, rule Rule, geoDB string) map[string]any {
	route := map[string]any{"match": []map[string]any{rule.matcher(geoDB)}}

	switch {
	case rule.Action == ActionRecord:
		// Each rule adds itself: two rules on trial that match the same
		// request must both count it, or one of them looks harmless.
		route["handle"] = []map[string]any{{"handler": "vars", varSeen: phSeen + "," + rule.ID}}

		return route
	case rule.Action == ActionAllow:
		route["handle"] = []map[string]any{
			logAppend(logKeyRule, "allow:"+rule.ID),
			{"handler": "vars", varAllowed: "yes"},
		}
	case mode == WAFRecord:
		route["handle"] = []map[string]any{logAppend(logKeyRule, "record:"+rule.ID)}
	default:
		route["handle"] = []map[string]any{
			logAppend(logKeyRule, "block:"+rule.ID),
			{"handler": "error", "status_code": "403"},
		}
	}

	route["group"] = "waf"

	return route
}

// Request variables of the WAF.
const (
	varAllowed = "voodu_waf_allowed"
	varLimit   = "voodu_waf_limit"

	// varSeen is the list of the record rules that matched, ",id,id".
	varSeen = "voodu_waf_seen"
	phSeen  = "{http.vars." + varSeen + "}"

	// phVisitor is who a limit counts: an IPv4 address or an IPv6 /64.
	phVisitor = "{voodu_waf_visitor}"
)

// visitorHandler fills phVisitor. One home or one server gets a whole /64
// of IPv6, so a limit per address would be no limit at all. Caddy has no
// placeholder for a masked client address, and the text of the address is
// enough: the first four groups, where "::" stands for the zeros.
func visitorHandler() map[string]any {
	const group = "[0-9a-f]+"

	var mappings []map[string]any

	add := func(pattern, output string) {
		mappings = append(mappings, map[string]any{
			"input_regexp": pattern,
			"outputs":      []string{output},
		})
	}

	// An address may also spell its zeros out: 2a01:4f8:0:0:1::1.
	add("^("+group+":"+group+"):0:0:", "${1}::/64")
	add("^("+group+":"+group+":"+group+"):0:", "${1}::/64")
	add("^("+group+":"+group+":"+group+":"+group+"):", "${1}::/64")

	for groups := 3; groups > 0; groups-- {
		add("^("+strings.Repeat(group+":", groups-1)+group+")::", "${1}::/64")
	}

	return map[string]any{
		"handler":      "map",
		"source":       "{http.vars.client_ip}",
		"destinations": []string{phVisitor},
		"mappings":     mappings,
		"defaults":     []string{"{http.vars.client_ip}"},
	}
}

// limitRoute answers 429 above the limit. The rule goes in a variable,
// and only the 429 error route logs it: a request under the limit is not
// a match.
func limitRoute(rule Rule, geoDB string) map[string]any {
	matcher := rule.matcher(geoDB)
	matcher["not"] = append(notMatchers(matcher), map[string]any{
		"vars": map[string][]string{varAllowed: {"yes"}},
	})

	return map[string]any{
		"match": []map[string]any{matcher},
		"handle": []map[string]any{
			{"handler": "vars", varLimit: "slow_down:" + rule.ID},
			{
				"handler": "rate_limit",
				"rate_limits": map[string]any{
					"waf_" + rule.ID: map[string]any{
						"key":        phVisitor,
						"window":     fmt.Sprintf("%ds", rule.Limit.WindowSeconds),
						"max_events": rule.Limit.Requests,
					},
				},
			},
		},
	}
}

func notMatchers(matcher map[string]any) []map[string]any {
	sets, _ := matcher["not"].([]map[string]any)

	return sets
}

// matcher is one Caddy matcher set with every condition of the rule.
//
// A set holds each kind of matcher once, so two path conditions would
// overwrite each other. `not` takes a list and fails when any item
// matches: listing the opposite of each condition there means "all true".
func (r Rule) matcher(geoDB string) map[string]any {
	set := map[string]any{}

	switch {
	case slices.ContainsFunc(r.Hosts, func(host string) bool { return strings.HasPrefix(host, "*.") }):
		set["vars_regexp"] = hostRegexp(hostPattern(r.Hosts))
	case len(r.Hosts) > 0:
		set["host"] = r.Hosts
	}

	failures := make([]map[string]any, 0, len(r.When))

	for _, condition := range r.When {
		failures = append(failures, condition.opposite(geoDB))
	}

	if len(failures) > 0 {
		set["not"] = failures
	}

	return set
}

// opposite is the matcher set of a request that fails the condition.
func (c Condition) opposite(geoDB string) map[string]any {
	set := c.matcher(geoDB)

	if c.Op != c.base() {
		return set
	}

	return map[string]any{"not": []map[string]any{set}}
}

// matcher ignores the negation of the operator, which opposite handles.
func (c Condition) matcher(geoDB string) map[string]any {
	switch c.Field {
	case "ip":
		return map[string]any{"client_ip": map[string]any{"ranges": c.Values}}
	case "country":
		return map[string]any{"maxmind_geolocation": map[string]any{
			"db_path":         geoDB,
			"allow_countries": c.countries(),
		}}
	case "method":
		return map[string]any{"method": c.Values}
	case "host":
		return map[string]any{"vars_regexp": hostRegexp(c.pattern())}
	case "path":
		if c.base() == "matches" {
			return map[string]any{"path_regexp": map[string]any{"pattern": c.pattern()}}
		}

		return map[string]any{"path": c.pathPatterns()}
	case "proxy":
		return map[string]any{"remote_ip": map[string]any{"ranges": cloudflareRanges}}
	default:
		return map[string]any{"header_regexp": map[string]any{
			"User-Agent": map[string]any{"pattern": c.pattern()},
		}}
	}
}

// countries adds "unknown" to a negated list. "Not Brazil" must not catch
// an address that the database does not know, such as a private one.
func (c Condition) countries() []string {
	if c.Op == "is_not" {
		return append(slices.Clone(c.Values), "UNK")
	}

	return c.Values
}

func (c Condition) pathPatterns() []string {
	patterns := make([]string, 0, len(c.Values))

	for _, value := range c.Values {
		switch c.base() {
		case "starts_with":
			value += "*"
		case "ends_with":
			value = "*" + value
		case "contains":
			value = "*" + value + "*"
		}

		patterns = append(patterns, value)
	}

	return patterns
}

// pattern is the condition as a regular expression that ignores case.
func (c Condition) pattern() string {
	switch c.base() {
	case "matches":
		return "(?i)" + anyOf(c.Values)
	case "starts_with":
		return "(?i)^" + anyOf(quoted(c.Values))
	case "ends_with":
		return "(?i)" + anyOf(quoted(c.Values)) + "$"
	case "contains":
		return "(?i)" + anyOf(quoted(c.Values))
	}

	if c.Field == "host" {
		return hostPattern(c.Values)
	}

	return "(?i)^" + anyOf(quoted(c.Values)) + "$"
}

// hostPattern matches whole hosts. "*.a.test" is a.test and everything under
// it, however deep. The wildcard of Caddy stands for one label only, so it
// would let x.y.a.test go around the rule.
func hostPattern(hosts []string) string {
	patterns := make([]string, 0, len(hosts))

	for _, host := range hosts {
		name, wildcard := strings.CutPrefix(host, "*.")
		pattern := regexp.QuoteMeta(name)

		if wildcard {
			pattern = `(?:.+\.)?` + pattern
		}

		patterns = append(patterns, pattern)
	}

	return "(?i)^" + anyOf(patterns) + "$"
}

// hostRegexp compares the host of the request, without its port.
func hostRegexp(pattern string) map[string]any {
	return map[string]any{"{http.request.host}": map[string]any{"pattern": pattern}}
}

func anyOf(patterns []string) string {
	return "(?:" + strings.Join(patterns, "|") + ")"
}

func quoted(values []string) []string {
	out := make([]string, 0, len(values))

	for _, value := range values {
		out = append(out, regexp.QuoteMeta(value))
	}

	return out
}

func (s *Store) wafPath() string { return filepath.Join(s.Root, "waf.json") }

// WAF reads the saved firewall. A missing file is an empty one, off.
func (s *Store) WAF() (WAF, error) {
	out := WAF{Mode: WAFOff}

	err := readJSON(s.wafPath(), &out)

	return out, err
}

// PutWAF saves the firewall.
func (s *Store) PutWAF(waf WAF) error {
	if err := waf.Validate(); err != nil {
		return err
	}

	return s.writeJSON(s.wafPath(), waf)
}

// geoMount is where the container sees the host's geo directory.
const geoMount = "/var/lib/voodu/geo"

// CountryDB returns the newest country database of dir, as the container
// sees it, or "". The month is in the file name (country-2026-12.mmdb):
// a new file is a new config, so Caddy opens it without a restart.
func CountryDB(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}

	var names []string

	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "country-") && strings.HasSuffix(e.Name(), ".mmdb") {
			names = append(names, e.Name())
		}
	}

	if len(names) == 0 {
		return ""
	}

	sort.Strings(names)

	return geoMount + "/" + names[len(names)-1]
}
