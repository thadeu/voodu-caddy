package ingress

// TrafficLogPath is the file (INSIDE the Caddy container) of the traffic
// log. The host sees it at $VOODU_CADDY_STATE_DIR/logs/traffic.log, which
// is the path the controller's traffic collector tails.
const TrafficLogPath = "/var/log/caddy/traffic.log"

// The traffic log holds visitor addresses, so it is only a buffer: the
// controller reads it within seconds. It rolls on the clock and not by
// size, because a quiet site would otherwise keep an address in the open
// file for weeks. Four files of 15 minutes are at most one hour behind.
var trafficRollMinutes = []int{0, 15, 30, 45}

const trafficRollKeep = 4

// addTrafficLog writes a second log line for each request, with the
// visitor's address and the User-Agent, which access.log leaves out.
//
// It is a separate file because access.log stays on disk for 7 days and
// the address must not.
func addTrafficLog(cfg, server map[string]any, settings TrafficSettings) {
	logs := cfg["logging"].(map[string]any)["logs"].(map[string]any)

	logs["traffic"] = map[string]any{
		"writer": map[string]any{
			"output":       "file",
			"filename":     TrafficLogPath,
			"mode":         "0600",
			"roll":         true,
			"roll_minutes": trafficRollMinutes,
			"roll_keep":    trafficRollKeep,
			"roll_gzip":    false,
		},
		"encoder": map[string]any{
			"format": "filter",
			"wrap":   map[string]any{"format": "json"},
			"fields": trafficFields(settings.IPMode),
		},
		"include": []string{"http.log.access"},
	}

	// log_append writes on the request line, which both loggers receive.
	access := logs["access"].(map[string]any)["encoder"].(map[string]any)["fields"].(map[string]any)

	for _, key := range []string{logKeyUserAgent, logKeyRule, logKeySeen} {
		access[key] = map[string]any{"filter": "delete"}
	}

	routes := server["routes"].([]map[string]any)

	server["routes"] = append([]map[string]any{{
		"handle": []map[string]any{logAppend(logKeyUserAgent, "{http.request.header.User-Agent}")},
	}}, routes...)
}

// trafficFields is the log filter of the traffic log. Everything that the
// collector does not read goes, and the address follows the IP mode.
func trafficFields(ipMode string) map[string]any {
	fields := map[string]any{"request>uri": withoutQuery()}

	for _, key := range []string{
		"request>headers", "request>cookies", "request>tls", "request>remote_ip",
		"request>remote_port", "request>proto", "resp_headers", "bytes_read", "user_id",
	} {
		fields[key] = map[string]any{"filter": "delete"}
	}

	switch ipMode {
	case IPShort:
		fields["request>client_ip"] = map[string]any{"filter": "ip_mask", "ipv4_cidr": 24, "ipv6_cidr": 48}
	case IPOff:
		fields["request>client_ip"] = map[string]any{"filter": "delete"}
	}

	return fields
}

// Keys that the plugin adds to a request line.
const (
	logKeyUserAgent = "ua"

	// logKeyRule holds the WAF rule that decided, as "<result>:<rule id>".
	logKeyRule = "waf"

	// logKeySeen holds every rule that only records and matched: ",id,id".
	logKeySeen = "waf_seen"
)

func logAppend(key, value string) map[string]any {
	return map[string]any{"handler": "log_append", "key": key, "value": value}
}
