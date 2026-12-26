package ingress

// cloudflareRanges are the addresses that Cloudflare's proxy connects
// from. Source: https://www.cloudflare.com/ips/
//
// A range missing here fails safe: its requests keep the address of the
// connection, which is what every request had before.
var cloudflareRanges = []string{
	"173.245.48.0/20",
	"103.21.244.0/22",
	"103.22.200.0/22",
	"103.31.4.0/22",
	"141.101.64.0/18",
	"108.162.192.0/18",
	"190.93.240.0/20",
	"188.114.96.0/20",
	"197.234.240.0/22",
	"198.41.128.0/17",
	"162.158.0.0/15",
	"104.16.0.0/13",
	"104.24.0.0/14",
	"172.64.0.0/13",
	"131.0.72.0/22",
	"2400:cb00::/32",
	"2606:4700::/32",
	"2803:f800::/32",
	"2405:b500::/32",
	"2405:8100::/32",
	"2a06:98c0::/29",
	"2c0f:f248::/32",
}

// trustProxies makes the server read the visitor's address from a header
// when the connection comes from a trusted proxy: CF-Connecting-IP from
// Cloudflare, X-Forwarded-For from a proxy of the operator. Anybody else
// can write those headers, so from any other address Caddy ignores them
// and the client is the connection itself.
//
// X-Forwarded-For counts only when the operator named a proxy. Cloudflare
// also sends it, and CF-Connecting-IP comes first there.
func trustProxies(server map[string]any, settings ProxySettings) {
	var ranges, headers []string

	if settings.CloudflareTrusted() {
		ranges = append(ranges, cloudflareRanges...)
		headers = append(headers, "CF-Connecting-IP")
	}

	if len(settings.TrustedProxies) > 0 {
		ranges = append(ranges, settings.TrustedProxies...)
		headers = append(headers, "X-Forwarded-For")
	}

	if len(ranges) == 0 {
		return
	}

	server["trusted_proxies"] = map[string]any{
		"source": "static",
		"ranges": ranges,
	}
	server["client_ip_headers"] = headers
}

// forwardedHeaders are the X-Forwarded-* headers that the app receives.
//
// X-Forwarded-For carries the visitor alone. Caddy's default behind a
// trusted proxy is the whole chain, and a framework that reads the chain
// from the right (Rails' request.remote_ip) stops at Cloudflare.
//
// Host and Proto are pinned to the request itself, as Caddy does for an
// untrusted peer. A trusted peer would otherwise pass them through, and
// Cloudflare forwards an X-Forwarded-Host that the visitor made up.
func forwardedHeaders() map[string]any {
	return map[string]any{
		"request": map[string]any{
			"set": map[string][]string{
				"X-Forwarded-For":   {"{http.vars.client_ip}"},
				"X-Forwarded-Host":  {"{http.request.hostport}"},
				"X-Forwarded-Proto": {"{http.request.scheme}"},
			},
		},
	}
}
