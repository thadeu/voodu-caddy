package ingress

// httpsRedirectRoutes answers 308 to a visitor who came over http://, for
// the hosts that have a certificate. Caddy's own redirect does not run
// here, because one server listens on both ports and an app route takes
// the request first.
//
// X-Forwarded-Proto: https means that a proxy talked HTTPS with the
// visitor and plain HTTP with us (Cloudflare's Flexible mode). A redirect
// there loops forever. Somebody who fakes the header only skips their own
// redirect.
func httpsRedirectRoutes(routes []Route) []map[string]any {
	hosts := tlsHosts(routes)

	if len(hosts) == 0 {
		return nil
	}

	return []map[string]any{{
		"match": []map[string]any{{
			"host":     hosts,
			"protocol": "http",
			"not": []map[string]any{
				{"path": []string{acmeChallengePath}},
				{"header": map[string][]string{"X-Forwarded-Proto": {"https"}}},
			},
		}},
		"handle": []map[string]any{{
			"handler":     "static_response",
			"status_code": "308",
			"headers": map[string][]string{
				"Location": {"https://{http.request.host}{http.request.uri}"},
			},
		}},
		"terminal": true,
	}}
}

// acmeChallengePath is where Let's Encrypt checks a host. Nothing may
// redirect or block it, or certificates stop renewing.
const acmeChallengePath = "/.well-known/acme-challenge/*"

// tlsHosts lists the hosts of HTTP routes that serve HTTPS, once each.
func tlsHosts(routes []Route) []string {
	seen := map[string]bool{}

	var hosts []string

	for _, r := range routes {
		if seen[r.Host] || (r.TLSProvider == "" && !r.OnDemand) {
			continue
		}

		seen[r.Host] = true
		hosts = append(hosts, r.Host)
	}

	return hosts
}
