package mitm

import (
	"net/http"
	"net/url"
	"strings"
)

// trackingParams contains common tracking query parameters that can be safely removed.
var trackingParams = map[string]bool{
	"utm_source":   true,
	"utm_medium":   true,
	"utm_campaign": true,
	"utm_term":     true,
	"utm_content":  true,
	"fbclid":       true,
	"gclid":        true,
	"dclid":        true,
	"msclkid":      true,
	"mc_eid":       true,
	"zanpid":       true,
	"igshid":       true,
	"_hsenc":       true,
	"_hsmi":        true,
	"mkt_tok":      true,
}

// SanitizeRequest removes privacy-invasive headers, strips tracking URL query parameters,
// and appends privacy standards (DNT, Sec-GPC).
func SanitizeRequest(req *http.Request, targetHost string) {
	if req == nil {
		return
	}

	// 1. Gỡ bỏ header định danh Chrome
	req.Header.Del("X-Client-Data")

	// 2. Set Global Privacy Control & Do Not Track
	req.Header.Set("DNT", "1")
	req.Header.Set("Sec-GPC", "1")

	// 3. Strip Referer on third-party requests to protect browsing history
	if ref := req.Header.Get("Referer"); ref != "" {
		if refURL, err := url.Parse(ref); err == nil {
			refHost := refURL.Hostname()
			targetHostClean := targetHost
			if i := strings.IndexByte(targetHostClean, ':'); i >= 0 {
				targetHostClean = targetHostClean[:i]
			}
			// If cross-origin / third-party, sanitize referer to origin only
			if refHost != "" && !strings.EqualFold(refHost, targetHostClean) {
				req.Header.Set("Referer", refURL.Scheme+"://"+refHost+"/")
			}
		}
	}

	// 4. Strip tracking parameters from query
	if req.URL != nil && req.URL.RawQuery != "" {
		cleanQuery(req)
	}
}

// cleanQuery drops tracking params from the raw query, leaving the order and
// encoding of the rest untouched so signed URLs still verify.
func cleanQuery(req *http.Request) {
	segments := strings.Split(req.URL.RawQuery, "&")
	kept := segments[:0]
	for _, seg := range segments {
		key, _, _ := strings.Cut(seg, "=")
		if k, err := url.QueryUnescape(key); err == nil {
			key = k
		}
		if !trackingParams[key] {
			kept = append(kept, seg)
		}
	}
	if len(kept) != len(segments) {
		req.URL.RawQuery = strings.Join(kept, "&")
		// Important for net/http: req.Write uses req.RequestURI if not empty.
		// Resetting req.RequestURI makes req.Write call req.URL.RequestURI(),
		// propagating the stripped parameters upstream.
		req.RequestURI = ""
	}
}
