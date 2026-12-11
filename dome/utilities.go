package dome

import (
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/benpate/derp"
	"github.com/benpate/redact"
	"github.com/maypok86/otter"
)

// trueHostname returns the "true" hostname for a request, preferring the
// X-Forwarded-Host header (set by proxies) over the request's Host header.
func trueHostname(request *http.Request) string {

	// Trusting this client-supplied header is safe because it only feeds the URL of a
	// log record -- never a blocking decision -- so a spoofed value bypasses no guard.
	if trueHost := request.Header.Get("X-Forwarded-Host"); trueHost != "" {
		return trueHost
	}

	// Fallback to the Host header if X-Forwarded-Host is not present
	return request.Host
}

// loggedURL returns the request's host, path, and query for a log record, with every query
// value replaced by redact.Placeholder
func loggedURL(request *http.Request) string {

	// RULE: A request with no URL has only its host to report
	if request.URL == nil {
		return trueHostname(request)
	}

	// Keep only the path and query, as RequestURI does, because a proxy request names its own host.
	// A query value can be a credential, such as a webhook secret or an unsubscribe token.
	value := url.URL{Path: request.URL.Path, RawPath: request.URL.RawPath, RawQuery: request.URL.RawQuery}
	return trueHostname(request) + redact.URL(&value)
}

// RemoteAddr returns the host portion of the request's TCP peer address.
// It is the built-in ClientIPResolver.
func RemoteAddr(request *http.Request) string {

	// Safe default when Dome is not behind a trusted proxy, because request headers
	// cannot spoof it. Callers behind a proxy should inject a proxy-aware resolver.
	host, _, _ := net.SplitHostPort(request.RemoteAddr)
	return host
}

// createCache creates an Otter cache with the provided capacity and variable TTL.
func createCache(capacity int) otter.CacheWithVariableTTL[string, int] {

	// RULE: Clamp the capacity to at least 1, because otter.NewBuilder errors below that
	if capacity < 1 {
		capacity = 1
	}

	// Create a new cache with the correct capacity
	builder, err := otter.NewBuilder[string, int](capacity)
	derp.Report(err)

	result, err := builder.WithVariableTTL().Build()
	derp.Report(err)

	return result
}

// getTTL returns a time.Duration to keep an IP address record, based
// on the number of errors it has received
func getTTL(count int) time.Duration {

	switch {
	// For the first ten errors, wait one minute each (up to ten minutes)
	// VerifyRequest blocks once the count exceeds 5, so blocking begins on the 6th error
	case count < 10:
		return 1 * time.Minute

	// Increase linearly from 10 to 60 errors (up to two hours per request)
	case count < 60:
		return time.Duration(2*count) * time.Minute

	default:
		return 2 * time.Hour
	}
}

// trimTrailingSlash returns the path without one trailing slash, leaving the root path "/" alone.
func trimTrailingSlash(path string) string {

	if len(path) > 1 {
		return strings.TrimSuffix(path, "/")
	}

	return path
}

// lowerUnique returns each value once, in lower case, in the order it first appears.
func lowerUnique(values []string) []string {

	result := make([]string, 0, len(values))

	for _, value := range values {
		value = strings.ToLower(value)

		if !slices.Contains(result, value) {
			result = append(result, value)
		}
	}

	return result
}

// matchablePath returns the path in lower case, with each run of slashes collapsed into one.
func matchablePath(path string) string {

	path = strings.ToLower(path)

	// Most paths have no doubled slash, so skip the copy
	if !strings.Contains(path, "//") {
		return path
	}

	var result strings.Builder
	result.Grow(len(path))

	for index := 0; index < len(path); index++ {

		// Skip a slash that follows another slash
		if path[index] == '/' && index > 0 && path[index-1] == '/' {
			continue
		}

		result.WriteByte(path[index])
	}

	return result.String()
}
