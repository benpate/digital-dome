package dome

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/benpate/redact"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

/******************************************
 * RemoteAddr
 ******************************************/

// TestRemoteAddr asserts that RemoteAddr returns the host portion of the TCP peer address.
func TestRemoteAddr(t *testing.T) {

	// RemoteAddr returns the host portion of the request's RemoteAddr.
	request := &http.Request{RemoteAddr: "10.0.0.1:1234"}
	assert.Equal(t, "10.0.0.1", RemoteAddr(request))
}

// TestRemoteAddr_IgnoresHeaders asserts that RemoteAddr ignores every client-supplied address header.
func TestRemoteAddr_IgnoresHeaders(t *testing.T) {

	// RemoteAddr must NOT trust client-supplied headers; only the real TCP peer
	// counts. This is the security property that makes it spoof-proof.
	request := &http.Request{
		RemoteAddr: "10.0.0.1:1234",
		Header:     http.Header{},
	}
	request.Header.Set("CF-Connecting-IP", "1.1.1.1")
	request.Header.Set("X-Forwarded-For", "2.2.2.2")
	request.Header.Set("X-Real-Ip", "3.3.3.3")

	assert.Equal(t, "10.0.0.1", RemoteAddr(request))
}

// TestRemoteAddr_BadRemoteAddr asserts that RemoteAddr returns an empty string for an address it
// cannot split.
func TestRemoteAddr_BadRemoteAddr(t *testing.T) {

	// A RemoteAddr without a port cannot be split, so SplitHostPort fails and
	// RemoteAddr returns the empty string.
	request := &http.Request{RemoteAddr: "not-a-valid-host-port"}
	assert.Equal(t, "", RemoteAddr(request))
}

// FuzzRemoteAddr confirms that RemoteAddr never panics, regardless of the
// RemoteAddr value it is given.
func FuzzRemoteAddr(f *testing.F) {

	f.Add("6.6.6.6:7777")
	f.Add("")
	f.Add("bad-remote-addr")
	f.Add("[::1]:80")

	f.Fuzz(func(_ *testing.T, remoteAddr string) {
		request := &http.Request{RemoteAddr: remoteAddr}

		// We only require that the call returns without panicking.
		_ = RemoteAddr(request)
	})
}

/******************************************
 * trueHostname
 ******************************************/

// TestTrueHostname asserts that trueHostname prefers the X-Forwarded-Host header.
func TestTrueHostname(t *testing.T) {

	// X-Forwarded-Host (set by a proxy) takes priority over the Host field.
	request := &http.Request{
		Host:   "internal.example.com",
		Header: http.Header{},
	}
	request.Header.Set("X-Forwarded-Host", "public.example.com")
	assert.Equal(t, "public.example.com", trueHostname(request))
}

// TestTrueHostname_FallsBackToHost asserts that trueHostname uses the Host field when no proxy
// header is present.
func TestTrueHostname_FallsBackToHost(t *testing.T) {

	// When X-Forwarded-Host is absent, the Host field is used.
	request := &http.Request{
		Host:   "example.com",
		Header: http.Header{},
	}
	assert.Equal(t, "example.com", trueHostname(request))
}

/******************************************
 * loggedURL
 ******************************************/

// TestLoggedURL asserts that loggedURL keeps the host and path, and replaces every query value.
func TestLoggedURL(t *testing.T) {

	redacted := redact.Placeholder

	check := func(name string, rawURL string, want string) {
		t.Run(name, func(t *testing.T) {
			requestURL, err := url.Parse(rawURL)
			require.NoError(t, err)

			request := &http.Request{Host: "example.com", URL: requestURL, Header: http.Header{}}
			require.Equal(t, want, loggedURL(request))
		})
	}

	check("path only", "/missing", "example.com/missing")
	check("query values", "/subscribe?secret=abc123&list=news", "example.com/subscribe?list="+redacted+"&secret="+redacted)
	check("absolute form keeps only the path", "http://other.example/missing?token=abc", "example.com/missing?token="+redacted)
	check("escaped path stays escaped", "/a%2Fb?x=1", "example.com/a%2Fb?x="+redacted)
	check("fragment is dropped", "/page#section", "example.com/page")
	check("empty query is dropped", "/page?", "example.com/page")
}

// TestLoggedURL_ForwardedHost asserts that loggedURL names the proxy's public host.
func TestLoggedURL_ForwardedHost(t *testing.T) {

	request := &http.Request{
		Host:   "internal.example.com",
		URL:    &url.URL{Path: "/unsubscribe", RawQuery: "secret=abc123"},
		Header: http.Header{"X-Forwarded-Host": []string{"public.example.com"}},
	}

	require.Equal(t, "public.example.com/unsubscribe?secret="+redact.Placeholder, loggedURL(request))
}

// TestLoggedURL_NilURL asserts that a request with no URL reports only its host.
func TestLoggedURL_NilURL(t *testing.T) {

	request := &http.Request{Host: "example.com", Header: http.Header{}}
	require.Equal(t, "example.com", loggedURL(request))
}

/******************************************
 * createCache
 ******************************************/

// TestCreateCache asserts that createCache builds a cache with the requested capacity.
func TestCreateCache(t *testing.T) {

	cache := createCache(16)
	t.Cleanup(cache.Close)

	require.Equal(t, 16, cache.Capacity())
}

// TestCreateCache_ZeroCapacity asserts that createCache raises a capacity of zero to one.
func TestCreateCache_ZeroCapacity(t *testing.T) {

	cache := createCache(0)
	t.Cleanup(cache.Close)

	require.Equal(t, 1, cache.Capacity())
}

// TestCreateCache_NegativeCapacity asserts that createCache raises a negative capacity to one.
func TestCreateCache_NegativeCapacity(t *testing.T) {

	cache := createCache(-100)
	t.Cleanup(cache.Close)

	require.Equal(t, 1, cache.Capacity())
}

// TestBlockCache_ZeroCapacityDoesNotPanic asserts that BlockCache(0) builds a cache of capacity one.
func TestBlockCache_ZeroCapacityDoesNotPanic(t *testing.T) {

	// Exercise the public path: a caller passing BlockCache(0) must not panic.
	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	require.NotPanics(t, func() {
		dome.With(BlockCache(0))
	})
	require.Equal(t, 1, dome.blockedIPs.Capacity())
}

/******************************************
 * getTTL
 ******************************************/

// TestGetTTL asserts the hold time getTTL returns for each range of error counts.
func TestGetTTL(t *testing.T) {

	// Closure confirms the TTL returned for a given error count.
	verify := func(count int, expected time.Duration) {
		assert.Equal(t, expected, getTTL(count))
	}

	// For the first ten errors, the TTL is a flat one minute.
	verify(0, 1*time.Minute)
	verify(1, 1*time.Minute)
	verify(9, 1*time.Minute)

	// From 10 to 59 errors, the TTL grows linearly at 2 minutes per error.
	verify(10, 20*time.Minute)
	verify(30, 60*time.Minute)
	verify(59, 118*time.Minute)

	// At 60 errors and beyond, the TTL is capped at two hours.
	verify(60, 2*time.Hour)
	verify(1000, 2*time.Hour)
}

// TestTrimTrailingSlash asserts that one trailing slash is removed, and the root path is left alone.
func TestTrimTrailingSlash(t *testing.T) {

	require.Equal(t, "/", trimTrailingSlash("/"))
	require.Equal(t, "", trimTrailingSlash(""))
	require.Equal(t, "/blog", trimTrailingSlash("/blog"))
	require.Equal(t, "/blog", trimTrailingSlash("/blog/"))
	require.Equal(t, "/blog/", trimTrailingSlash("/blog//"))
}

// TestLowerUnique asserts that values are lowered and de-duplicated, keeping the first order.
func TestLowerUnique(t *testing.T) {

	require.Equal(t, []string{"/ueditor", "/a"}, lowerUnique([]string{"/Ueditor", "/ueditor", "/A", "/a"}))
	require.Equal(t, []string{}, lowerUnique(nil))
}

// TestMatchablePath asserts that a path is lowered and each run of slashes collapses into one.
func TestMatchablePath(t *testing.T) {

	require.Equal(t, "/blog", matchablePath("/Blog"))
	require.Equal(t, "/blog", matchablePath("//blog"))
	require.Equal(t, "/system/console/bundles", matchablePath("///System///console///bundles"))
	require.Equal(t, "/a/b/", matchablePath("/a//b//"))
	require.Equal(t, "/", matchablePath("//"))
	require.Equal(t, "", matchablePath(""))
	require.Equal(t, "a/b", matchablePath("a//b"))
}
