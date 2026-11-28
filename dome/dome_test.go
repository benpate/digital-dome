package dome

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/benpate/derp"
	"github.com/stretchr/testify/require"
)

func TestUserAgents(t *testing.T) {

	dome := New(RemoteAddr, BlockKnownBadBots())
	t.Cleanup(dome.Close)

	verify := func(userAgent string, allowed bool) {

		requestURL, _ := url.Parse("http://example.com/some-valid-path")
		request := &http.Request{
			Host: "example.com",
			URL:  requestURL,
			Header: http.Header{
				"User-Agent": []string{userAgent},
			},
		}

		// VerifyRequest returns a nil error exactly when the request is allowed.
		err := dome.VerifyRequest(request)
		require.Equal(t, allowed, err == nil)
	}

	verify("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0.1 Safari/605.1.15", true)
	verify("Mozilla 5.0 / Whatever", true)
	verify("Applebot-Extended", false)
	verify("ClaudeBot", false)
	verify("cve-2026-87902-poc/1.0", false)
	verify("Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1; Trident/4.0)", false)
	verify("Mozilla/5.0 (compatible; MSIE 6.0; Windows NT 10.0; Trident/5.0)", false)
	verify("Mozilla/4.0 (compatible; ms-office; MSIE 7.0; Windows NT 10.0)", true)

	// Real clients that once collided with short, generic entries matched as bare substrings
	verify("Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)", true)
	verify("node-fetch/1.0 (+https://github.com/bitinn/node-fetch)", true)
	verify("Pump.io/5.1.4", true)
	verify("Jetty/12.0.9", true)
}

// TestAllKnownBadBots_ShortEntriesAreScanners verifies that every short entry in the list names a
// vulnerability scanner, because a short, generic word matches inside real clients' User-Agents.
func TestAllKnownBadBots_ShortEntriesAreScanners(t *testing.T) {

	scanners := []string{
		"CVE-", "cve-", "FHscan", "Fimap", "Havij", "Jorgee", "Masscan", "Nessus", "Nikto", "Nmap", "Nuclei", "OpenVAS",
		"Openvas", "Shodan", "Sqlmap", "Sqlworm", "Sqworm", "WPScan", "Webshag", "Whatweb", "Wprecon", "ZmEu", "sysscan", "zgrab",
	}

	for _, agent := range AllKnownBadBots[len(KnownAIBots):] {

		// Longer names, and names that carry a bot or crawler suffix, are distinctive enough
		if len(agent) > 7 || strings.ContainsAny(agent, "0123456789.") || strings.Contains(strings.ToLower(agent), "bot") ||
			strings.Contains(strings.ToLower(agent), "spider") || strings.Contains(strings.ToLower(agent), "crawl") {
			continue
		}

		require.Contains(t, scanners, agent, "short User-Agent entry is not a known scanner")
	}
}

/******************************************
 * New
 ******************************************/

func TestNew_Defaults(t *testing.T) {

	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	// New installs a default set of matchers and status codes.
	require.NotNil(t, dome.blockedUserAgents)
	require.NotNil(t, dome.blockedPaths)
	require.NotNil(t, dome.softBlockedPaths)
	require.Equal(t, BlockedQueryParams, dome.blockedQueryParams)
	require.Equal(t, BlockedRequestHeaders, dome.blockedRequestHeaders)
	require.Equal(t, []int{http.StatusForbidden}, dome.blockStatusCodes)
	require.Equal(t, []int{http.StatusNotFound}, dome.logStatusCodes)
	require.Equal(t, 1024, dome.blockedIPs.Capacity())
}

func TestNew_CustomOptionsOverrideDefaults(t *testing.T) {

	dome := New(RemoteAddr, LogStatusCodes(500))
	t.Cleanup(dome.Close)

	// A custom option supplied to New replaces the corresponding default.
	require.Equal(t, []int{500}, dome.logStatusCodes)
}

func TestNew_NilResolverPanics(t *testing.T) {

	// The clientIP resolver is required; passing nil is a programming error and
	// must panic at construction rather than failing later on the first request.
	require.PanicsWithValue(t, "dome.New: clientIP resolver is required", func() {
		New(nil)
	})
}

func TestNew_RemoteAddrResolver(t *testing.T) {

	// Callers can opt into the built-in lookup by passing RemoteAddr. We confirm
	// it is wired up by blocking the request's TCP peer address.
	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	// RemoteAddr uses the host portion of RemoteAddr, so seed that as blocked.
	dome.blockedIPs.Set("1.2.3.4", 6, getTTL(6))

	// A spoofed CF-Connecting-IP header must be ignored by RemoteAddr.
	request := newTestRequest("GET", "/welcome", "GoodBrowser", "1.2.3.4:5678")
	request.Header.Set("CF-Connecting-IP", "5.6.7.8")

	require.NotNil(t, dome.VerifyRequest(request))
}

func TestNew_CustomResolverIsUsed(t *testing.T) {

	// A custom resolver should override the built-in IP lookup entirely. Here
	// the resolver always returns a fixed address, ignoring the request.
	dome := New(func(*http.Request) string {
		return "9.9.9.9"
	})
	t.Cleanup(dome.Close)

	// Block the address the resolver returns (not the request's RemoteAddr).
	dome.blockedIPs.Set("9.9.9.9", 6, getTTL(6))

	request := newTestRequest("GET", "/welcome", "GoodBrowser", "1.2.3.4:5678")
	require.NotNil(t, dome.VerifyRequest(request))
}

func TestHandleError_CustomResolverDeterminesBlockedIP(t *testing.T) {

	// HandleError should record blocks against the resolver-supplied address.
	dome := New(func(*http.Request) string {
		return "9.9.9.9"
	})
	t.Cleanup(dome.Close)

	request := newTestRequest("GET", "/welcome", "GoodBrowser", "1.2.3.4:5678")
	result := dome.HandleError(request, derp.Forbidden("test", "forbidden")) // 403 blocks
	require.Error(t, result)

	count, ok := dome.blockedIPs.Get("9.9.9.9")
	require.True(t, ok)
	require.Equal(t, 1, count)

	// The request's RemoteAddr should NOT have been blocked.
	_, ok = dome.blockedIPs.Get("1.2.3.4")
	require.False(t, ok)
}

/******************************************
 * VerifyRequest
 ******************************************/

func TestVerifyRequest_EmptyUserAgent(t *testing.T) {

	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	request := newTestRequest("GET", "/welcome", "", "1.2.3.4:5678")
	err := dome.VerifyRequest(request)

	require.NotNil(t, err)
	require.Equal(t, http.StatusForbidden, derp.ErrorCode(err))
}

func TestVerifyRequest_BlockedPath(t *testing.T) {

	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	// /wp-admin is in the default BlockedPaths list.
	request := newTestRequest("GET", "/wp-admin", "GoodBrowser", "1.2.3.4:5678")
	err := dome.VerifyRequest(request)

	require.NotNil(t, err)
	require.Equal(t, http.StatusForbidden, derp.ErrorCode(err))
}

func TestVerifyRequest_BlockedQueryParam(t *testing.T) {

	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	// "rest_route" is in the default BlockedQueryParams list, and the PATH here is "/",
	// which is exactly how a WordPress probe walks around the path blocklist.
	request := newTestRequest("GET", "/?rest_route=/batch/v1", "GoodBrowser", "1.2.3.4:5678")
	err := dome.VerifyRequest(request)

	require.NotNil(t, err)
	require.Equal(t, http.StatusForbidden, derp.ErrorCode(err))
}

func TestVerifyRequest_BlockedQueryParam_EncodedValue(t *testing.T) {

	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	// The same probe with an encoded VALUE. Matching on the parameter name catches every spelling.
	for _, rawQuery := range []string{"rest_route=%2Fbatch%2Fv1", "rest_route=/batch%2Fv1", "rest_route"} {

		request := newTestRequest("GET", "/?"+rawQuery, "GoodBrowser", "1.2.3.4:5678")
		err := dome.VerifyRequest(request)

		require.NotNil(t, err, rawQuery)
		require.Equal(t, http.StatusForbidden, derp.ErrorCode(err), rawQuery)
	}
}

func TestVerifyRequest_BlockedQueryParam_Signatures(t *testing.T) {

	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	// Each is a probe observed against a path that no longer matters: the name alone is the signal
	for _, path := range []string{"/@fs/etc/passwd?raw??", "/?wicket:interface=:0:userPanel:loginForm::IFormSubmitListener::", "/?page_id=902546"} {

		err := dome.VerifyRequest(newTestRequest("GET", path, "GoodBrowser", "1.2.3.4:5678"))

		require.NotNil(t, err, path)
		require.Equal(t, http.StatusForbidden, derp.ErrorCode(err), path)
	}
}

func TestVerifyRequest_QueryValueIsNotMatched(t *testing.T) {

	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	// A link preview whose target URL merely mentions the pattern is ordinary traffic.
	request := newTestRequest("GET", "/oembed?url=https%3A%2F%2Fexample.com%2F%3Frest_route%3D%2Fbatch%2Fv1", "GoodBrowser", "1.2.3.4:5678")
	require.Nil(t, dome.VerifyRequest(request))
}

func TestVerifyRequest_BlockedRequestHeader(t *testing.T) {

	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	// Every default is blocked by its presence alone, including with an empty value
	for _, name := range BlockedRequestHeaders {
		for _, value := range []string{"x", ""} {

			request := newTestRequest("POST", "/", "GoodBrowser", "1.2.3.4:5678")
			request.Header.Set(name, value)
			err := dome.VerifyRequest(request)

			require.NotNil(t, err, name)
			require.Equal(t, http.StatusForbidden, derp.ErrorCode(err), name)
		}
	}
}

func TestVerifyRequest_RequestHeaderValueIsNotMatched(t *testing.T) {

	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	// A header VALUE that merely mentions a blocked name is ordinary traffic
	request := newTestRequest("GET", "/", "GoodBrowser", "1.2.3.4:5678")
	request.Header.Set("Referer", "https://example.com/?q=Next-Action")
	request.Header.Set("Access-Control-Request-Headers", "next-action")
	require.Nil(t, dome.VerifyRequest(request))
}

func TestVerifyRequest_AllowedRequest(t *testing.T) {

	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	// A normal browser requesting a normal path should be allowed.
	request := newTestRequest("GET", "/welcome", "GoodBrowser", "1.2.3.4:5678")
	require.Nil(t, dome.VerifyRequest(request))
}

func TestVerifyRequest_BlockedIPAddress(t *testing.T) {

	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	// Seed the blocked-IP cache with a count above the threshold of 5.
	dome.blockedIPs.Set("1.2.3.4", 6, getTTL(6))

	request := newTestRequest("GET", "/welcome", "GoodBrowser", "1.2.3.4:5678")
	err := dome.VerifyRequest(request)

	require.NotNil(t, err)
	require.Equal(t, http.StatusForbidden, derp.ErrorCode(err))
}

func TestVerifyRequest_IPBelowThresholdIsAllowed(t *testing.T) {

	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	// A count of exactly 5 is NOT over the threshold (the check is > 5).
	dome.blockedIPs.Set("1.2.3.4", 5, getTTL(5))

	request := newTestRequest("GET", "/welcome", "GoodBrowser", "1.2.3.4:5678")
	require.Nil(t, dome.VerifyRequest(request))
}

func TestBlock_PushesIPOverThreshold(t *testing.T) {

	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	request := newTestRequest("GET", "/signin", "GoodBrowser", "1.2.3.4:5678")

	// Below the threshold of 5, the IP is still allowed.
	for range 5 {
		dome.Block(request)
	}
	require.Nil(t, dome.VerifyRequest(request))

	// The sixth abuse event pushes the count over the threshold and the IP is blocked.
	dome.Block(request)
	err := dome.VerifyRequest(request)

	require.NotNil(t, err)
	require.Equal(t, http.StatusForbidden, derp.ErrorCode(err))
}

func TestBlock_UsesResolvedClientIP(t *testing.T) {

	// A custom resolver returns a fixed IP regardless of RemoteAddr, proving Block
	// keys on the resolved client IP (the trusted-proxy address), not the raw peer.
	dome := New(func(*http.Request) string { return "9.9.9.9" })
	t.Cleanup(dome.Close)

	blocked := newTestRequest("GET", "/signin", "GoodBrowser", "1.2.3.4:5678")
	for range 6 {
		dome.Block(blocked)
	}

	// Any request now resolves to 9.9.9.9, so every request is blocked.
	other := newTestRequest("GET", "/welcome", "GoodBrowser", "5.6.7.8:9999")
	require.NotNil(t, dome.VerifyRequest(other))
}

func TestVerifyRequest_NilMatchers(t *testing.T) {

	// A Dome with no user-agent or path matchers configured should still run
	// VerifyRequest without panicking and allow a non-empty user agent.
	dome := Dome{
		clientIP:   RemoteAddr,
		blockedIPs: createCache(16),
	}
	t.Cleanup(dome.Close)

	request := newTestRequest("GET", "/anything", "AnyAgent", "1.2.3.4:5678")
	require.Nil(t, dome.VerifyRequest(request))
}

/******************************************
 * HandleError
 ******************************************/

func TestHandleError_NilError(t *testing.T) {

	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	request := newTestRequest("GET", "/welcome", "GoodBrowser", "1.2.3.4:5678")
	require.Nil(t, dome.HandleError(request, nil))
}

func TestHandleError_LogsMatchingStatusCode(t *testing.T) {

	collection := &fakeCollection{}
	dome := New(RemoteAddr, LogDatabase(collection), LogStatusCodes(http.StatusNotFound))
	t.Cleanup(dome.Close)

	request := newTestRequest("GET", "/missing", "GoodBrowser", "1.2.3.4:5678")
	err := derp.NotFound("test", "not found")

	result := dome.HandleError(request, err)

	require.NotNil(t, result)
	require.Len(t, collection.saved, 1)

	// Confirm the logged record captured the request details.
	record := collection.saved[0].(*Request)
	require.Equal(t, "GoodBrowser", record.UserAgent)
	require.Equal(t, "1.2.3.4", record.IPAddress)
	require.Equal(t, "GET", record.Method)
	require.Equal(t, http.StatusNotFound, record.StatusCode)
	require.Equal(t, "Not Found", record.StatusText)
}

func TestHandleError_SaveFailureIsReported(t *testing.T) {

	// When the log database returns an error from Save, HandleError should
	// report it internally (via derp.Report) but still return the original
	// error to the caller rather than the save error.
	collection := &fakeCollection{saveErr: derp.Internal("db", "write failed")}
	dome := New(RemoteAddr, LogDatabase(collection), LogStatusCodes(http.StatusNotFound))
	t.Cleanup(dome.Close)

	request := newTestRequest("GET", "/missing", "GoodBrowser", "1.2.3.4:5678")
	err := derp.NotFound("test", "not found")

	result := dome.HandleError(request, err)

	// The returned error is the original request error, not the save error.
	require.NotNil(t, result)
	require.Equal(t, http.StatusNotFound, derp.ErrorCode(result))
	require.Empty(t, collection.saved)
}

func TestHandleError_DoesNotLogUnmatchedStatusCode(t *testing.T) {

	collection := &fakeCollection{}
	dome := New(RemoteAddr, LogDatabase(collection), LogStatusCodes(http.StatusNotFound))
	t.Cleanup(dome.Close)

	request := newTestRequest("GET", "/oops", "GoodBrowser", "1.2.3.4:5678")
	err := derp.Internal("test", "boom") // 500, not in logStatusCodes

	result := dome.HandleError(request, err)
	require.Error(t, result)
	require.Empty(t, collection.saved)
}

func TestHandleError_BlocksOnBlockStatusCode(t *testing.T) {

	dome := New(RemoteAddr) // default blockStatusCodes is {403}
	t.Cleanup(dome.Close)

	request := newTestRequest("GET", "/welcome", "GoodBrowser", "1.2.3.4:5678")
	err := derp.Forbidden("test", "forbidden") // 403

	result := dome.HandleError(request, err)
	require.Error(t, result)

	// The IP address should now have an error count of 1.
	count, ok := dome.blockedIPs.Get("1.2.3.4")
	require.True(t, ok)
	require.Equal(t, 1, count)
}

func TestHandleError_BlocksOnSoftBlockedPath(t *testing.T) {

	// Use a soft-blocked path with a 404 error, which is NOT in
	// blockStatusCodes. This exercises the softBlockedPaths branch.
	dome := New(RemoteAddr,
		SoftBlockPaths("/phpunit"),
		BlockStatusCodes(), // clear defaults so only the soft-block path triggers
	)
	t.Cleanup(dome.Close)

	request := newTestRequest("GET", "/phpunit", "GoodBrowser", "1.2.3.4:5678")
	err := derp.NotFound("test", "not found") // 404 is the one status a soft block scores

	result := dome.HandleError(request, err)

	require.NotNil(t, result)
	// The error should have been wrapped into a Forbidden error.
	require.Equal(t, http.StatusForbidden, derp.ErrorCode(result))

	count, ok := dome.blockedIPs.Get("1.2.3.4")
	require.True(t, ok)
	require.Equal(t, 1, count)
}

// TestHandleError_SoftBlockedPathKeepsOtherClientErrors asserts that a client error other than a
// 404 on a soft-blocked path comes back unchanged, and never counts against the client.
func TestHandleError_SoftBlockedPathKeepsOtherClientErrors(t *testing.T) {

	// A 401 means the route exists and the visitor is signed out, so it is not a probe (BUG-267)
	clientErrors := map[string]error{
		"400":                        derp.BadRequest("test", "Bad request"),
		"401":                        derp.Unauthorized("test", "You must be signed in"),
		"410":                        derp.Gone("test", "Gone"),
		"422":                        derp.Validation("test", "Invalid value"),
		"500 with not-found message": derp.Internal("test", "not found"),
	}

	for name, clientError := range clientErrors {
		t.Run(name, func(t *testing.T) {

			dome := New(RemoteAddr,
				SoftBlockPaths("/new"),
				BlockStatusCodes(), // clear defaults so only the soft-block path could trigger
			)
			t.Cleanup(dome.Close)

			// "/new" matches as a substring, the way it matches Emissary's newsfeed
			request := newTestRequest("GET", "/@me/newsfeed/feed", "GoodBrowser", "1.2.3.4:5678")

			// Seven visits would be enough to block the client if any of them counted
			for range 7 {
				result := dome.HandleError(request, clientError)
				require.Equal(t, clientError, result)
			}

			_, exists := dome.blockedIPs.Get("1.2.3.4")
			require.False(t, exists)
			require.Nil(t, dome.VerifyRequest(request))
		})
	}
}

func TestHandleError_SoftBlockedPathServerErrorDoesNotBlock(t *testing.T) {

	// A server (5xx) error on a soft-blocked path is NOT a client error, so it
	// should not trigger a block.
	dome := New(RemoteAddr,
		SoftBlockPaths("/phpunit"),
		BlockStatusCodes(),
	)
	t.Cleanup(dome.Close)

	request := newTestRequest("GET", "/phpunit", "GoodBrowser", "1.2.3.4:5678")
	err := derp.Internal("test", "boom") // 500

	result := dome.HandleError(request, err)
	require.Error(t, result)

	_, ok := dome.blockedIPs.Get("1.2.3.4")
	require.False(t, ok)
}

func TestHandleError_IncrementsExistingCount(t *testing.T) {

	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	// Pre-seed an error count, then confirm HandleError increments it.
	dome.blockedIPs.Set("1.2.3.4", 2, getTTL(2))

	request := newTestRequest("GET", "/welcome", "GoodBrowser", "1.2.3.4:5678")
	err := derp.Forbidden("test", "forbidden")

	result := dome.HandleError(request, err)
	require.Error(t, result)

	count, ok := dome.blockedIPs.Get("1.2.3.4")
	require.True(t, ok)
	require.Equal(t, 3, count)
}

func TestHandleError_NoBlockForNonMatchingError(t *testing.T) {

	// A 500 error with no soft-blocked path match and no matching block status
	// code should not block the IP address.
	dome := New(RemoteAddr, BlockStatusCodes()) // clear defaults
	t.Cleanup(dome.Close)

	request := newTestRequest("GET", "/welcome", "GoodBrowser", "1.2.3.4:5678")
	err := derp.Internal("test", "boom")

	result := dome.HandleError(request, err)
	require.Error(t, result)

	_, ok := dome.blockedIPs.Get("1.2.3.4")
	require.False(t, ok)
}

/******************************************
 * Concurrency
 ******************************************/

func TestHandleError_ConcurrentErrorsFromOneIPAreNotLost(t *testing.T) {

	// The block counter is a read-modify-write against a cache with no atomic
	// update, so a per-IP lock protects it. Fire many concurrent errors from a
	// single IP and confirm every increment lands -- run with -race to also catch
	// any data race. Without the lock, this count would fall short of N.
	dome := New(RemoteAddr) // default blockStatusCodes is {403}
	t.Cleanup(dome.Close)

	const concurrency = 100

	var wg sync.WaitGroup
	wg.Add(concurrency)

	for i := 0; i < concurrency; i++ {
		go func() {
			defer wg.Done()
			request := newTestRequest("GET", "/welcome", "GoodBrowser", "1.2.3.4:5678")
			_ = dome.HandleError(request, derp.Forbidden("test", "forbidden")) // 403 blocks
		}()
	}

	wg.Wait()

	count, ok := dome.blockedIPs.Get("1.2.3.4")
	require.True(t, ok)
	require.Equal(t, concurrency, count) // every one of the N errors was counted
}

func TestHandleError_ConcurrentErrorsFromDifferentIPs(t *testing.T) {

	// Different IPs map to (almost always) different shards, so their counters
	// advance independently. Each IP errors once and must end at exactly 1.
	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	const concurrency = 100

	var wg sync.WaitGroup
	wg.Add(concurrency)

	for i := 0; i < concurrency; i++ {
		go func(n int) {
			defer wg.Done()
			remoteAddr := fmt.Sprintf("10.0.0.%d:5678", n)
			request := newTestRequest("GET", "/welcome", "GoodBrowser", remoteAddr)
			_ = dome.HandleError(request, derp.Forbidden("test", "forbidden"))
		}(i)
	}

	wg.Wait()

	for i := 0; i < concurrency; i++ {
		count, ok := dome.blockedIPs.Get(fmt.Sprintf("10.0.0.%d", i))
		require.True(t, ok)
		require.Equal(t, 1, count)
	}
}

/******************************************
 * Close
 ******************************************/

func TestClose(t *testing.T) {

	// Close should not panic.
	dome := New(RemoteAddr)
	require.NotPanics(t, dome.Close)
}
