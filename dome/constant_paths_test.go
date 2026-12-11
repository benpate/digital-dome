package dome

import (
	"net/http"
	"strings"
	"testing"

	"github.com/benpate/derp"
	"github.com/stretchr/testify/require"
)

// TestBlockedPaths_Signatures asserts that probes aimed at frameworks a Go application does not run
// are refused before they reach the application.
func TestBlockedPaths_Signatures(t *testing.T) {

	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	// Each of these is a framework this application does not run, so a false positive is impossible.
	paths := []string{
		"/actuator/env",
		"/api/rsc",
		"/_ignition/execute-solution",
		"/_next/static/chunks/main.js",
		"/_next", // bare, with no trailing slash -- this is the shape actually observed
		"/_rsc",
		"/storage/logs/laravel.log",
		"/__vite_rsc_findSourceMapURL",
		"/actions/debug/default/view",
		"/api/trpc",
		"/api/v1/validate/code",
		"/cobbler_api",
		"/home/.codex/auth.json",
		"/j_security_check",
		"/login.cgi",
		"/send_order.cgi",
	}

	for _, path := range paths {
		err := dome.VerifyRequest(newTestRequest("GET", path, "GoodBrowser", "1.2.3.4:5678"))
		require.NotNil(t, err, path)
		require.Equal(t, http.StatusForbidden, derp.ErrorCode(err), path)
	}
}

// TestBlockedPaths_EncodedTraversal asserts that a path traversal probe spelled with "%2f" is refused.
func TestBlockedPaths_EncodedTraversal(t *testing.T) {

	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	// Go decodes "%2f" into "/" when it populates URL.Path, so the literal "/../" signature
	// catches an encoded traversal probe. Asserted rather than assumed.
	request := newTestRequest("GET", "/@fs/..%2f..%2f..%2fproc/self/environ", "GoodBrowser", "1.2.3.4:5678")
	require.Equal(t, "/@fs/../../../proc/self/environ", request.URL.Path)

	err := dome.VerifyRequest(request)
	require.NotNil(t, err)
	require.Equal(t, http.StatusForbidden, derp.ErrorCode(err))
}

// TestSuspiciousPaths_ArchivesAreSoftBlocked asserts that archive downloads are allowed through and
// matched by the soft-block list.
func TestSuspiciousPaths_ArchivesAreSoftBlocked(t *testing.T) {

	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	// An application may serve a real archive, so these must never be blocked outright.
	paths := []string{
		"/backup.7z",
		"/config.bak",
		"/web.rar",
		"/dump.sql",
		"/wwwroot.tar.gz",
		"/old.tgz",
		"/bandwagon.fm.zip",
	}

	for _, path := range paths {
		require.Nil(t, dome.VerifyRequest(newTestRequest("GET", path, "GoodBrowser", "1.2.3.4:5678")), path)
		require.True(t, dome.softBlockedPaths.Contains([]byte(path)), path)
	}
}

// TestSuspiciousPaths_ViteAndMCPAreSoftBlocked asserts that "/@fs/", "/mcp", and "/rsc" are allowed
// through and matched by the soft-block lists.
func TestSuspiciousPaths_ViteAndMCPAreSoftBlocked(t *testing.T) {

	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	// "/@fs/" cannot be hard-blocked where the application's own namespace starts with "@",
	// and "/mcp" and "/rsc" are short enough that the application may want the route itself.
	for _, path := range []string{"/@fs/app/rootkey.csv", "/mcp", "/rsc", "/rsc/"} {
		require.Nil(t, dome.VerifyRequest(newTestRequest("GET", path, "GoodBrowser", "1.2.3.4:5678")), path)
		require.True(t, dome.isSoftBlockedPath(path), path)
	}
}

// TestSuspiciousPaths_ShortNamesDoNotCaptureRealRoutes asserts that a short full-path entry such as
// "/rsc" matches only the whole path, never an actor path or a longer route.
func TestSuspiciousPaths_ShortNamesDoNotCaptureRealRoutes(t *testing.T) {

	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	for _, path := range []string{"/@rsc", "/@rsc/pub/inbox", "/rsc-guide", "/rsc/guide", "/guide/rsc"} {
		require.Nil(t, dome.VerifyRequest(newTestRequest("GET", path, "GoodBrowser", "1.2.3.4:5678")), path)
		require.False(t, dome.isSoftBlockedPath(path), path)
	}
}

// TestSuspiciousPaths_DeadLinksAreNotScored asserts that a 404 on an ordinary page whose path merely
// contains a suspicious word keeps its 404 and never counts against the client (BUG-006097).
func TestSuspiciousPaths_DeadLinksAreNotScored(t *testing.T) {

	paths := []string{
		"/blog-archive",
		"/blog/dead-post",
		"/newsletter-2025",
		"/@me/newsfeed/no-such-action",
		"/old-posts/x",
		"/maintenance",
		"/information",
		"/testimonials",
		"/temperature",
		"/configure",
		"/environment",
		"/workflows",
		"/dbz",
		"/bcd",
		"/wpa",
		"/apple",
		"/api/v1/apps",
		"/@me/inbox/main-folder",
		"/static/site.css",
	}

	for _, path := range paths {
		t.Run(path, func(t *testing.T) {

			dome := New(RemoteAddr)
			t.Cleanup(dome.Close)

			result := dome.HandleError(newTestRequest("GET", path, "GoodBrowser", "1.2.3.4:5678"), derp.NotFound("test", "not found"))
			require.Equal(t, http.StatusNotFound, derp.ErrorCode(result))

			_, counted := dome.blockedIPs.Get("1.2.3.4")
			require.False(t, counted)
		})
	}
}

// TestSuspiciousPaths_ProbesAreScored asserts that a 404 on a scanner's probe still comes back as a
// 403 and counts against the client.
func TestSuspiciousPaths_ProbesAreScored(t *testing.T) {

	paths := []string{
		"/blog",
		"/blog/",
		"/new",
		"/backup",
		"/db/",
		"/wp",
		"/about/more",
		"/backup/site.zip",
		"/site.zip",
		"/x/.DS_Store",
		"/@fs/etc/passwd",
		"/web.config",
	}

	for _, path := range paths {
		t.Run(path, func(t *testing.T) {

			dome := New(RemoteAddr)
			t.Cleanup(dome.Close)

			result := dome.HandleError(newTestRequest("GET", path, "GoodBrowser", "1.2.3.4:5678"), derp.NotFound("test", "not found"))
			require.Equal(t, http.StatusForbidden, derp.ErrorCode(result))

			count, _ := dome.blockedIPs.Get("1.2.3.4")
			require.Equal(t, 1, count)
		})
	}
}

// TestSuspiciousPaths_PartialEntriesCannotBePageNames asserts that every partial-path entry contains
// a dot or starts with "/@", so it cannot sit inside an ordinary page name.
func TestSuspiciousPaths_PartialEntriesCannotBePageNames(t *testing.T) {

	// A plain word matched anywhere scores every dead link that contains it (BUG-006097).
	// Plain words belong in SuspiciousFullPaths.
	for _, path := range SuspiciousPaths {
		require.True(t, strings.Contains(path, ".") || strings.HasPrefix(path, "/@"), path)
	}
}

// TestSuspiciousFullPaths_AreWellFormed asserts that every full-path entry starts with a slash and
// does not end with one, so it can match a request path.
func TestSuspiciousFullPaths_AreWellFormed(t *testing.T) {

	for _, path := range SuspiciousFullPaths {
		require.True(t, strings.HasPrefix(path, "/"), path)
		require.False(t, strings.HasSuffix(path, "/"), path)
	}
}

// TestBlockedPaths_WebShellProbes asserts that ALFA TEaM Shell probes are refused under any path prefix.
func TestBlockedPaths_WebShellProbes(t *testing.T) {

	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	// The ALFA TEaM Shell hunts for a backdoor left by an earlier compromise, walking its own
	// directories under whatever path prefixes the site happens to expose.
	paths := []string{
		"/albums/ALFA_DATA/alfacgiapi/perl.alfa",
		"/home/alfacgiapi/py.alfa",
		"/home/ERENUSE/bash.Eren",
		"/albums/ERENUSE/Erencgiapi/py.Eren",
		"/ALFA_DATA",
	}

	for _, path := range paths {
		err := dome.VerifyRequest(newTestRequest("GET", path, "GoodBrowser", "1.2.3.4:5678"))
		require.NotNil(t, err, path)
		require.Equal(t, http.StatusForbidden, derp.ErrorCode(err), path)
	}
}
