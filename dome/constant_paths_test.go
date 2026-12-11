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

// TestBlockedPaths_PublicLists asserts that a sample from each public scanner list is refused
// before it reaches the application.
func TestBlockedPaths_PublicLists(t *testing.T) {

	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	paths := []string{
		"/cgi-bin/luci/;stok=/locale",
		"/.git",
		"/.gitignore",
		"/.git-credentials",
		"/.svn/entries",
		"/.hg/store",
		"/.kube/config",
		"/.ssh/id_rsa",
		"/.htaccess",
		"/.docker/config.json",
		"/config/secrets.yml",
		"/wp-config.bak",
		"/.claude/settings.json",
		"/.cursor/mcp.json",
		"/.mcp.json",
		"/home/claude_desktop_config.json",
		"/etc/passwd",
		"/proc/self/environ",
		"/c/win.ini",
		"/cmd.jsp",
		"/web-inf/web.xml",
		"/+cscoe+/logon.html",
		"/autodiscover/autodiscover.xml",
		"/global-protect/login.esp",
		"/mgmt/tm/util/bash",
		"/remote/fgt_lang",
		"/phpmyadmin/",
		"/solr/admin/info/system",
	}

	for _, path := range paths {
		err := dome.VerifyRequest(newTestRequest("GET", path, "GoodBrowser", "1.2.3.4:5678"))
		require.NotNil(t, err, path)
		require.Equal(t, http.StatusForbidden, derp.ErrorCode(err), path)
	}
}

// TestBlockedPaths_RealPagesAreAllowed asserts that hard-blocked entries do not capture ordinary
// page names that merely start with the same letters.
func TestBlockedPaths_RealPagesAreAllowed(t *testing.T) {

	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	paths := []string{
		"/kubecon-2026", "/kube-notes/post", "/remote", "/console-games", "/owa-trip",
		"/jquery-file-upload-tutorial", "/phpmyadmin-tips", "/cgi-bin-explained", "/hnap1-vulnerability",
		"/cgi-bin", "/hnap1", "/phpmyadmin",
	}

	for _, path := range paths {
		require.Nil(t, dome.VerifyRequest(newTestRequest("GET", path, "GoodBrowser", "1.2.3.4:5678")), path)
	}
}

// TestSuspiciousFullPaths_BareProbeNames asserts that a probe name without its trailing slash still
// counts a 404, while a page name that starts with it does not.
func TestSuspiciousFullPaths_BareProbeNames(t *testing.T) {

	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	for _, path := range []string{"/cgi-bin", "/HNAP1", "/phpMyAdmin", "/phpmyadmin/"} {
		require.True(t, dome.isSoftBlockedPath(path), path)
	}

	for _, path := range []string{"/cgi-bin-explained", "/hnap1-vulnerability", "/phpmyadmin-tips"} {
		require.False(t, dome.isSoftBlockedPath(path), path)
	}
}

// TestBlockedPaths_AnyLetterCase asserts that a hard-blocked path is refused however the request
// spells its letter case.
func TestBlockedPaths_AnyLetterCase(t *testing.T) {

	dome := New(RemoteAddr, BlockPaths("/HNAP1", "/web-inf/"))
	t.Cleanup(dome.Close)

	for _, path := range []string{"/HNAP1/", "/hnap1/", "/HNap1", "/WEB-INF/web.xml", "/Web-Inf/"} {
		require.NotNil(t, dome.VerifyRequest(newTestRequest("GET", path, "GoodBrowser", "1.2.3.4:5678")), path)
	}
}

// TestSuspiciousPaths_AnyLetterCase asserts that both soft-block lists match however the request
// or the list entry spells its letter case.
func TestSuspiciousPaths_AnyLetterCase(t *testing.T) {

	dome := New(RemoteAddr, SoftBlockPaths("/.DS_Store"), SoftBlockFullPaths("/Blog"))
	t.Cleanup(dome.Close)

	for _, path := range []string{"/x/.DS_Store", "/x/.ds_store", "/BLOG", "/blog/", "/Blog"} {
		require.True(t, dome.isSoftBlockedPath(path), path)
	}

	require.False(t, dome.isSoftBlockedPath("/BLOG-archive"))
}

// TestPaths_BuiltInListsAreLowerCase asserts that every built-in path is written the way it is
// matched, in lower case.
func TestPaths_BuiltInListsAreLowerCase(t *testing.T) {

	for _, list := range [][]string{BlockedPaths, SuspiciousPaths, SuspiciousFullPaths} {
		for _, path := range list {
			require.Equal(t, strings.ToLower(path), path)
		}
	}
}

// TestBlockedPaths_ProductionLog asserts that probes seen in Emissary's production log are refused
// before they reach the application, with or without padded slashes.
func TestBlockedPaths_ProductionLog(t *testing.T) {

	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	paths := []string{
		"//plugins/js/jquery-file-upload/server/php",
		"//assets/plugins/jQuery-File-Upload/server/php",
		"//admin/galerie/server/php",
		"//assets/vendor/jquery.filer/php/readme.txt",
		"//vendor/laravel-filemanager/js/script.js",
		"//file-manager/initialize",
		"/register/livewire/update",
		"/_snapshot/test",
		"/api/experimental/dags/example_trigger_target_dag/dag_runs",
		"///system///console///bundles",
		"/user.action",
	}

	for _, path := range paths {
		err := dome.VerifyRequest(newTestRequest("GET", path, "GoodBrowser", "1.2.3.4:5678"))
		require.NotNil(t, err, path)
		require.Equal(t, http.StatusForbidden, derp.ErrorCode(err), path)
	}
}

// TestSuspiciousPaths_ProductionLog asserts that soft-blocked probes seen in Emissary's production
// log are matched, including those padded with extra slashes.
func TestSuspiciousPaths_ProductionLog(t *testing.T) {

	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	for _, path := range []string{"//blog", "//wp", "//wordpress", "//blog/", "/home/readme.html", "/wsman", "/soap", "//mcp"} {
		require.True(t, dome.isSoftBlockedPath(path), path)
	}
}

// TestPaths_EmissaryRoutesAreAllowed asserts that new entries do not capture the routes a host
// application like Emissary serves under the same words.
func TestPaths_EmissaryRoutesAreAllowed(t *testing.T) {

	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	for _, path := range []string{"/server", "/server/domains", "/system-status", "/@me/inbox", "/actions/edit"} {
		require.Nil(t, dome.VerifyRequest(newTestRequest("GET", path, "GoodBrowser", "1.2.3.4:5678")), path)
	}

	for _, path := range []string{"//blog-archive", "//@me//newsfeed", "/soap-recipes"} {
		require.False(t, dome.isSoftBlockedPath(path), path)
	}
}
