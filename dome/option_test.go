package dome

import (
	"context"
	"net/http"
	"net/url"
	"testing"

	"github.com/benpate/data"
	"github.com/benpate/data/option"
	"github.com/benpate/exp"
	"github.com/stretchr/testify/require"
)

/******************************************
 * Test Fake: data.Collection
 ******************************************/

// fakeCollection is a minimal in-memory data.Collection that records every object
// passed to Save, so a test can assert on logging without a database.
type fakeCollection struct {
	saved   []data.Object
	saveErr error // when set, Save returns this error instead of recording
}

// Context returns a background context.
func (c *fakeCollection) Context() context.Context { return context.Background() }

// Count returns the number of saved objects.
func (c *fakeCollection) Count(exp.Expression, ...option.Option) (int64, error) {
	return int64(len(c.saved)), nil
}

// Save records the object, or returns the configured error.
func (c *fakeCollection) Save(object data.Object, _ string) error {
	if c.saveErr != nil {
		return c.saveErr
	}
	c.saved = append(c.saved, object)
	return nil
}

// Query does nothing.
func (c *fakeCollection) Query(any, exp.Expression, ...option.Option) error { return nil }

// Load does nothing.
func (c *fakeCollection) Load(exp.Expression, data.Object, ...option.Option) error { return nil }

// Delete does nothing.
func (c *fakeCollection) Delete(data.Object, string) error { return nil }

// HardDelete does nothing.
func (c *fakeCollection) HardDelete(exp.Expression) error { return nil }

// Iterator returns no iterator.
func (c *fakeCollection) Iterator(exp.Expression, ...option.Option) (data.Iterator, error) {
	return nil, nil
}

/******************************************
 * Block User Agent Options
 ******************************************/

// TestBlockUserAgents asserts that BlockUserAgents matches the provided User-Agents and no others.
func TestBlockUserAgents(t *testing.T) {

	dome := New(RemoteAddr, BlockUserAgents("EvilBot", "BadCrawler"))
	t.Cleanup(dome.Close)

	require.NotNil(t, dome.blockedUserAgents)
	require.True(t, dome.blockedUserAgents.Contains([]byte("evilbot")))
	require.True(t, dome.blockedUserAgents.Contains([]byte("badcrawler")))
	require.False(t, dome.blockedUserAgents.Contains([]byte("friendlybrowser")))
}

// TestBlockUserAgents_AnyLetterCase asserts that a User-Agent is refused however the list entry
// or the request spells its letter case.
func TestBlockUserAgents_AnyLetterCase(t *testing.T) {

	dome := New(RemoteAddr, BlockUserAgents("EvilBot", "evilbot", "EVILBOT"))
	t.Cleanup(dome.Close)

	// facebookexternalhit is the real case: its list entry was once spelled FacebookExternalHit
	for _, userAgent := range []string{"EvilBot/1.0", "evilbot/1.0", "Mozilla/5.0 (compatible; eViLbOt)"} {
		request := newTestRequest("GET", "/welcome", userAgent, "1.2.3.4:5678")
		require.NotNil(t, dome.VerifyRequest(request), userAgent)
	}

	require.Nil(t, dome.VerifyRequest(newTestRequest("GET", "/welcome", "GoodBrowser", "1.2.3.4:5678")))
}

// TestBlockKnownAIBots asserts that BlockKnownAIBots matches known AI crawlers.
func TestBlockKnownAIBots(t *testing.T) {

	dome := New(RemoteAddr, BlockKnownAIBots())
	t.Cleanup(dome.Close)

	require.NotNil(t, dome.blockedUserAgents)
	require.True(t, dome.blockedUserAgents.Contains([]byte("claudebot")))
	require.True(t, dome.blockedUserAgents.Contains([]byte("gptbot")))
}

// TestBlockKnownBadBots asserts that BlockKnownBadBots matches both AI crawlers and the wider bad-bot list.
func TestBlockKnownBadBots(t *testing.T) {

	dome := New(RemoteAddr, BlockKnownBadBots())
	t.Cleanup(dome.Close)

	require.NotNil(t, dome.blockedUserAgents)

	// AllKnownBadBots includes the AI bots...
	require.True(t, dome.blockedUserAgents.Contains([]byte("claudebot")))

	// ...as well as the wider bad-bot list.
	require.True(t, dome.blockedUserAgents.Contains([]byte("404checker")))
}

/******************************************
 * Block Path Options
 ******************************************/

// TestBlockPaths asserts that BlockPaths matches the provided paths and no others.
func TestBlockPaths(t *testing.T) {

	dome := New(RemoteAddr, BlockPaths("/secret", "/admin"))
	t.Cleanup(dome.Close)

	require.NotNil(t, dome.blockedPaths)
	require.True(t, dome.blockedPaths.Contains([]byte("/secret")))
	require.True(t, dome.blockedPaths.Contains([]byte("/admin")))
	require.False(t, dome.blockedPaths.Contains([]byte("/welcome")))
}

// TestSoftBlockPaths asserts that SoftBlockPaths matches the provided paths and no others.
func TestSoftBlockPaths(t *testing.T) {

	dome := New(RemoteAddr, SoftBlockPaths("/maybe", "/suspicious"))
	t.Cleanup(dome.Close)

	require.NotNil(t, dome.softBlockedPaths)
	require.True(t, dome.softBlockedPaths.Contains([]byte("/maybe")))
	require.True(t, dome.softBlockedPaths.Contains([]byte("/suspicious")))
	require.False(t, dome.softBlockedPaths.Contains([]byte("/welcome")))
}

// TestSoftBlockFullPaths asserts that a full path matches only the whole request path, with or
// without a trailing slash.
func TestSoftBlockFullPaths(t *testing.T) {

	dome := New(RemoteAddr, SoftBlockPaths(), SoftBlockFullPaths("/maybe", "/suspicious/"))
	t.Cleanup(dome.Close)

	require.True(t, dome.isSoftBlockedPath("/maybe"))
	require.True(t, dome.isSoftBlockedPath("/maybe/"))
	require.True(t, dome.isSoftBlockedPath("/suspicious"))
	require.True(t, dome.isSoftBlockedPath("/suspicious/"))
	require.False(t, dome.isSoftBlockedPath("/maybe-not"))
	require.False(t, dome.isSoftBlockedPath("/maybe/not"))
	require.False(t, dome.isSoftBlockedPath("/x/maybe"))
	require.False(t, dome.isSoftBlockedPath("/"))
}

// TestSoftBlockFullPaths_Empty asserts that an empty list soft blocks nothing.
func TestSoftBlockFullPaths_Empty(t *testing.T) {

	dome := New(RemoteAddr, SoftBlockPaths(), SoftBlockFullPaths())
	t.Cleanup(dome.Close)

	require.False(t, dome.isSoftBlockedPath("/blog"))
	require.False(t, dome.isSoftBlockedPath("/"))
}

/******************************************
 * Block Query Parameter Options
 ******************************************/

// TestBlockQueryParams asserts that BlockQueryParams stores the provided names.
func TestBlockQueryParams(t *testing.T) {

	dome := New(RemoteAddr, BlockQueryParams("rest_route", "debug"))
	t.Cleanup(dome.Close)

	require.Equal(t, []string{"rest_route", "debug"}, dome.blockedQueryParams)
}

// TestBlockQueryParams_Empty asserts that BlockQueryParams with no names turns the check off.
func TestBlockQueryParams_Empty(t *testing.T) {

	dome := New(RemoteAddr, BlockQueryParams())
	t.Cleanup(dome.Close)

	// Passing no names disables the check without disturbing the other matchers.
	require.Empty(t, dome.blockedQueryParams)
	require.Nil(t, dome.VerifyRequest(newTestRequest("GET", "/?rest_route=/batch/v1", "GoodBrowser", "1.2.3.4:5678")))
}

/******************************************
 * Block Request Header Options
 ******************************************/

// TestBlockRequestHeaders asserts that BlockRequestHeaders stores the provided names in canonical form.
func TestBlockRequestHeaders(t *testing.T) {

	dome := New(RemoteAddr, BlockRequestHeaders("next-action", "X-FORWARED"))
	t.Cleanup(dome.Close)

	// Names are stored in canonical form, which is how net/http keys an inbound request's headers
	require.Equal(t, []string{"Next-Action", "X-Forwared"}, dome.blockedRequestHeaders)
}

// TestBlockRequestHeaders_Empty asserts that BlockRequestHeaders with no names turns the check off.
func TestBlockRequestHeaders_Empty(t *testing.T) {

	dome := New(RemoteAddr, BlockRequestHeaders())
	t.Cleanup(dome.Close)

	// Passing no names disables the check without disturbing the other matchers
	request := newTestRequest("POST", "/", "GoodBrowser", "1.2.3.4:5678")
	request.Header.Set("Next-Action", "x")

	require.Empty(t, dome.blockedRequestHeaders)
	require.Nil(t, dome.VerifyRequest(request))
}

/******************************************
 * Status Code Options
 ******************************************/

// TestLogStatusCodes asserts that LogStatusCodes stores the provided status codes.
func TestLogStatusCodes(t *testing.T) {

	dome := New(RemoteAddr, LogStatusCodes(404, 410))
	t.Cleanup(dome.Close)

	require.Equal(t, []int{404, 410}, dome.logStatusCodes)
}

// TestBlockStatusCodes asserts that BlockStatusCodes stores the provided status codes.
func TestBlockStatusCodes(t *testing.T) {

	dome := New(RemoteAddr, BlockStatusCodes(403, 429))
	t.Cleanup(dome.Close)

	require.Equal(t, []int{403, 429}, dome.blockStatusCodes)
}

/******************************************
 * Log Database Option
 ******************************************/

// TestLogDatabase asserts that LogDatabase stores the provided collection.
func TestLogDatabase(t *testing.T) {

	collection := &fakeCollection{}
	dome := New(RemoteAddr, LogDatabase(collection))
	t.Cleanup(dome.Close)

	require.NotNil(t, dome.logDatabase)
	require.Same(t, collection, dome.logDatabase)
}

/******************************************
 * Block Cache Option
 ******************************************/

// TestBlockCache_ChangesCapacity asserts that BlockCache rebuilds the cache at the new capacity.
func TestBlockCache_ChangesCapacity(t *testing.T) {

	dome := New(RemoteAddr) // default capacity is 1024
	t.Cleanup(dome.Close)
	require.Equal(t, 1024, dome.blockedIPs.Capacity())

	dome.With(BlockCache(2048))
	require.Equal(t, 2048, dome.blockedIPs.Capacity())
}

// TestBlockCache_SameCapacityIsNoOp asserts that BlockCache keeps the cache when the capacity is unchanged.
func TestBlockCache_SameCapacityIsNoOp(t *testing.T) {

	dome := New(RemoteAddr) // default capacity is 1024
	t.Cleanup(dome.Close)

	// Requesting the same capacity should leave the cache untouched (no rebuild).
	dome.With(BlockCache(1024))
	require.Equal(t, 1024, dome.blockedIPs.Capacity())
}

/******************************************
 * With
 ******************************************/

// TestWith_AppliesMultipleOptions asserts that With applies every option it is given.
func TestWith_AppliesMultipleOptions(t *testing.T) {

	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	dome.With(
		BlockUserAgents("Zzz"),
		BlockPaths("/zzz"),
		LogStatusCodes(418),
	)

	require.True(t, dome.blockedUserAgents.Contains([]byte("zzz")))
	require.True(t, dome.blockedPaths.Contains([]byte("/zzz")))
	require.Equal(t, []int{418}, dome.logStatusCodes)
}

// TestWith_NoOptions asserts that With leaves the defaults alone when it is given no options.
func TestWith_NoOptions(t *testing.T) {

	dome := New(RemoteAddr)
	t.Cleanup(dome.Close)

	// Applying zero options should not panic or alter the defaults.
	dome.With()
	require.Equal(t, 1024, dome.blockedIPs.Capacity())
}

/******************************************
 * Test Helpers
 ******************************************/

// newTestRequest builds an *http.Request with the provided method, path,
// user-agent, and remote address for use in option/dome tests.
func newTestRequest(method string, path string, userAgent string, remoteAddr string) *http.Request {

	requestURL, _ := url.Parse("http://example.com" + path)

	return &http.Request{
		Method:     method,
		Host:       "example.com",
		URL:        requestURL,
		RemoteAddr: remoteAddr,
		Header: http.Header{
			"User-Agent": []string{userAgent},
		},
	}
}
