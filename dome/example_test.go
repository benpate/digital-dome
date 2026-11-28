package dome_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/benpate/derp"
	"github.com/benpate/digital-dome/dome"
)

// Example shows the two calls a router adapter makes: VerifyRequest before the handler runs,
// and HandleError with whatever error the handler returns.
func Example() {

	// Build one Dome for the whole process
	d := dome.New(dome.RemoteAddr)
	defer d.Close()

	// An ordinary request is allowed through
	request := newRequest("/welcome", "Mozilla/5.0")
	fmt.Println("allowed:", d.VerifyRequest(request) == nil)

	// The handler's error goes back to the Dome, and the Dome's answer goes to the client
	err := d.HandleError(request, derp.NotFound("example", "Page not found"))
	fmt.Println("status:", derp.ErrorCode(err))

	// Output:
	// allowed: true
	// status: 404
}

// ExampleDome_VerifyRequest shows the requests that the default lists refuse.
func ExampleDome_VerifyRequest() {

	d := dome.New(dome.RemoteAddr)
	defer d.Close()

	// Each request is refused for a different reason
	requests := []*http.Request{
		newRequest("/welcome", "Mozilla/5.0"),
		newRequest("/welcome", ""),
		newRequest("/welcome", "GPTBot/1.2"),
		newRequest("/wp-admin/setup.php", "Mozilla/5.0"),
		newRequest("/?rest_route=/batch/v1", "Mozilla/5.0"),
	}

	for _, request := range requests {
		fmt.Println(derp.Message(d.VerifyRequest(request)))
	}

	// Output:
	//
	// User Agent must not be empty
	// User Agent is blocked
	// Path is blocked
	// Query parameter is blocked
}

// ExampleDome_HandleError shows a client that causes six blockable errors being refused.
func ExampleDome_HandleError() {

	d := dome.New(dome.RemoteAddr)
	defer d.Close()

	request := newRequest("/private", "Mozilla/5.0")

	// Five errors are forgiven
	for range 5 {
		_ = d.HandleError(request, derp.Forbidden("example", "Not yours"))
	}

	fmt.Println("after five:", d.VerifyRequest(request) == nil)

	// The sixth blocks every request from that IP address
	_ = d.HandleError(request, derp.Forbidden("example", "Not yours"))
	fmt.Println("after six:", d.VerifyRequest(request) == nil)

	// Output:
	// after five: true
	// after six: false
}

// ExampleDome_Block shows an application counting an abuse event that never surfaces as an error.
func ExampleDome_Block() {

	d := dome.New(dome.RemoteAddr)
	defer d.Close()

	request := newRequest("/signin", "Mozilla/5.0")

	// A failed sign-in renders its own page, so the application reports it directly
	for range 6 {
		d.Block(request)
	}

	fmt.Println("allowed:", d.VerifyRequest(request) == nil)

	// Output:
	// allowed: false
}

// ExampleSoftBlockPaths shows that a soft-blocked path counts against a client only when the
// application answers 404.
func ExampleSoftBlockPaths() {

	d := dome.New(dome.RemoteAddr, dome.SoftBlockPaths("/backup"))
	defer d.Close()

	request := newRequest("/backup", "Mozilla/5.0")

	// The request itself is allowed through
	fmt.Println("allowed:", d.VerifyRequest(request) == nil)

	// A 404 comes back as a 403, and counts against the client
	err := d.HandleError(request, derp.NotFound("example", "No such page"))
	fmt.Println("not found becomes:", derp.ErrorCode(err))

	// Any other error comes back unchanged
	err = d.HandleError(request, derp.Unauthorized("example", "Sign in first"))
	fmt.Println("unauthorized stays:", derp.ErrorCode(err))

	// Output:
	// allowed: true
	// not found becomes: 403
	// unauthorized stays: 401
}

// ExampleBlockUserAgents shows a Dome that refuses a custom list of User-Agents.
func ExampleBlockUserAgents() {

	d := dome.New(dome.RemoteAddr, dome.BlockUserAgents("EvilBot"))
	defer d.Close()

	// The list matches anywhere inside the User-Agent
	fmt.Println(d.VerifyRequest(newRequest("/", "Mozilla/5.0 (compatible; EvilBot/2.0)")) == nil)
	fmt.Println(d.VerifyRequest(newRequest("/", "Mozilla/5.0")) == nil)

	// Output:
	// false
	// true
}

// ExampleRemoteAddr shows the built-in resolver ignoring a header that a client can forge.
func ExampleRemoteAddr() {

	request := newRequest("/", "Mozilla/5.0")
	request.Header.Set("X-Forwarded-For", "203.0.113.9")

	fmt.Println(dome.RemoteAddr(request))

	// Output:
	// 192.0.2.1
}

// newRequest returns a GET request for the provided path and User-Agent, from a fixed address.
func newRequest(path string, userAgent string) *http.Request {
	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("User-Agent", userAgent)
	return request
}
