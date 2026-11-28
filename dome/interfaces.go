package dome

import "net/http"

// ClientIPResolver returns the "real" client IP address for an HTTP request, which is the
// address Dome counts errors against and blocks.
type ClientIPResolver func(*http.Request) string
