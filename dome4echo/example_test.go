package dome4echo_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/benpate/digital-dome/dome"
	"github.com/benpate/digital-dome/dome4echo"
	"github.com/labstack/echo/v4"
)

// Example shows a Dome guarding every route of an Echo server.
func Example() {

	// Build one Dome, and install it ahead of the router
	d := dome.New(dome.RemoteAddr)
	defer d.Close()

	e := echo.New()
	e.Pre(dome4echo.New(d))

	e.GET("/welcome", func(ctx echo.Context) error {
		return ctx.String(http.StatusOK, "Hello")
	})

	// A browser reaches the handler
	fmt.Println(get(e, "/welcome", "Mozilla/5.0"))

	// An AI crawler is refused before the handler runs
	fmt.Println(get(e, "/welcome", "GPTBot/1.2"))

	// So is a probe for a path that no Go application serves
	fmt.Println(get(e, "/wp-login.php", "Mozilla/5.0"))

	// Output:
	// 200
	// 403 User Agent is blocked
	// 403 Path is blocked
}

// get sends one GET request to the server, and returns its status code and the reason it was
// blocked, if any.
func get(e *echo.Echo, path string, userAgent string) string {

	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("User-Agent", userAgent)

	recorder := httptest.NewRecorder()
	e.ServeHTTP(recorder, request)

	if reason := recorder.Header().Get("X-Dome-Blocked"); reason != "" {
		return fmt.Sprintf("%d %s", recorder.Code, reason)
	}

	return fmt.Sprint(recorder.Code)
}
