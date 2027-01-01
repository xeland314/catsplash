package server

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/xeland314/catsplash/config"
	"github.com/xeland314/catsplash/firewall"
	"github.com/xeland314/catsplash/state"
)

// TestCookiesWorkOverHTTP submits the portal and admin forms through a real
// cookie jar over plain HTTP, as a browser does. Adding the cookies by hand
// would hide attributes (such as Secure) that stop clients from sending them.
func TestCookiesWorkOverHTTP(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	srv := New(&config.Config{PortalPort: 8080}, db, firewall.New("wlan0", "eth0", nil))

	mux := http.NewServeMux()
	mux.HandleFunc("/portal", srv.handlePortal)
	mux.HandleFunc("/auth", srv.handleAuth)
	mux.HandleFunc("/admin", srv.handleAdmin)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	jar, _ := cookiejar.New(nil)
	// Use a LAN address as the URL: cookie jars and browsers accept Secure
	// cookies from localhost, which would hide the problem.
	const base = "http://192.168.10.1:8080"
	client := &http.Client{Jar: jar, Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, ts.Listener.Addr().String())
		},
	}}
	defer client.CloseIdleConnections()

	// submit loads page, extracts the hidden token and posts form with it.
	submit := func(t *testing.T, page, action, field string, form url.Values) (int, string) {
		t.Helper()
		resp, err := client.Get(base + page)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		m := regexp.MustCompile(`name="` + field + `" value="([^"]+)"`).FindSubmatch(body)
		if m == nil {
			t.Fatalf("no %s field in %s", field, page)
		}
		form.Set(field, string(m[1]))
		req, _ := http.NewRequest(http.MethodPost, base+action, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", base)
		resp, err = client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(out)
	}

	t.Run("portal", func(t *testing.T) {
		// Without consent the request stops right after the cookie checks.
		_, body := submit(t, "/portal", "/auth", "nonce", url.Values{})
		if !strings.Contains(body, "política de privacidad") {
			t.Errorf("request did not pass the cookie checks: %s", body)
		}
	})

	t.Run("admin", func(t *testing.T) {
		const mac = "00:11:22:33:44:55"
		if err := db.UpsertClient(mac, "192.168.1.50", true); err != nil {
			t.Fatal(err)
		}
		code, body := submit(t, "/admin", "/admin", "csrf_token",
			url.Values{"action": {"limit"}, "mac": {mac}, "mb": {"5"}})
		if code != http.StatusOK {
			t.Errorf("admin action rejected: %d %s", code, body)
		}
	})
}
