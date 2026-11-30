package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xeland314/catsplash/config"
	"github.com/xeland314/catsplash/firewall"
	"github.com/xeland314/catsplash/state"
)

type recordingExecutor struct {
	calls int
}

func (e *recordingExecutor) Execute(name string, arg ...string) ([]byte, error) {
	e.calls++
	return nil, nil
}

func newAdminTestServer(t *testing.T) (*Server, *state.DB, *recordingExecutor) {
	t.Helper()
	db, err := state.Open(filepath.Join(t.TempDir(), "admin.db"))
	if err != nil {
		t.Fatalf("state.Open: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	exec := &recordingExecutor{}
	fw := firewall.New("wlan0", "eth0", exec)
	cfg := &config.Config{
		PortalPort:     8080,
		SessionTimeout: 3600,
		IdleTimeout:    600,
		AdminUser:      "admin",
		AdminPass:      "secret",
	}
	return New(cfg, db, fw), db, exec
}

func addAuthenticatedClient(t *testing.T, db *state.DB, mac, ip string) {
	t.Helper()
	if err := db.UpsertClient(mac, ip); err != nil {
		t.Fatalf("UpsertClient: %v", err)
	}
	if err := db.Authenticate(mac, ip); err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
}

func adminRequest(t *testing.T, method, target string, form url.Values) *http.Request {
	t.Helper()
	var body *strings.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	} else {
		body = strings.NewReader("")
	}
	req := httptest.NewRequest(method, "http://192.168.10.1:8080"+target, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.SetBasicAuth("admin", "secret")
	return req
}

// A state-changing action passed on the query string of a GET must be ignored.
func TestAdminGetIgnoresActions(t *testing.T) {
	s, db, exec := newAdminTestServer(t)
	mac := "aa:bb:cc:dd:ee:01"
	addAuthenticatedClient(t, db, mac, "192.168.10.50")

	h := s.basicAuth(s.handleAdmin)

	req := adminRequest(t, http.MethodGet, "/admin?action=kick&mac="+mac, nil)
	rr := httptest.NewRecorder()
	h(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("GET with action=kick: got status %d want %d", rr.Code, http.StatusOK)
	}
	if exec.calls != 0 {
		t.Errorf("GET must not touch the firewall, got %d exec calls", exec.calls)
	}
	c, err := db.GetClient(mac)
	if err != nil || c == nil {
		t.Fatalf("GetClient: %v (client=%v)", err, c)
	}
	if c.State != state.StateAuthenticated {
		t.Errorf("client state changed by GET: got %q want %q", c.State, state.StateAuthenticated)
	}
	if rr.Header().Get("X-Frame-Options") != "DENY" {
		t.Errorf("missing X-Frame-Options: DENY, got %q", rr.Header().Get("X-Frame-Options"))
	}
	if rr.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("missing Cache-Control: no-store, got %q", rr.Header().Get("Cache-Control"))
	}
}

// A POST whose Origin does not match the request host must be rejected.
func TestAdminPostCrossOriginForbidden(t *testing.T) {
	s, db, _ := newAdminTestServer(t)
	mac := "aa:bb:cc:dd:ee:02"
	addAuthenticatedClient(t, db, mac, "192.168.10.51")

	h := s.basicAuth(s.handleAdmin)

	req := adminRequest(t, http.MethodPost, "/admin", url.Values{
		"action": {"limit"},
		"mac":    {mac},
		"mb":     {"5"},
	})
	req.Header.Set("Origin", "http://evil.example")
	rr := httptest.NewRecorder()
	h(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST: got status %d want %d", rr.Code, http.StatusForbidden)
	}
	c, _ := db.GetClient(mac)
	if c == nil || c.MaxBytes != 0 {
		t.Errorf("cross-origin POST must not apply action, MaxBytes=%v", c)
	}
}

// A POST with no Origin and no Referer must be rejected.
func TestAdminPostMissingOriginForbidden(t *testing.T) {
	s, db, _ := newAdminTestServer(t)
	mac := "aa:bb:cc:dd:ee:03"
	addAuthenticatedClient(t, db, mac, "192.168.10.52")

	h := s.basicAuth(s.handleAdmin)

	req := adminRequest(t, http.MethodPost, "/admin", url.Values{
		"action": {"limit"},
		"mac":    {mac},
		"mb":     {"5"},
	})
	rr := httptest.NewRecorder()
	h(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Fatalf("POST without Origin/Referer: got status %d want %d", rr.Code, http.StatusForbidden)
	}
}

// A same-origin POST applies the action and redirects back to /admin.
func TestAdminPostSameOriginApplies(t *testing.T) {
	s, db, _ := newAdminTestServer(t)
	mac := "aa:bb:cc:dd:ee:04"
	addAuthenticatedClient(t, db, mac, "192.168.10.53")

	h := s.basicAuth(s.handleAdmin)

	req := adminRequest(t, http.MethodPost, "/admin", url.Values{
		"action": {"limit"},
		"mac":    {mac},
		"mb":     {"5"},
	})
	req.Header.Set("Origin", "http://192.168.10.1:8080")
	rr := httptest.NewRecorder()
	h(rr, req)

	if rr.Code != http.StatusFound {
		t.Fatalf("same-origin POST: got status %d want %d", rr.Code, http.StatusFound)
	}
	if loc := rr.Header().Get("Location"); loc != "/admin" {
		t.Errorf("redirect Location: got %q want /admin", loc)
	}
	c, err := db.GetClient(mac)
	if err != nil || c == nil {
		t.Fatalf("GetClient: %v", err)
	}
	if want := int64(5 * 1024 * 1024); c.MaxBytes != want {
		t.Errorf("MaxBytes: got %d want %d", c.MaxBytes, want)
	}
}

// When Origin is absent, a matching Referer host is accepted.
func TestAdminPostRefererFallback(t *testing.T) {
	s, db, _ := newAdminTestServer(t)
	mac := "aa:bb:cc:dd:ee:05"
	addAuthenticatedClient(t, db, mac, "192.168.10.54")

	h := s.basicAuth(s.handleAdmin)

	req := adminRequest(t, http.MethodPost, "/admin", url.Values{
		"action": {"limit"},
		"mac":    {mac},
		"mb":     {"7"},
	})
	req.Header.Set("Referer", "http://192.168.10.1:8080/admin")
	rr := httptest.NewRecorder()
	h(rr, req)

	if rr.Code != http.StatusFound {
		t.Fatalf("POST with matching Referer: got status %d want %d", rr.Code, http.StatusFound)
	}
}
