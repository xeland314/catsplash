package server

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAccessLogMasksClientIP(t *testing.T) {
	var buf bytes.Buffer
	original := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(original)

	req := httptest.NewRequest(http.MethodGet, "/portal", nil)
	req.RemoteAddr = "192.168.6.10:44450"
	h := (&Server{}).logMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	h.ServeHTTP(httptest.NewRecorder(), req)

	if out := buf.String(); strings.Contains(out, "192.168.6.10") || !strings.Contains(out, maskIP("192.168.6.10")+" GET /portal") {
		t.Errorf("expected a masked client IP, got %q", out)
	}
}
