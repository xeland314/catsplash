package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xeland314/catsplash/config"
	"github.com/xeland314/catsplash/firewall"
	"github.com/xeland314/catsplash/internal/fwtest"
	"github.com/xeland314/catsplash/state"
)

// A kick that arrives between the database and firewall steps of an authentication
// must wait, or the client would keep its rule after being kicked.
func TestKickDuringAuth(t *testing.T) {
	const mac, ip = "00:11:22:33:44:55", "10.0.0.5"
	oldARP := openARP
	defer func() { openARP = oldARP }()
	openARP = func() (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(ip + " 0x1 0x2 " + mac + " * wlan0\n")), nil
	}

	db, err := state.Open(filepath.Join(t.TempDir(), "race.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	k := &fwtest.Iptables{}
	fw := firewall.New("wlan0", "eth0", k)
	if err := fw.Init(); err != nil {
		t.Fatal(err)
	}
	srv := New(&config.Config{}, db, fw)

	kicked := make(chan error, 1)
	started := false
	k.Before = func(cmd string) error {
		if started || !strings.HasPrefix(cmd, "-I") {
			return nil
		}
		started = true // the client is in the database, but its rule is not in place yet
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, err := srv.kick(mac)
			kicked <- err
		}()
		select {
		case <-done:
		case <-time.After(200 * time.Millisecond): // waiting for the lock, as expected
		}
		return nil
	}

	req := httptest.NewRequest(http.MethodPost, "/auth", strings.NewReader("nonce=n&consent=true"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "catsplash_nonce", Value: "n"})
	req.RemoteAddr = ip + ":1234"
	rr := httptest.NewRecorder()
	srv.handleAuth(rr, req)
	if rr.Code != http.StatusOK || !started {
		t.Fatalf("authentication failed: %d", rr.Code)
	}
	if err := <-kicked; err != nil {
		t.Fatal(err)
	}

	c, err := db.GetClient(mac)
	if err != nil || c.State != state.StatePending {
		t.Fatalf("client not kicked: %+v, %v", c, err)
	}
	if k.CanLeave("wlan0", mac, ip) {
		t.Error("kicked client can still leave the network")
	}
}
