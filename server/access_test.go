package server

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xeland314/catsplash/config"
	"github.com/xeland314/catsplash/firewall"
	"github.com/xeland314/catsplash/internal/fwtest"
	"github.com/xeland314/catsplash/state"
)

const accessMAC, accessIP = "00:11:22:33:44:55", "10.0.0.5"

func accessServer(t *testing.T, exec firewall.Executor) (*Server, *firewall.Firewall) {
	t.Helper()
	db, err := state.Open(filepath.Join(t.TempDir(), "access.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	fw := firewall.New("wlan0", "eth0", exec)
	if err := fw.Init(); err != nil {
		t.Fatal(err)
	}
	return New(&config.Config{}, db, fw), fw
}

func (s *Server) stateOf(t *testing.T, mac string) string {
	t.Helper()
	c, err := s.db.GetClient(mac)
	if err != nil || c == nil {
		t.Fatalf("GetClient: %v, %v", c, err)
	}
	return c.State
}

func TestFailedAccessIsNotAuthenticated(t *testing.T) {
	for _, rule := range []string{"--mac-source", "-o wlan0 -d"} { // upload, download
		k := &fwtest.Iptables{}
		srv, _ := accessServer(t, k)
		k.Before = func(cmd string) error {
			if strings.HasPrefix(cmd, "-I") && strings.Contains(cmd, rule) {
				return fwtest.ErrLocked
			}
			return nil
		}
		if msg := srv.authorize(accessMAC, accessIP, "t"); msg == "" {
			t.Errorf("%s: expected an error message", rule)
		}
		if got := srv.stateOf(t, accessMAC); got != state.StatePending {
			t.Errorf("%s: client without access is %s", rule, got)
		}

		k.Before = nil
		if msg := srv.authorize(accessMAC, accessIP, "t"); msg != "" || !k.CanLeave("wlan0", accessMAC, accessIP) {
			t.Errorf("%s: retrying did not give access: %q", rule, msg)
		}
	}
}

// If the rule can be neither completed nor removed, the client keeps its session:
// otherwise it would have access without one.
func TestFailedUndoKeepsSession(t *testing.T) {
	k := &fwtest.Iptables{}
	srv, _ := accessServer(t, k)
	k.Before = func(cmd string) error {
		if strings.Contains(cmd, "-I FORWARD 1 -o") || (strings.HasPrefix(cmd, "-D") && strings.Contains(cmd, "--mac-source") && k.CanLeave("wlan0", accessMAC, accessIP)) {
			return fwtest.ErrLocked
		}
		return nil
	}
	if msg := srv.authorize(accessMAC, accessIP, "t"); msg == "" {
		t.Error("expected an error message")
	}
	if !k.CanLeave("wlan0", accessMAC, accessIP) || srv.stateOf(t, accessMAC) != state.StateAuthenticated {
		t.Error("a client with a rule must have a session")
	}
}

// For example, if restoring the client at startup failed.
func TestAcceptingAgainRestoresAccess(t *testing.T) {
	k := &fwtest.Iptables{}
	srv, fw := accessServer(t, k)
	if msg := srv.authorize(accessMAC, accessIP, "t"); msg != "" {
		t.Fatal(msg)
	}

	// With its rule in place nothing changes, so the byte counters are kept.
	k.Before = func(cmd string) error {
		if !strings.HasPrefix(cmd, "-S") {
			t.Errorf("unexpected change: %s", cmd)
		}
		return nil
	}
	if msg := srv.authorize(accessMAC, accessIP, "t"); msg != "" {
		t.Error(msg)
	}

	k.Before = nil
	if err := fw.Init(); err != nil { // leaves the old rule below DROP
		t.Fatal(err)
	}
	if msg := srv.authorize(accessMAC, accessIP, "t"); msg != "" || !k.CanLeave("wlan0", accessMAC, accessIP) {
		t.Errorf("access not restored: %q", msg)
	}
}

// brokenTC fails to create the class of any client.
type brokenTC struct{ *fwtest.Iptables }

func (b brokenTC) Execute(name string, arg ...string) ([]byte, error) {
	if name == "tc" && arg[0] == "class" && arg[len(arg)-1] == "1mbit" {
		return nil, errors.New("exit status 2")
	}
	return b.Iptables.Execute(name, arg...)
}

func TestQoSFailureKeepsAccess(t *testing.T) {
	k := &fwtest.Iptables{}
	srv, fw := accessServer(t, brokenTC{k})
	fw.DownloadSpeed = "1mbit"
	if msg := srv.authorize(accessMAC, accessIP, "t"); msg != "" {
		t.Errorf("unexpected error: %q", msg)
	}
	if !k.CanLeave("wlan0", accessMAC, accessIP) || srv.stateOf(t, accessMAC) != state.StateAuthenticated {
		t.Error("client must keep its access and its session")
	}
}
