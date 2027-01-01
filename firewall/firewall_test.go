package firewall

import (
	"slices"
	"strings"
	"testing"
)

// MockExecutor records commands without running them, but applies the same
// whitelist as RealExecutor so a command missing from it is not hidden.
type MockExecutor struct {
	Commands []string
	Rejected []string
	// Forwarding is the value reported for net.ipv4.ip_forward.
	Forwarding string
}

func (m *MockExecutor) Execute(name string, arg ...string) ([]byte, error) {
	cmd := name + " " + strings.Join(arg, " ")
	if err := checkCommand(name); err != nil {
		m.Rejected = append(m.Rejected, cmd)
		return nil, err
	}
	m.Commands = append(m.Commands, cmd)
	if cmd == "sysctl -n net.ipv4.ip_forward" {
		return []byte(m.Forwarding + "\n"), nil
	}
	return []byte(""), nil
}

func TestFirewallInit(t *testing.T) {
	mock := &MockExecutor{}
	fw := New("wlan0", "eth0", mock)

	if err := fw.Init(); err != nil {
		t.Fatalf("Init failed: %v", err)
	}

	expectedCmds := []string{
		"iptables -t nat -N CATS_PREROUTING",
		"iptables -t nat -D PREROUTING -i wlan0 -p tcp --dport 80 -j CATS_PREROUTING",
		"iptables -t nat -A PREROUTING -i wlan0 -p tcp --dport 80 -j CATS_PREROUTING",
		"iptables -I FORWARD 1 -i wlan0 -j DROP",
	}

	for _, expected := range expectedCmds {
		found := slices.Contains(mock.Commands, expected)
		if !found {
			t.Errorf("expected command not found: %s", expected)
		}
	}
}

func TestFirewallAllowBlock(t *testing.T) {
	mock := &MockExecutor{}
	fw := New("wlan0", "eth0", mock)

	mac := "00:11:22:33:44:55"
	ip := "192.168.1.50"

	_ = fw.AllowClient(mac, ip)
	_ = fw.BlockClient(mac, ip)

	expectedCmds := []string{
		// Idempotency cleanup (upload, download, nat)
		"iptables -D FORWARD -i wlan0 -s 192.168.1.50 -m mac --mac-source 00:11:22:33:44:55 -j ACCEPT",
		"iptables -D FORWARD -o wlan0 -d 192.168.1.50 -j ACCEPT",
		"iptables -t nat -D CATS_PREROUTING -s 192.168.1.50 -m mac --mac-source 00:11:22:33:44:55 -j RETURN",
		// Add rules (upload, download, nat)
		"iptables -I FORWARD 1 -i wlan0 -s 192.168.1.50 -m mac --mac-source 00:11:22:33:44:55 -j ACCEPT",
		"iptables -I FORWARD 1 -o wlan0 -d 192.168.1.50 -j ACCEPT",
		"iptables -t nat -I CATS_PREROUTING 1 -s 192.168.1.50 -m mac --mac-source 00:11:22:33:44:55 -j RETURN",
		// Block client (upload, download, nat)
		"iptables -D FORWARD -i wlan0 -s 192.168.1.50 -m mac --mac-source 00:11:22:33:44:55 -j ACCEPT",
		"iptables -D FORWARD -o wlan0 -d 192.168.1.50 -j ACCEPT",
		"iptables -t nat -D CATS_PREROUTING -s 192.168.1.50 -m mac --mac-source 00:11:22:33:44:55 -j RETURN",
		// Bandwidth limits (upload, download)
		"tc filter del dev wlan0 parent ffff: protocol ip prio 307",
		"tc filter del dev wlan0 parent 1: protocol ip prio 307",
		"tc class del dev wlan0 parent 1:1 classid 1:133",
		// Conntrack flush
		"conntrack -D -s 192.168.1.50",
		"conntrack -D -d 192.168.1.50",
	}

	if len(mock.Commands) != len(expectedCmds) {
		t.Errorf("expected %d commands, got %d", len(expectedCmds), len(mock.Commands))
	}

	for i, expected := range expectedCmds {
		if i < len(mock.Commands) && mock.Commands[i] != expected {
			t.Errorf("expected command %d to be %s, got %s", i, expected, mock.Commands[i])
		}
	}
}

func TestInitNoDNSDHCPForwardAccept(t *testing.T) {
	mock := &MockExecutor{}
	fw := New("wlan0", "eth0", mock)
	if err := fw.Init(); err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	for _, c := range mock.Commands {
		if strings.Contains(c, "-I FORWARD") && (strings.Contains(c, "--dport 53") || strings.Contains(c, "--dport 67:68")) {
			t.Errorf("unexpected FORWARD insert for DNS/DHCP: %s", c)
		}
	}
	// Stale rules from older versions are cleaned up.
	for _, e := range []string{
		"iptables -D FORWARD -i wlan0 -p udp --dport 53 -j ACCEPT",
		"iptables -D FORWARD -i wlan0 -p tcp --dport 53 -j ACCEPT",
		"iptables -D FORWARD -i wlan0 -p udp --dport 67:68 -j ACCEPT",
		"iptables -D FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
	} {
		if !slices.Contains(mock.Commands, e) {
			t.Errorf("expected legacy cleanup command: %s", e)
		}
	}
}

func TestInitEstablishedRestrictedToIface(t *testing.T) {
	mock := &MockExecutor{}
	fw := New("wlan0", "eth0", mock)
	if err := fw.Init(); err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	want := "iptables -I FORWARD 1 -o wlan0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
	if !slices.Contains(mock.Commands, want) {
		t.Errorf("expected %q in %v", want, mock.Commands)
	}
	for _, c := range mock.Commands {
		if strings.Contains(c, "-I FORWARD") && strings.Contains(c, "ESTABLISHED") && !strings.Contains(c, "-o wlan0") {
			t.Errorf("unrestricted ESTABLISHED insert: %s", c)
		}
	}
}

func TestBlockClientFlushesConntrack(t *testing.T) {
	mock := &MockExecutor{}
	fw := New("wlan0", "eth0", mock)
	if err := fw.BlockClient("00:11:22:33:44:55", "192.168.1.50"); err != nil {
		t.Fatal(err)
	}
	for _, e := range []string{"conntrack -D -s 192.168.1.50", "conntrack -D -d 192.168.1.50"} {
		if !slices.Contains(mock.Commands, e) {
			t.Errorf("expected %q", e)
		}
	}
}

// TestAllCommandsAreWhitelisted runs every firewall operation and checks that
// the production whitelist accepts each command they issue.
func TestAllCommandsAreWhitelisted(t *testing.T) {
	mock := &MockExecutor{}
	fw := New("wlan0", "eth0", mock)
	mac, ip := "00:11:22:33:44:55", "192.168.1.50"

	if err := fw.Init(); err != nil {
		t.Errorf("Init: %v", err)
	}
	if err := fw.SetupRedirect("192.168.1.1", 8080); err != nil {
		t.Errorf("SetupRedirect: %v", err)
	}
	if err := fw.AllowClientWithSpeed(mac, ip, "5mbit", "1mbit"); err != nil {
		t.Errorf("AllowClientWithSpeed: %v", err)
	}
	if _, err := fw.QueryTrafficCounters(); err != nil {
		t.Errorf("QueryTrafficCounters: %v", err)
	}
	if err := fw.BlockClient(mac, ip); err != nil {
		t.Errorf("BlockClient: %v", err)
	}
	fw.Teardown()

	for _, c := range mock.Rejected {
		t.Errorf("command rejected by the whitelist: %s", c)
	}
}

func TestRealExecutorRejectsUnknownCommand(t *testing.T) {
	if _, err := (&RealExecutor{}).Execute("true"); err == nil {
		t.Error("expected a command outside the whitelist to be rejected")
	}
}

func TestInitEnablesForwardingAfterDrop(t *testing.T) {
	mock := &MockExecutor{}
	if err := New("wlan0", "eth0", mock).Init(); err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	drop := slices.Index(mock.Commands, "iptables -I FORWARD 1 -i wlan0 -j DROP")
	forward := slices.Index(mock.Commands, "sysctl -w net.ipv4.ip_forward=1")
	if drop < 0 || forward < drop {
		t.Errorf("forwarding must be enabled after the DROP rule (drop=%d, forward=%d)", drop, forward)
	}
}

func TestTeardownRestoresForwarding(t *testing.T) {
	const disable = "sysctl -w net.ipv4.ip_forward=0"
	const dropRule = "iptables -D FORWARD -i wlan0 -j DROP"

	t.Run("was off", func(t *testing.T) {
		mock := &MockExecutor{Forwarding: "0"}
		fw := New("wlan0", "eth0", mock)
		if err := fw.Init(); err != nil {
			t.Fatal(err)
		}
		mock.Commands = nil
		fw.Teardown()
		off, drop := slices.Index(mock.Commands, disable), slices.Index(mock.Commands, dropRule)
		if off < 0 || off > drop {
			t.Errorf("forwarding must be disabled before removing DROP (off=%d, drop=%d)", off, drop)
		}
	})

	t.Run("was already on", func(t *testing.T) {
		mock := &MockExecutor{Forwarding: "1"}
		fw := New("wlan0", "eth0", mock)
		if err := fw.Init(); err != nil {
			t.Fatal(err)
		}
		fw.Teardown()
		if slices.Contains(mock.Commands, disable) {
			t.Error("forwarding enabled by the host must not be disabled")
		}
	})
}
