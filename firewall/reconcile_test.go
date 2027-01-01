package firewall_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/xeland314/catsplash/firewall"
	"github.com/xeland314/catsplash/internal/fwtest"
)

const (
	mac1, ip1 = "00:11:22:33:44:01", "10.0.0.5"
	mac2, ip2 = "00:11:22:33:44:02", "10.0.0.6"
)

func start(t *testing.T) (*firewall.Firewall, *fwtest.Iptables) {
	t.Helper()
	k := &fwtest.Iptables{}
	fw := firewall.New("wlan0", "eth0", k)
	if err := fw.Init(); err != nil {
		t.Fatal(err)
	}
	return fw, k
}

func allow(t *testing.T, fw *firewall.Firewall, mac, ip string) {
	t.Helper()
	if err := fw.AllowClient(mac, ip); err != nil {
		t.Fatal(err)
	}
}

// failUploadDelete makes the deletion of client upload rules fail.
func failUploadDelete(cmd string) error {
	if strings.HasPrefix(cmd, "-D") && strings.Contains(cmd, "--mac-source") {
		return fwtest.ErrLocked
	}
	return nil
}

func clients(c ...firewall.ClientRule) func() ([]firewall.ClientRule, error) {
	return func() ([]firewall.ClientRule, error) { return c, nil }
}

func TestBlockClientReportsFailedDelete(t *testing.T) {
	fw, k := start(t)
	allow(t, fw, mac1, ip1)

	k.Before = failUploadDelete
	err := fw.BlockClient(mac1, ip1)
	if !errors.Is(err, fwtest.ErrLocked) {
		t.Errorf("expected the iptables error, got %v", err)
	}
	if err != nil && (strings.Contains(err.Error(), mac1) || strings.Contains(err.Error(), ip1)) {
		t.Errorf("error contains personal data: %v", err)
	}

	k.Before = nil
	for range 2 { // the second time the rule no longer exists
		if err := fw.BlockClient(mac1, ip1); err != nil {
			t.Errorf("BlockClient: %v", err)
		}
	}
	if k.CanLeave("wlan0", mac1, ip1) {
		t.Error("blocked client can still leave the network")
	}
}

func TestAllowClientNeverDuplicatesRule(t *testing.T) {
	fw, k := start(t)
	allow(t, fw, mac1, ip1)
	k.Before = failUploadDelete
	if err := fw.AllowClient(mac1, ip1); err == nil {
		t.Error("expected an error")
	}
	k.Before = nil
	if err := fw.BlockClient(mac1, ip1); err != nil {
		t.Fatal(err)
	}
	if k.CanLeave("wlan0", mac1, ip1) {
		t.Error("a second copy of the rule survived the block")
	}
}

func TestReconcile(t *testing.T) {
	fw, k := start(t)
	allow(t, fw, mac1, ip1)
	allow(t, fw, mac2, ip2)

	// MACs are compared without regard to case.
	n, err := fw.Reconcile(clients(firewall.ClientRule{MAC: strings.ToUpper(mac2), IP: ip2}))
	if err != nil || n != 1 {
		t.Errorf("removed %d rules, err %v", n, err)
	}
	if k.CanLeave("wlan0", mac1, ip1) {
		t.Error("stale client can still leave the network")
	}
	if !k.CanLeave("wlan0", mac2, ip2) {
		t.Error("valid client lost its access")
	}
}

func TestReconcileReusedIP(t *testing.T) {
	fw, k := start(t)
	allow(t, fw, mac1, ip1)
	allow(t, fw, mac2, ip1)
	if _, err := fw.Reconcile(clients(firewall.ClientRule{MAC: mac2, IP: ip1})); err != nil {
		t.Fatal(err)
	}
	if k.CanLeave("wlan0", mac1, ip1) || !k.CanLeave("wlan0", mac2, ip1) {
		t.Error("only the current owner of the IP must keep its access")
	}
	if !slices.Contains(k.Rules(), "-o wlan0 -d "+ip1+" -j ACCEPT") {
		t.Error("the current owner of the IP lost its download rule")
	}
}

func TestReconcileErrors(t *testing.T) {
	fw, k := start(t)
	allow(t, fw, mac1, ip1)

	// Without a reliable client list nobody is cut off.
	dbErr := errors.New("database is locked")
	if _, err := fw.Reconcile(func() ([]firewall.ClientRule, error) { return nil, dbErr }); !errors.Is(err, dbErr) {
		t.Errorf("expected the database error, got %v", err)
	}
	if !k.CanLeave("wlan0", mac1, ip1) {
		t.Error("client cut off after a database error")
	}

	// A failed deletion is reported and retried in the next pass.
	k.Before = failUploadDelete
	if n, err := fw.Reconcile(clients()); err == nil || n != 0 {
		t.Errorf("expected an error and no rules removed, got %d, %v", n, err)
	}
	k.Before = nil
	if _, err := fw.Reconcile(clients()); err != nil {
		t.Error(err)
	}
	if k.CanLeave("wlan0", mac1, ip1) {
		t.Error("stale client can still leave the network")
	}
}

// After a crash, forwarding and the old rules are still in place.
func TestInitAfterCrash(t *testing.T) {
	fw, k := start(t)
	allow(t, fw, mac1, ip1)

	k.Before = func(cmd string) error {
		if k.CanLeave("wlan0", mac2, ip2) {
			t.Errorf("network open before running %q", cmd)
		}
		return nil
	}
	fw = firewall.New("wlan0", "eth0", k)
	if err := fw.Init(); err != nil {
		t.Fatal(err)
	}
	if k.CanLeave("wlan0", mac1, ip1) {
		t.Error("rule from before the crash is still reachable")
	}

	k.Before = nil
	fw.Teardown()
	if slices.Contains(k.Rules(), "-i wlan0 -j DROP") {
		t.Error("Teardown left a DROP rule behind")
	}
}

func TestHasAccess(t *testing.T) {
	fw, k := start(t)
	check := func(when string, want bool) {
		t.Helper()
		if got, err := fw.HasAccess(strings.ToUpper(mac1), ip1); err != nil || got != want {
			t.Errorf("%s: got %v, %v", when, got, err)
		}
	}
	check("no rule", false)
	allow(t, fw, mac1, ip1)
	check("after AllowClient", true)

	// A restart after a crash leaves the rule below the new DROP.
	fw = firewall.New("wlan0", "eth0", k)
	if err := fw.Init(); err != nil {
		t.Fatal(err)
	}
	check("rule below DROP", false)
}
