package firewall

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// fakeTC simulates the tc behavior that the limits depend on: a class in use cannot
// be deleted, and deleting filters by priority removes all that share it.
type fakeTC struct {
	htb     bool
	ingress bool
	classes map[string]string // class ID -> rate
	filters []tcFilter
}

type tcFilter struct{ parent, prio, direction, ip, class, police string }

func (k *fakeTC) Execute(name string, arg ...string) ([]byte, error) {
	if name != "tc" {
		return nil, nil
	}
	failed := errors.New("exit status 2")
	opt := func(key string) string {
		for i, a := range arg[:len(arg)-1] {
			if a == key {
				return arg[i+1]
			}
		}
		return ""
	}
	switch arg[0] + " " + arg[1] {
	case "qdisc show":
		if k.htb {
			return []byte("qdisc htb 1: root refcnt 2 r2q 10 default 0x30000\n"), nil
		}
	case "qdisc del":
		parent := map[string]string{"root": "1:", "ingress": "ffff:"}[arg[len(arg)-1]]
		if parent == "1:" {
			k.htb, k.classes = false, nil
		} else {
			k.ingress = false
		}
		k.filters = slices.DeleteFunc(k.filters, func(f tcFilter) bool { return f.parent == parent })
	case "qdisc add":
		if arg[len(arg)-1] == "ingress" {
			if k.ingress {
				return nil, failed
			}
			k.ingress = true
			return nil, nil
		}
		if k.htb {
			return nil, failed
		}
		k.htb, k.classes = true, map[string]string{}
	case "class add":
		id := opt("classid")
		if _, exists := k.classes[id]; exists || !k.htb {
			return nil, failed
		}
		k.classes[id] = opt("rate")
	case "class del":
		id := opt("classid")
		for _, f := range k.filters {
			if f.class == id {
				return nil, failed
			}
		}
		delete(k.classes, id)
	case "filter add":
		direction := "dst"
		if opt("src") != "" {
			direction = "src"
		}
		f := tcFilter{opt("parent"), opt("prio"), direction, opt(direction), opt("flowid"), opt("rate")}
		if (f.parent == "1:" && !k.htb) || (f.parent == "ffff:" && !k.ingress) {
			return nil, failed
		}
		k.filters = append(k.filters, f)
	case "filter del":
		k.filters = slices.DeleteFunc(k.filters, func(f tcFilter) bool {
			return f.parent == opt("parent") && f.prio == opt("prio")
		})
	}
	return nil, nil
}

// limits returns the download and upload rates that apply to an IP. Downloads leave
// through the interface (1:) and uploads enter through it (ffff:), so a filter in the
// other direction has no effect.
func (k *fakeTC) limits(ip string) string {
	rate := map[string]string{"src": "-", "dst": "-"}
	for _, f := range k.filters {
		if f.ip == ip && f.parent == "1:" && f.direction == "dst" {
			rate["dst"] = k.classes[f.class]
		}
		if f.ip == ip && f.parent == "ffff:" && f.direction == "src" {
			rate["src"] = f.police
		}
	}
	return rate["dst"] + " " + rate["src"]
}

func limitedFirewall(t *testing.T) (*Firewall, *fakeTC) {
	t.Helper()
	k := &fakeTC{}
	fw := New("wlan0", "eth0", k)
	fw.DownloadSpeed, fw.UploadSpeed = "4mbit", "2mbit"
	if err := fw.Init(); err != nil {
		t.Fatal(err)
	}
	return fw, k
}

func testMAC(i int) string { return fmt.Sprintf("00:11:22:33:44:%02x", i) }

func TestLimitsAreIndependent(t *testing.T) {
	fw, k := limitedFirewall(t)
	var ips []string
	for i := 1; i < 255; i++ {
		ips = append(ips, fmt.Sprintf("10.0.0.%d", i))
	}
	ips = append(ips, "10.0.1.50") // same last number as another client
	for i, ip := range ips {
		if err := fw.AllowClient(testMAC(i), ip); err != nil {
			t.Fatalf("%s: %v", ip, err)
		}
	}
	for _, ip := range ips {
		if got := k.limits(ip); got != "4mbit 2mbit" {
			t.Errorf("%s: limits are %q", ip, got)
		}
	}

	if err := fw.BlockClient(testMAC(0), ips[0]); err != nil {
		t.Fatal(err)
	}
	if got := k.limits(ips[0]); got != "- -" {
		t.Errorf("blocked client still has limits: %q", got)
	}
	for _, ip := range ips[1:] {
		if got := k.limits(ip); got != "4mbit 2mbit" {
			t.Errorf("%s lost its limits when another client left: %q", ip, got)
		}
	}
}

// catsctl uses its own Firewall, without calling Init.
func TestCatsctlKeepsOtherLimits(t *testing.T) {
	fw, k := limitedFirewall(t)
	for i, ip := range []string{"10.0.0.10", "10.0.0.11"} {
		if err := fw.AllowClient(testMAC(i), ip); err != nil {
			t.Fatal(err)
		}
	}
	ctl := New("wlan0", "eth0", k)
	ctl.DownloadSpeed, ctl.UploadSpeed = fw.DownloadSpeed, fw.UploadSpeed
	if err := ctl.BlockClient(testMAC(0), "10.0.0.10"); err != nil {
		t.Fatal(err)
	}
	if err := ctl.AllowClientWithSpeed(testMAC(0), "10.0.0.10", "8mbit", "1mbit"); err != nil {
		t.Fatal(err)
	}
	if got := k.limits("10.0.0.10"); got != "8mbit 1mbit" {
		t.Errorf("new limits not applied: %q", got)
	}
	if err := ctl.AllowClientWithSpeed(testMAC(0), "10.0.0.10", "0", "0"); err != nil {
		t.Fatal(err)
	}
	if got := k.limits("10.0.0.10"); got != "- -" {
		t.Errorf("limits not removed: %q", got)
	}
	if got := k.limits("10.0.0.11"); got != "4mbit 2mbit" {
		t.Errorf("changing one client altered another: %q", got)
	}
}

func TestInitRemovesOldLimits(t *testing.T) {
	fw, k := limitedFirewall(t)
	if err := fw.AllowClient(testMAC(0), "10.0.0.10"); err != nil {
		t.Fatal(err)
	}
	if err := New("wlan0", "eth0", k).Init(); err != nil {
		t.Fatal(err)
	}
	if got := k.limits("10.0.0.10"); got != "- -" {
		t.Errorf("limits from before the restart remain: %q", got)
	}
}

func TestQoSRejectsInvalidIP(t *testing.T) {
	fw, _ := limitedFirewall(t)
	for _, ip := range []string{"", "10.0.0", "::1", "10.0.0.0"} {
		if err := fw.applyClientQos("", ip, "", ""); err == nil || (ip != "" && strings.Contains(err.Error(), ip)) {
			t.Errorf("%q: unexpected error %v", ip, err)
		}
	}
}
