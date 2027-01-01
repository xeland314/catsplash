package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/xeland314/catsplash/config"
	"github.com/xeland314/catsplash/firewall"
	"github.com/xeland314/catsplash/internal/fwtest"
	"github.com/xeland314/catsplash/state"
)

func TestAuthWithNewIPRemovesOldRule(t *testing.T) {
	const mac = "00:11:22:33:44:55"
	db, err := state.Open(filepath.Join(t.TempDir(), "catsctl.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	k := &fwtest.Iptables{}
	fw := firewall.New("wlan0", "eth0", k)
	if err := fw.Init(); err != nil {
		t.Fatal(err)
	}

	authClient(db, fw, mac, "10.0.0.5")
	authClient(db, fw, mac, "10.0.0.6")
	if k.CanLeave("wlan0", mac, "10.0.0.5") {
		t.Error("the rule of the previous IP is still active")
	}
	if !k.CanLeave("wlan0", mac, "10.0.0.6") {
		t.Error("the new IP has no access")
	}
	kickClient(db, fw, mac)
	if k.CanLeave("wlan0", mac, "10.0.0.6") {
		t.Error("kicked client can still leave the network")
	}
}

// recorder keeps the tc commands.
type recorder struct {
	fwtest.Iptables
	tc []string
}

func (r *recorder) Execute(name string, arg ...string) ([]byte, error) {
	if name == "tc" {
		r.tc = append(r.tc, strings.Join(arg, " "))
	}
	return r.Iptables.Execute(name, arg...)
}

func TestAuthAppliesDefaultLimits(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "limits.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	r := &recorder{}
	fw := newFirewall(&config.Config{Iface: "wlan0", WanIface: "eth0", DownloadSpeed: "4mbit", UploadSpeed: "2mbit"}, r)
	authClient(db, fw, "00:11:22:33:44:55", "10.0.0.5")
	cmds := strings.Join(r.tc, "\n")
	for _, want := range []string{"htb rate 4mbit", "police rate 2mbit"} {
		if !strings.Contains(cmds, want) {
			t.Errorf("limit %q not applied", want)
		}
	}
}
