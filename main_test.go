package main

import (
	"path/filepath"
	"testing"

	"github.com/xeland314/catsplash/firewall"
	"github.com/xeland314/catsplash/internal/fwtest"
	"github.com/xeland314/catsplash/state"
)

func TestReconcileFollowsDatabase(t *testing.T) {
	const mac, ip = "00:11:22:33:44:55", "10.0.0.5"
	db, err := state.Open(filepath.Join(t.TempDir(), "main.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	k := &fwtest.Iptables{}
	fw := firewall.New("wlan0", "eth0", k)
	if err := fw.Init(); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertClient(mac, ip, true); err != nil {
		t.Fatal(err)
	}
	if err := db.Authenticate(mac, ip); err != nil {
		t.Fatal(err)
	}
	if err := fw.AllowClient(mac, ip); err != nil {
		t.Fatal(err)
	}

	reconcile(db, fw)
	if !k.CanLeave("wlan0", mac, ip) {
		t.Error("authenticated client lost its access")
	}
	if err := db.Deauthenticate(mac); err != nil {
		t.Fatal(err)
	}
	reconcile(db, fw)
	if k.CanLeave("wlan0", mac, ip) {
		t.Error("client without a session can still leave the network")
	}
}
