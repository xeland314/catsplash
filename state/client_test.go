package state

import (
	"os"
	"testing"
)

func TestClientOperations(t *testing.T) {
	dbPath := "test_ops.db"
	defer func() { _ = os.Remove(dbPath) }()

	db, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = db.Close() }()

	mac := "00:11:22:33:44:55"
	ip := "192.168.1.10"

	// Upsert
	if err := db.UpsertClient(mac, ip, true); err != nil {
		t.Fatalf("Upsert failed: %v", err)
	}

	// Get
	c, err := db.GetClient(mac)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if c.MAC != mac || c.IP != ip || c.State != StatePending {
		t.Errorf("unexpected client data: %+v", c)
	}

	// Authenticate
	if err := db.Authenticate(mac, ip); err != nil {
		t.Fatalf("Authenticate failed: %v", err)
	}

	c, _ = db.GetClient(mac)
	if c.State != StateAuthenticated || c.ConnectedAt == 0 {
		t.Errorf("expected authenticated, got: %+v", c)
	}

	// List
	list, err := db.ListAuthenticated()
	if err != nil {
		t.Fatalf("ListAuthenticated failed: %v", err)
	}
	if len(list) != 1 || list[0].MAC != mac {
		t.Errorf("expected 1 authenticated client, got: %d", len(list))
	}

	// Deauthenticate
	if err := db.Deauthenticate(mac); err != nil {
		t.Fatalf("Deauthenticate failed: %v", err)
	}
	c, _ = db.GetClient(mac)
	if c.State != StatePending {
		t.Errorf("expected pending after deauth, got: %s", c.State)
	}
}

func TestAddTrafficCumulative(t *testing.T) {
	dbPath := "test_addtraffic.db"
	defer func() { _ = os.Remove(dbPath) }()
	defer func() { _ = os.Remove(dbPath + "-wal") }()
	defer func() { _ = os.Remove(dbPath + "-shm") }()
	db, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	mac, ip := "aa:bb:cc:dd:ee:ff", "192.168.1.20"
	if err := db.UpsertClient(mac, ip, true); err != nil {
		t.Fatal(err)
	}
	if err := db.Authenticate(mac, ip); err != nil {
		t.Fatal(err)
	}

	check := func(rIn, rOut, wIn, wOut int64) {
		t.Helper()
		in, out, err := db.AddTraffic(mac, rIn, rOut)
		if err != nil || in != wIn || out != wOut {
			t.Fatalf("AddTraffic(%d,%d) = %d,%d,%v; want %d,%d", rIn, rOut, in, out, err, wIn, wOut)
		}
	}
	check(100, 50, 100, 50)
	check(250, 80, 250, 80)
	check(250, 80, 250, 80)
	// counter reset (e.g. rules re-created)
	check(10, 5, 260, 85)
	check(30, 5, 280, 85)

	// Authenticate resets baselines: next reading counts in full
	if err := db.Authenticate(mac, ip); err != nil {
		t.Fatal(err)
	}
	check(7, 3, 287, 88)
	if err := db.Deauthenticate(mac); err != nil {
		t.Fatal(err)
	}
	check(4, 1, 291, 89)

	c, _ := db.GetClient(mac)
	if c.BytesIn != 291 || c.BytesOut != 89 {
		t.Errorf("unexpected stored totals: %+v", c)
	}
	if _, _, err := db.AddTraffic("00:00:00:00:00:00", 1, 1); err == nil {
		t.Error("expected error for unknown client")
	}
}

func TestAddTrafficUpdatesLastSeen(t *testing.T) {
	db, err := Open(t.TempDir() + "/ls.db")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	mac := "aa:bb:cc:00:00:01"
	if err := db.UpsertClient(mac, "10.0.0.2", true); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Conn.Exec("UPDATE clients SET last_seen = 1 WHERE mac = ?", mac); err != nil {
		t.Fatal(err)
	}
	// No traffic: last_seen untouched.
	if _, _, err := db.AddTraffic(mac, 0, 0); err != nil {
		t.Fatal(err)
	}
	if c, _ := db.GetClient(mac); c.LastSeen != 1 {
		t.Fatalf("last_seen changed without traffic: %d", c.LastSeen)
	}
	// Traffic: last_seen refreshed.
	if _, _, err := db.AddTraffic(mac, 100, 50); err != nil {
		t.Fatal(err)
	}
	if c, _ := db.GetClient(mac); c.LastSeen <= 1 {
		t.Fatalf("last_seen not refreshed: %d", c.LastSeen)
	}
}
