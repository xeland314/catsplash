package config

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestLoad(t *testing.T) {
	// Create a temporary config file
	tmpFile, err := os.CreateTemp("", "config*.toml")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	content := `
iface = "eth0"
portal_port = 9090
session_timeout = 7200
idle_timeout = 1200
db_path = "test.db"
redirect_url = "http://localhost:9090/portal"
download_speed = "5mbit"
upload_speed = "2mbit"
admin_user = "root"
admin_pass = "correct-horse-battery"
`
	if _, err := tmpFile.Write([]byte(content)); err != nil {
		t.Fatalf("failed to write to temp file: %v", err)
	}
	_ = tmpFile.Close()

	cfg, err := Load(tmpFile.Name(), []string{})
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if cfg.Iface != "eth0" {
		t.Errorf("expected iface eth0, got %s", cfg.Iface)
	}
	if cfg.PortalPort != 9090 {
		t.Errorf("expected portal_port 9090, got %d", cfg.PortalPort)
	}
	if cfg.SessionTimeout != 7200 {
		t.Errorf("expected session_timeout 7200, got %d", cfg.SessionTimeout)
	}
	expectedDBPath := filepath.Join(filepath.Dir(tmpFile.Name()), "test.db")
	if cfg.DBPath != expectedDBPath {
		t.Errorf("expected db_path %s, got %s", expectedDBPath, cfg.DBPath)
	}
}

func TestLoadResolvesRelativeDBPathFromConfigDir(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(cfgPath, []byte(`db_path = "state.db"`), 0o644); err != nil {
		t.Fatalf("failed to write config file: %v", err)
	}

	cfg, err := Load(cfgPath, []string{})
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	expectedPath := filepath.Join(dir, "state.db")
	if cfg.DBPath != expectedPath {
		t.Fatalf("expected DB path %s, got %s", expectedPath, cfg.DBPath)
	}
}

func TestLoadDefault(t *testing.T) {
	cfg, err := Load("", []string{})
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if cfg.Iface != "wlan0" {
		t.Errorf("expected default iface wlan0, got %s", cfg.Iface)
	}
	if cfg.PortalPort != 8080 {
		t.Errorf("expected default portal_port 8080, got %d", cfg.PortalPort)
	}
	if cfg.AdminUser != "" || cfg.AdminPass != "" {
		t.Errorf("expected admin panel disabled by default, got user %q pass %q", cfg.AdminUser, cfg.AdminPass)
	}
}

func loadWithAdminPass(t *testing.T, pass string) *Config {
	t.Helper()
	cfgPath := t.TempDir() + "/config.toml"
	content := "admin_user = \"admin\"\nadmin_pass = \"" + pass + "\"\n"
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatalf("failed to write config file: %v", err)
	}
	cfg, err := Load(cfgPath, []string{})
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	return cfg
}

func TestLoadDisablesLegacyDefaultAdminPass(t *testing.T) {
	cfg := loadWithAdminPass(t, "catsplash")
	if cfg.AdminPass != "" {
		t.Errorf("expected legacy default admin_pass to be cleared, got %q", cfg.AdminPass)
	}
}

func TestLoadDisablesShortAdminPass(t *testing.T) {
	cfg := loadWithAdminPass(t, "abcdefghijk") // 11 chars
	if cfg.AdminPass != "" {
		t.Errorf("expected 11-char admin_pass to be cleared, got %q", cfg.AdminPass)
	}
}

func TestLoadKeepsMinLengthAdminPass(t *testing.T) {
	cfg := loadWithAdminPass(t, "abcdefghijkl") // exactly 12 chars
	if bcrypt.CompareHashAndPassword([]byte(cfg.AdminPass), []byte("abcdefghijkl")) != nil {
		t.Errorf("expected 12-char admin_pass to be kept (hashed), got %q", cfg.AdminPass)
	}
	if cfg.AdminUser != "admin" {
		t.Errorf("expected admin_user admin, got %q", cfg.AdminUser)
	}
}

func TestLoadKeepsStrongAdminPass(t *testing.T) {
	cfg := loadWithAdminPass(t, "correct-horse-battery")
	if bcrypt.CompareHashAndPassword([]byte(cfg.AdminPass), []byte("correct-horse-battery")) != nil {
		t.Errorf("expected strong admin_pass to be kept (hashed), got %q", cfg.AdminPass)
	}
}

func TestLoadOverride(t *testing.T) {
	cfg, err := Load("", []string{"-iface", "eth1", "-port", "7070"})
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if cfg.Iface != "eth1" {
		t.Errorf("expected overriden iface eth1, got %s", cfg.Iface)
	}
	if cfg.PortalPort != 7070 {
		t.Errorf("expected overriden port 7070, got %d", cfg.PortalPort)
	}
}

func TestAdminPassAlreadyHashedIsNotRehashed(t *testing.T) {
	original, err := bcrypt.GenerateFromPassword([]byte("mypassword"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatalf("failed to generate bcrypt hash: %v", err)
	}

	tmpFile, err := os.CreateTemp("", "config*.toml")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	content := `
admin_user = "admin"
admin_pass = "` + string(original) + `"
`
	if _, err := tmpFile.Write([]byte(content)); err != nil {
		t.Fatalf("failed to write to temp file: %v", err)
	}
	_ = tmpFile.Close()

	cfg, err := Load(tmpFile.Name(), []string{})
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if cfg.AdminPass != string(original) {
		t.Error("pre-hashed password should not be re-hashed")
	}
}

func TestAdminPassPlaintextIsHashed(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "config*.toml")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	content := `
admin_user = "admin"
admin_pass = "catsplash-strong-pw"
`
	if _, err := tmpFile.Write([]byte(content)); err != nil {
		t.Fatalf("failed to write to temp file: %v", err)
	}
	_ = tmpFile.Close()

	cfg, err := Load(tmpFile.Name(), []string{})
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if cfg.AdminPass == "catsplash" {
		t.Error("plaintext password should have been hashed")
	}

	err = bcrypt.CompareHashAndPassword([]byte(cfg.AdminPass), []byte("catsplash-strong-pw"))
	if err != nil {
		t.Errorf("hashed password should verify against original plaintext: %v", err)
	}
}

func TestEmptyAdminPassIsNotHashed(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "config*.toml")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	content := `
admin_user = "admin"
admin_pass = ""
`
	if _, err := tmpFile.Write([]byte(content)); err != nil {
		t.Fatalf("failed to write to temp file: %v", err)
	}
	_ = tmpFile.Close()

	cfg, err := Load(tmpFile.Name(), []string{})
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if cfg.AdminPass != "" {
		t.Error("empty password should remain empty")
	}
}
