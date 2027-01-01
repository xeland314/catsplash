package firewall

import (
	"fmt"
	"os/exec"
)

// Executor defines the interface for executing shell commands.
type Executor interface {
	Execute(name string, arg ...string) ([]byte, error)
}

// safeCommands is the whitelist of commands that the firewall executor is allowed to run.
var safeCommands = map[string]bool{
	"iptables":  true,
	"tc":        true,
	"conntrack": true,
	"sysctl":    true,
}

// checkCommand returns an error if name is not in the safeCommands whitelist.
func checkCommand(name string) error {
	if !safeCommands[name] {
		return fmt.Errorf("firewall: unsafe command %q rejected", name)
	}
	return nil
}

// RealExecutor is the production implementation that runs actual commands.
type RealExecutor struct{}

func (e *RealExecutor) Execute(name string, arg ...string) ([]byte, error) {
	if err := checkCommand(name); err != nil {
		return nil, err
	}
	if name == "iptables" {
		// Wait for the xtables lock instead of failing if another process holds it.
		arg = append([]string{"-w", "5"}, arg...)
	}
	// #nosec G204 -- Arguments are validated via safeCommands whitelist and MAC regex before reaching here
	return exec.Command(name, arg...).CombinedOutput()
}

// Firewall handles the interaction with iptables and tc.
type Firewall struct {
	exec      Executor
	iface     string
	wanIface  string
	qdiscInit bool
	// restoreForward is set when Init turned IP forwarding on, so Teardown
	// turns it off again. It stays false if the host already had it enabled.
	restoreForward bool
	DownloadSpeed  string
	UploadSpeed    string
}

func New(iface string, wanIface string, exec Executor) *Firewall {
	if exec == nil {
		exec = &RealExecutor{}
	}
	return &Firewall{
		exec:          exec,
		iface:         iface,
		wanIface:      wanIface,
		DownloadSpeed: "0",
		UploadSpeed:   "0",
	}
}

// SetExecutor replaces the command executor (useful for testing).
func (f *Firewall) SetExecutor(exec Executor) {
	f.exec = exec
}
