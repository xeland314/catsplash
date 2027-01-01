package firewall

import (
	"errors"
	"fmt"
)

// ErrQoS means that a client has access, but without its bandwidth limits.
var ErrQoS = errors.New("bandwidth limits not applied")

// AllowClient adds an ACCEPT rule for the specific MAC and IP, and a bypass for NAT redirection.
// It is idempotent: it removes existing rules before adding them to avoid duplicates.
// If it fails the client has no access, except when the error is ErrQoS.
func (f *Firewall) AllowClient(mac, ip string) error {
	// 1. Clean up existing rules to avoid duplicates. Stop if the upload rule cannot
	// be deleted: BlockClient would later remove only one of the two copies.
	if err := f.deleteUploadRule(mac, ip); err != nil {
		return err
	}
	_, _ = f.exec.Execute("iptables", "-D", "FORWARD", "-o", f.iface, "-d", ip, "-j", "ACCEPT")
	_, _ = f.exec.Execute("iptables", "-t", "nat", "-D", "CATS_PREROUTING", "-s", ip, "-m", "mac", "--mac-source", mac, "-j", "RETURN")

	// 2. Allow FORWARD upload traffic (from client)
	if _, err := f.exec.Execute("iptables", "-I", "FORWARD", "1", "-i", f.iface, "-s", ip, "-m", "mac", "--mac-source", mac, "-j", "ACCEPT"); err != nil {
		return err
	}

	// 3. Allow FORWARD download traffic (to client)
	if _, err := f.exec.Execute("iptables", "-I", "FORWARD", "1", "-o", f.iface, "-d", ip, "-j", "ACCEPT"); err != nil {
		_, _ = f.exec.Execute("iptables", "-D", "FORWARD", "-i", f.iface, "-s", ip, "-m", "mac", "--mac-source", mac, "-j", "ACCEPT")
		return err
	}

	// 4. Bypass redirection in NAT table
	if _, err := f.exec.Execute("iptables", "-t", "nat", "-I", "CATS_PREROUTING", "1", "-s", ip, "-m", "mac", "--mac-source", mac, "-j", "RETURN"); err != nil {
		_, _ = f.exec.Execute("iptables", "-D", "FORWARD", "-i", f.iface, "-s", ip, "-m", "mac", "--mac-source", mac, "-j", "ACCEPT")
		_, _ = f.exec.Execute("iptables", "-D", "FORWARD", "-o", f.iface, "-d", ip, "-j", "ACCEPT")
		return err
	}

	// 5. Apply QoS bandwidth limits
	if err := f.applyClientQos(mac, ip, "", ""); err != nil {
		return fmt.Errorf("%w: %w", ErrQoS, err)
	}

	return nil
}

// AllowClientWithSpeed allows a client with specific bandwidth limits.
func (f *Firewall) AllowClientWithSpeed(mac, ip, downloadSpeed, uploadSpeed string) error {
	if err := f.AllowClient(mac, ip); err != nil {
		return err
	}
	if err := f.applyClientQos(mac, ip, downloadSpeed, uploadSpeed); err != nil {
		return fmt.Errorf("%w: %w", ErrQoS, err)
	}
	return nil
}
