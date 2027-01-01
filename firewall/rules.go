package firewall

import (
	"bytes"
	"fmt"
	"log"
)

// maxDropRules bounds how many copies of the DROP rule Teardown removes.
const maxDropRules = 100

// Init sets up the base rules, custom chain, and NAT.
func (f *Firewall) Init() error {
	// 1. Create custom chain
	if _, err := f.exec.Execute("iptables", "-t", "nat", "-N", "CATS_PREROUTING"); err != nil {
		_, _ = f.exec.Execute("iptables", "-t", "nat", "-F", "CATS_PREROUTING")
	}

	// 2. Jump to custom chain from PREROUTING
	_, _ = f.exec.Execute("iptables", "-t", "nat", "-D", "PREROUTING", "-i", f.iface, "-p", "tcp", "--dport", "80", "-j", "CATS_PREROUTING")
	if _, err := f.exec.Execute("iptables", "-t", "nat", "-A", "PREROUTING", "-i", f.iface, "-p", "tcp", "--dport", "80", "-j", "CATS_PREROUTING"); err != nil {
		return fmt.Errorf("failed to link PREROUTING: %w", err)
	}

	// 3. Setup NAT (Masquerade) to allow internet access
	_, _ = f.exec.Execute("iptables", "-t", "nat", "-D", "POSTROUTING", "-o", f.wanIface, "-j", "MASQUERADE")
	if _, err := f.exec.Execute("iptables", "-t", "nat", "-A", "POSTROUTING", "-o", f.wanIface, "-j", "MASQUERADE"); err != nil {
		log.Printf("Warning: failed to setup NAT on %s: %v", f.wanIface, err)
	}

	// 4. Setup basic FORWARD rules. A DROP rule left by a crash is not deleted first:
	// forwarding may still be on, so that would open the network until the new one is
	// in place. The new rule goes above any leftover client rules, and Teardown
	// removes every copy.
	if _, err := f.exec.Execute("iptables", "-I", "FORWARD", "1", "-i", f.iface, "-j", "DROP"); err != nil {
		return fmt.Errorf("failed to set default DROP in FORWARD: %w", err)
	}

	// 5. Allow established/related return traffic towards the AP interface only.
	// Restricting to "-o iface" ensures client->WAN packets of a blocked client
	// are not accepted by this rule (they must match a per-client rule).
	_, _ = f.exec.Execute("iptables", "-D", "FORWARD", "-o", f.iface, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT")
	_, _ = f.exec.Execute("iptables", "-I", "FORWARD", "1", "-o", f.iface, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT")

	// 6. Clean up stale rules left by older versions (upgrades). Errors ignored.
	// DNS/DHCP are served locally by dnsmasq (INPUT chain); they must never be forwarded.
	f.deleteLegacyForwardRules()

	// 7. Enable IP forwarding in the kernel. Done only after the DROP rule is in
	// place so unauthenticated clients are never forwarded during startup.
	previous, readErr := f.exec.Execute("sysctl", "-n", "net.ipv4.ip_forward")
	wasOff := readErr == nil && string(bytes.TrimSpace(previous)) == "0"
	if out, err := f.exec.Execute("sysctl", "-w", "net.ipv4.ip_forward=1"); err != nil {
		log.Printf("Warning: failed to enable IP forwarding, clients may have no internet access: %v: %s", err, bytes.TrimSpace(out))
	} else if wasOff {
		f.restoreForward = true
	}

	// 8. Setup root qdisc for QoS, without limits left by a crash
	f.cleanupQos()
	_ = f.ensureQdisc()

	return nil
}

// Teardown cleans up all rules.
func (f *Firewall) Teardown() {
	// Turn forwarding off first if Init enabled it, so nothing is forwarded once
	// the DROP rule is gone.
	if f.restoreForward {
		if _, err := f.exec.Execute("sysctl", "-w", "net.ipv4.ip_forward=0"); err != nil {
			log.Printf("Warning: failed to restore IP forwarding: %v", err)
		}
		f.restoreForward = false
	}
	// Cleanup QoS
	f.cleanupQos()
	_, _ = f.exec.Execute("iptables", "-t", "nat", "-D", "PREROUTING", "-i", f.iface, "-p", "tcp", "--dport", "80", "-j", "CATS_PREROUTING")
	_, _ = f.exec.Execute("iptables", "-t", "nat", "-F", "CATS_PREROUTING")
	_, _ = f.exec.Execute("iptables", "-t", "nat", "-X", "CATS_PREROUTING")
	_, _ = f.exec.Execute("iptables", "-t", "nat", "-D", "POSTROUTING", "-o", f.wanIface, "-j", "MASQUERADE")
	// There is one DROP rule per start without a clean shutdown. Deleting fails once
	// none is left.
	for range maxDropRules {
		if _, err := f.exec.Execute("iptables", "-D", "FORWARD", "-i", f.iface, "-j", "DROP"); err != nil {
			break
		}
	}
	_, _ = f.exec.Execute("iptables", "-D", "FORWARD", "-o", f.iface, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT")
	f.deleteLegacyForwardRules()
}

// deleteLegacyForwardRules removes rules installed by older versions: the
// unrestricted ESTABLISHED,RELATED accept and the FORWARD ACCEPT rules for
// DHCP/DNS (which allowed unauthenticated clients to reach any host on port 53).
// Errors are ignored since the rules normally do not exist.
func (f *Firewall) deleteLegacyForwardRules() {
	_, _ = f.exec.Execute("iptables", "-D", "FORWARD", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT")
	_, _ = f.exec.Execute("iptables", "-D", "FORWARD", "-i", f.iface, "-p", "udp", "--dport", "67:68", "-j", "ACCEPT")
	_, _ = f.exec.Execute("iptables", "-D", "FORWARD", "-i", f.iface, "-p", "udp", "--dport", "53", "-j", "ACCEPT")
	_, _ = f.exec.Execute("iptables", "-D", "FORWARD", "-i", f.iface, "-p", "tcp", "--dport", "53", "-j", "ACCEPT")
}
