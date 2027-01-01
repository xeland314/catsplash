package firewall

import (
	"bytes"
	"fmt"
	"log"
)

// BlockClient requires the `conntrack` binary (conntrack-tools package) to flush
// established flows of the client.
//
// It removes the ACCEPT rule, NAT bypass, and QoS limits for the specific MAC and IP.
// It returns an error if the client may still have Internet access, after trying
// every other step.
func (f *Firewall) BlockClient(mac, ip string) error {
	// 1. Remove FORWARD upload rule, the one that gives Internet access
	uploadErr := f.deleteUploadRule(mac, ip)

	// 2. Remove FORWARD download rule
	_, _ = f.exec.Execute("iptables", "-D", "FORWARD", "-o", f.iface, "-d", ip, "-j", "ACCEPT")

	// 3. Remove NAT bypass rule
	_, _ = f.exec.Execute("iptables", "-t", "nat", "-D", "CATS_PREROUTING", "-s", ip, "-m", "mac", "--mac-source", mac, "-j", "RETURN")

	// 4. Remove QoS bandwidth limits
	f.removeClientQos(ip)

	// 5. Flush the client's conntrack entries so established flows are cut.
	f.flushConntrack("-s", ip)
	f.flushConntrack("-d", ip)

	return uploadErr
}

// removeUpload removes only the rules tied to the MAC of a client, for when its
// IP already belongs to another one.
func (f *Firewall) removeUpload(mac, ip string) error {
	err := f.deleteUploadRule(mac, ip)
	_, _ = f.exec.Execute("iptables", "-t", "nat", "-D", "CATS_PREROUTING", "-s", ip, "-m", "mac", "--mac-source", mac, "-j", "RETURN")
	return err
}

// deleteUploadRule deletes the FORWARD rule that lets a client reach the Internet.
// It is not an error if the rule does not exist.
func (f *Firewall) deleteUploadRule(mac, ip string) error {
	out, err := f.exec.Execute("iptables", "-D", "FORWARD", "-i", f.iface, "-s", ip, "-m", "mac", "--mac-source", mac, "-j", "ACCEPT")
	if err != nil && !bytes.Contains(out, []byte("does a matching rule exist")) {
		// The output is left out: it could contain the client's MAC or IP.
		return fmt.Errorf("failed to delete the upload rule: %w", err)
	}
	return nil
}

// flushConntrack deletes the conntrack entries matching ip in the given
// direction ("-s" or "-d"). conntrack exits non-zero when nothing matches, which
// is normal; any other failure is logged because open flows may stay alive.
func (f *Firewall) flushConntrack(direction, ip string) {
	out, err := f.exec.Execute("conntrack", "-D", direction, ip)
	if err != nil && !bytes.Contains(out, []byte(" 0 flow entries")) {
		log.Printf("Warning: failed to flush conntrack entries: %v", err)
	}
}
