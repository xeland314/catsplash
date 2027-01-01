package firewall

import (
	"bytes"
	"log"
)

// BlockClient requires the `conntrack` binary (conntrack-tools package) to flush
// established flows of the client.
//
// It removes the ACCEPT rule, NAT bypass, and QoS limits for the specific MAC and IP.
func (f *Firewall) BlockClient(mac, ip string) error {
	// 1. Remove FORWARD upload rule
	_, _ = f.exec.Execute("iptables", "-D", "FORWARD", "-i", f.iface, "-s", ip, "-m", "mac", "--mac-source", mac, "-j", "ACCEPT")

	// 2. Remove FORWARD download rule
	_, _ = f.exec.Execute("iptables", "-D", "FORWARD", "-o", f.iface, "-d", ip, "-j", "ACCEPT")

	// 3. Remove NAT bypass rule
	_, _ = f.exec.Execute("iptables", "-t", "nat", "-D", "CATS_PREROUTING", "-s", ip, "-m", "mac", "--mac-source", mac, "-j", "RETURN")

	// 4. Remove QoS bandwidth limits
	f.removeClientQos(ip)

	// 5. Flush the client's conntrack entries so established flows are cut.
	f.flushConntrack("-s", ip)
	f.flushConntrack("-d", ip)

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
