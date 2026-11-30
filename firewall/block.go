package firewall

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
	// conntrack exits non-zero when nothing matches; errors are ignored.
	_, _ = f.exec.Execute("conntrack", "-D", "-s", ip)
	_, _ = f.exec.Execute("conntrack", "-D", "-d", ip)

	return nil
}
