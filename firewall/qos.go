package firewall

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
)

// uploadBurst is how much a client can upload at once above its limit. Short bursts
// are needed for TCP to reach the configured speed.
const uploadBurst = "256kb"

// qosID returns the tc identifier of a client, used as class ID and as filter
// priority. It is derived from the IP so that catsctl finds the same one, and is
// unique within a /17 network. Sharing it would let one client change or remove the
// limits of another.
func qosID(ip string) (uint16, error) {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is4() {
		return 0, errors.New("invalid IPv4 address")
	}
	b := addr.As4()
	host := uint16(b[2]&0x7f)<<8 | uint16(b[3])
	if host == 0 {
		// Only the network address of a /17. It would take the ID of the root class.
		return 0, errors.New("address not supported")
	}
	return host + 1, nil
}

// classID formats a tc class ID, which is hexadecimal.
func classID(id uint16) string {
	return fmt.Sprintf("1:%x", id)
}

// ensureQdisc creates the root of the download limits. It keeps an existing one:
// catsctl runs in its own process, and replacing it would remove everyone's limits.
func (f *Firewall) ensureQdisc() error {
	if f.qdiscInit {
		return nil
	}

	if out, err := f.exec.Execute("tc", "qdisc", "show", "dev", f.iface, "root"); err == nil && bytes.Contains(out, []byte("qdisc htb 1: root")) {
		f.qdiscInit = true
		return nil
	}

	if _, err := f.exec.Execute("tc", "qdisc", "add", "dev", f.iface, "root", "handle", "1:", "htb", "default", "30000"); err != nil {
		return fmt.Errorf("failed to create root qdisc: %w", err)
	}

	if _, err := f.exec.Execute("tc", "class", "add", "dev", f.iface, "parent", "1:", "classid", "1:1", "htb", "rate", "1000mbit"); err != nil {
		return fmt.Errorf("failed to create root class: %w", err)
	}

	_, _ = f.exec.Execute("tc", "class", "add", "dev", f.iface, "parent", "1:1", "classid", "1:30000", "htb", "rate", "1000mbit")

	f.qdiscInit = true
	return nil
}

// applyClientQos limits the bandwidth of a client. Downloads are shaped as they leave
// through the Wi-Fi interface. Uploads arrive through it, so they can only be
// limited by dropping the excess on entry.
//
// An empty speed means the default one, and "0" means no limit.
func (f *Firewall) applyClientQos(mac, ip, downloadSpeed, uploadSpeed string) error {
	if downloadSpeed == "0" && uploadSpeed == "0" {
		f.removeClientQos(ip)
		return nil
	}
	if downloadSpeed == "" {
		downloadSpeed = f.DownloadSpeed
	}
	if uploadSpeed == "" {
		uploadSpeed = f.UploadSpeed
	}
	if downloadSpeed == "0" && uploadSpeed == "0" {
		return nil
	}

	id, err := qosID(ip)
	if err != nil {
		return err
	}
	prio := strconv.Itoa(int(id))
	f.removeClientQos(ip)

	if downloadSpeed != "0" {
		if err := f.ensureQdisc(); err != nil {
			return err
		}
		if _, err := f.exec.Execute("tc", "class", "add", "dev", f.iface, "parent", "1:1", "classid", classID(id), "htb", "rate", downloadSpeed); err != nil {
			return fmt.Errorf("failed to create download class: %w", err)
		}
		if _, err := f.exec.Execute("tc", "filter", "add", "dev", f.iface, "parent", "1:", "protocol", "ip", "prio", prio, "u32", "match", "ip", "dst", ip, "flowid", classID(id)); err != nil {
			return fmt.Errorf("failed to add download filter: %w", err)
		}
	}

	if uploadSpeed != "0" {
		// It fails if it already exists. If it is missing, adding the filter fails.
		_, _ = f.exec.Execute("tc", "qdisc", "add", "dev", f.iface, "handle", "ffff:", "ingress")
		// The kernel may merge packets on arrival, up to 64 KB: a smaller mtu would drop them.
		if _, err := f.exec.Execute("tc", "filter", "add", "dev", f.iface, "parent", "ffff:", "protocol", "ip", "prio", prio, "u32", "match", "ip", "src", ip,
			"police", "rate", uploadSpeed, "burst", uploadBurst, "mtu", "64kb", "drop", "flowid", ":1"); err != nil {
			return fmt.Errorf("failed to add upload filter: %w", err)
		}
	}

	return nil
}

// removeClientQos removes the limits of a client. Errors are ignored since it may
// not have any.
func (f *Firewall) removeClientQos(ip string) {
	id, err := qosID(ip)
	if err != nil {
		return
	}
	// tc deletes every filter with this priority, so it must be the client's own. The
	// filter goes before the class: a class in use cannot be deleted.
	prio := strconv.Itoa(int(id))
	_, _ = f.exec.Execute("tc", "filter", "del", "dev", f.iface, "parent", "ffff:", "protocol", "ip", "prio", prio)
	_, _ = f.exec.Execute("tc", "filter", "del", "dev", f.iface, "parent", "1:", "protocol", "ip", "prio", prio)
	_, _ = f.exec.Execute("tc", "class", "del", "dev", f.iface, "parent", "1:1", "classid", classID(id))
}

func (f *Firewall) cleanupQos() {
	_, _ = f.exec.Execute("tc", "qdisc", "del", "dev", f.iface, "root")
	_, _ = f.exec.Execute("tc", "qdisc", "del", "dev", f.iface, "ingress")
	f.qdiscInit = false
}
