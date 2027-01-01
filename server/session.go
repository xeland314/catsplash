package server

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
)

// arpLookupAttempts is the number of times the ARP table is read before giving up.
const arpLookupAttempts = 3

// openARP opens the kernel ARP table. It is a variable so tests can replace it.
var openARP = func() (io.ReadCloser, error) { return os.Open("/proc/net/arp") }

// getMACFromIP retrieves the MAC address for a given IP from the ARP table. The
// kernel serves the table in chunks and may skip a row if it changes between
// reads (e.g. many clients joining at once), so a missing entry is looked up again.
func getMACFromIP(ip string) (string, error) {
	for range arpLookupAttempts {
		macs, err := readARP()
		if err != nil {
			return "", err
		}
		if mac, ok := macs[ip]; ok {
			return mac, nil
		}
	}
	return "", fmt.Errorf("MAC not found for IP: %s", ip)
}

// readARP returns the MAC address of each IP in the ARP table.
func readARP() (map[string]string, error) {
	table, err := openARP()
	if err != nil {
		return nil, err
	}
	defer func() { _ = table.Close() }()

	macs := make(map[string]string)
	scanner := bufio.NewScanner(table)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 {
			continue
		}
		// Keep the first match, as an IP may be listed on several interfaces.
		if _, seen := macs[fields[0]]; !seen {
			macs[fields[0]] = fields[3]
		}
	}
	return macs, scanner.Err()
}

// getIPFromRemoteAddr extracts the IP address from a RemoteAddr string.
func getIPFromRemoteAddr(remoteAddr string) string {
	ip, _, _ := net.SplitHostPort(remoteAddr)
	return ip
}

// generateNonce creates a random string for CSRF protection.
func generateNonce() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// maskMAC returns a truncated SHA-256 hash of the MAC address for safe logging.
func maskMAC(mac string) string {
	h := sha256.Sum256([]byte(mac))
	return hex.EncodeToString(h[:4])
}

// maskIP returns a truncated SHA-256 hash of the IP address for safe logging.
func maskIP(ip string) string {
	h := sha256.Sum256([]byte(ip))
	return hex.EncodeToString(h[:4])
}
