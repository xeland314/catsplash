package firewall

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"strings"
)

// ClientRule identifies the client that a FORWARD upload rule lets through.
type ClientRule struct {
	MAC string
	IP  string
}

// Reconcile removes the upload rules of every client that authenticated does not
// return. It is the safety net for anything that leaves the firewall and the
// database out of step: a failed deletion, or catsctl running at the same time.
//
// The rules are read before calling authenticated. Clients are saved in the
// database before their rule is added, so a client that has just been accepted
// is never mistaken for a stale one.
//
// It returns the number of stale rules removed.
func (f *Firewall) Reconcile(authenticated func() ([]ClientRule, error)) (int, error) {
	rules, err := f.clientRules()
	if err != nil {
		return 0, fmt.Errorf("failed to list rules: %w", err)
	}
	clients, err := authenticated()
	if err != nil {
		return 0, fmt.Errorf("failed to list clients: %w", err)
	}
	valid := make(map[ClientRule]bool, len(clients))
	ipInUse := make(map[string]bool, len(clients))
	for _, c := range clients {
		valid[ClientRule{MAC: strings.ToLower(c.MAC), IP: c.IP}] = true
		ipInUse[c.IP] = true
	}

	removed := 0
	var errs []error
	for _, r := range rules {
		if valid[r] {
			continue
		}
		// Keep the download rule and connections of the IP if another client has it now.
		if ipInUse[r.IP] {
			err = f.removeUpload(r.MAC, r.IP)
		} else {
			err = f.BlockClient(r.MAC, r.IP)
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		removed++
	}
	return removed, errors.Join(errs...)
}

// clientRules lists the upload rules installed by AllowClient.
func (f *Firewall) clientRules() ([]ClientRule, error) {
	out, err := f.exec.Execute("iptables", "-S", "FORWARD")
	if err != nil {
		return nil, err
	}
	var rules []ClientRule
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		// -A FORWARD -s 10.0.0.5/32 -i wlan0 -m mac --mac-source aa:... -j ACCEPT
		fields := strings.Fields(scanner.Text())
		if len(fields) != 12 || fields[0] != "-A" {
			continue
		}
		opts := make(map[string]string)
		for i := 2; i+1 < len(fields); i += 2 {
			opts[fields[i]] = fields[i+1]
		}
		ip, mac := strings.TrimSuffix(opts["-s"], "/32"), strings.ToLower(opts["--mac-source"])
		if opts["-i"] == f.iface && opts["-j"] == "ACCEPT" && ip != "" && mac != "" {
			rules = append(rules, ClientRule{MAC: mac, IP: ip})
		}
	}
	return rules, scanner.Err()
}
