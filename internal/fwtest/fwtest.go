// Package fwtest simulates the iptables FORWARD chain for tests.
package fwtest

import (
	"errors"
	"slices"
	"strings"
	"sync"
)

// Iptables is a firewall.Executor that keeps the FORWARD chain in memory. Other
// commands succeed without doing anything.
type Iptables struct {
	mu    sync.Mutex
	chain []string

	// Before, if set, runs before each FORWARD command. Returning an error makes
	// the command fail without changing the chain.
	Before func(cmd string) error
}

// ErrLocked is the error of iptables when another process holds the xtables lock.
var ErrLocked = errors.New("exit status 4")

func (k *Iptables) Execute(name string, arg ...string) ([]byte, error) {
	if name != "iptables" || len(arg) < 2 || arg[1] != "FORWARD" {
		return nil, nil
	}
	if k.Before != nil {
		if err := k.Before(strings.Join(arg, " ")); err != nil {
			return []byte("Another app is currently holding the xtables lock."), err
		}
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	switch arg[0] {
	case "-I":
		k.chain = slices.Insert(k.chain, 0, strings.Join(arg[3:], " "))
	case "-D":
		i := slices.Index(k.chain, strings.Join(arg[2:], " "))
		if i < 0 {
			return []byte("iptables: Bad rule (does a matching rule exist in that chain?)."), errors.New("exit status 1")
		}
		k.chain = slices.Delete(k.chain, i, i+1)
	case "-S":
		out := "-P FORWARD ACCEPT\n"
		for _, r := range k.chain {
			out += "-A FORWARD " + canonical(r) + "\n"
		}
		return []byte(out), nil
	}
	return nil, nil
}

// canonical rewrites a client upload rule in the order that iptables prints it.
func canonical(rule string) string {
	f := strings.Fields(rule)
	if len(f) == 10 && f[0] == "-i" && f[2] == "-s" {
		return "-s " + f[3] + "/32 -i " + f[1] + " " + strings.Join(f[4:], " ")
	}
	return rule
}

// Rules returns a copy of the FORWARD chain, in evaluation order.
func (k *Iptables) Rules() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return slices.Clone(k.chain)
}

// CanLeave reports whether packets from mac and ip on iface leave the network:
// their ACCEPT rule comes before the first DROP, or there is no DROP.
func (k *Iptables) CanLeave(iface, mac, ip string) bool {
	rules := k.Rules()
	drop := slices.Index(rules, "-i "+iface+" -j DROP")
	accept := slices.Index(rules, "-i "+iface+" -s "+ip+" -m mac --mac-source "+mac+" -j ACCEPT")
	return drop < 0 || (accept >= 0 && accept < drop)
}
