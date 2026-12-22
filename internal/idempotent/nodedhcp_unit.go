package idempotent

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/suykerbuyk/pveforge/internal/netunit"
)

// The idempotent side of the networking.service facts: the probes' sections
// handed to internal/netunit, and the client's own cgroup (e9).

// NetworkingUnit is the unit the reload goes through.
const NetworkingUnit = netunit.Name

// NetUnit parses the netunit section. ok is false when the probe did not run,
// exited non-zero, or did not print every asked property.
func (f *DHCPFacts) NetUnit() (netunit.Unit, bool) {
	s := f.sec("netunit")
	if !s.OK() {
		return netunit.Unit{}, false
	}
	return netunit.Parse(s.Text())
}

func probeOf(s Section) netunit.Probe {
	return netunit.Probe{Present: s.Present, RC: s.RC, Text: s.Text()}
}

// CheckNetworkingUnit is the plan pass's refusal: nil when the node can apply
// the change through `systemctl --no-block reload networking` and leave the
// client in networking.service's cgroup, else an error naming every failing
// observed property=value. See netunit.Check.
func CheckNetworkingUnit(f *DHCPFacts, iface string) error {
	bad := netunit.Check(netunit.Input{
		Unit: probeOf(f.sec("netunit")), Jobs: probeOf(f.sec("netjobs")),
		SelfCgroup: probeOf(f.sec("selfcgroup")), Defaults: probeOf(f.sec("netdefaults")), Iface: iface,
	})
	if len(bad) == 0 {
		return nil
	}
	return fmt.Errorf("the node cannot apply the change through `%s`, so nothing was written: %s", ReloadCommand, strings.Join(bad, "; "))
}

// ---- the client's own cgroup (e9) -------------------------------------------

var pidRe = regexp.MustCompile(`^[1-9][0-9]*$`)

// ClientUnit is the cgroup path of the running client, read for ONE validated
// pid and trusted only if every fact belongs to the same process: the pidfile
// holds a plain positive integer, the pid's start time read before and after
// the cgroup is the same number, the boot id was read, and the cgroup has a
// `0::<path>` line. ok is false (the fact is unread) on anything else: no
// client, a malformed pid, a vanished or replaced process, an unreadable probe.
func (f *DHCPFacts) ClientUnit() (path string, ok bool) {
	pf := f.sec("pidfile")
	if !pf.OK() || !pidRe.MatchString(strings.TrimSpace(pf.Text())) || strings.Contains(strings.TrimSpace(pf.Text()), "\n") {
		return "", false
	}
	s0, s1 := f.sec("pidstart0"), f.sec("pidstart1")
	if !s0.OK() || !s1.OK() {
		return "", false
	}
	a, b := strings.TrimSpace(s0.Text()), strings.TrimSpace(s1.Text())
	if !pidRe.MatchString(a) || a != b {
		return "", false
	}
	if bid := f.sec("bootid"); !bid.OK() || strings.TrimSpace(bid.Text()) == "" {
		return "", false
	}
	cg := f.sec("cgroup")
	if !cg.OK() {
		return "", false
	}
	for _, l := range strings.Split(cg.Text(), "\n") {
		if p, found := strings.CutPrefix(l, "0::"); found && p != "" {
			return p, true
		}
	}
	return "", false
}
