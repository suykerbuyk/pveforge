package idempotent

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// This file is the vocabulary of `pveforge network dhcp ensure` (the Op is
// nodedhcp.go): the node-side paths, the one state value, the run id, and the
// time budget the dead-man revert is held to. Everything here is pure.

// DHCPPaths are the node-side paths the verb reads and writes. A struct, not
// constants, so a test can render the very scripts production sends against a
// temporary tree and run them with the real /bin/sh and flock.
type DHCPPaths struct {
	Interfaces   string // /etc/network/interfaces
	Hosts        string // /etc/hosts
	HookDir      string // /etc/dhcp/dhclient-exit-hooks.d
	DhclientConf string // /etc/dhcp/dhclient.conf
	LeaseDir     string // /var/lib/dhcp
	PidDir       string // /run (dhclient.<iface>.pid)
	StateDir     string // /var/lib/pveforge-dhcp: lock and state, root 0700, persistent
	BackupRoot   string // /root/pveforge-dhcp: one directory per run, root 0700
	Corosync     string // /etc/pve/corosync.conf
	Proc         string // /proc: where the client's pid, start time and cgroup are read
	NetDefaults  string // /etc/default/networking: what networking.service's reload reads
}

// DefaultDHCPPaths are the paths on a PVE node.
func DefaultDHCPPaths() DHCPPaths {
	return DHCPPaths{
		Interfaces:   "/etc/network/interfaces",
		Hosts:        "/etc/hosts",
		HookDir:      "/etc/dhcp/dhclient-exit-hooks.d",
		DhclientConf: "/etc/dhcp/dhclient.conf",
		LeaseDir:     "/var/lib/dhcp",
		PidDir:       "/run",
		StateDir:     "/var/lib/pveforge-dhcp",
		BackupRoot:   "/root/pveforge-dhcp",
		Corosync:     "/etc/pve/corosync.conf",
		Proc:         "/proc",
		NetDefaults:  "/etc/default/networking",
	}
}

// HookFile is the pveforge-owned exit hook.
func (p DHCPPaths) HookFile() string { return p.HookDir + "/pveforge-hosts" }

// Lock is the ONE node-wide lock file. The operator's ruling is one managed
// interface per node: the hook path and /etc/hosts are node-wide, so the lock
// and the state that fence them are too.
func (p DHCPPaths) Lock() string { return p.StateDir + "/node.lock" }

// State is the ONE node-wide state file, "<phase>:<run>:<iface>".
func (p DHCPPaths) State() string { return p.StateDir + "/node.state" }

// RunDir is one run's backup directory.
func (p DHCPPaths) RunDir(run string) string {
	if !ValidRunID(run) {
		// an empty or malformed id would make this the backup root itself
		// (rm -r of it) or a path outside it
		panic("idempotent: RunDir of an invalid run id " + strconv.Quote(run))
	}
	return p.BackupRoot + "/" + run
}

// RevertScript is the run's rendered revert.sh.
func (p DHCPPaths) RevertScript(run string) string { return p.RunDir(run) + "/revert.sh" }

// Manifest is the run's manifest: what makes the directory pveforge's.
func (p DHCPPaths) Manifest(run string) string { return p.RunDir(run) + "/manifest" }

// The phases a state value carries.
const (
	DHCPApplying  = "applying"
	DHCPCommitted = "committed"
	DHCPReverting = "reverting"
	DHCPReverted  = "reverted"
)

// DHCPManifestCommand is the line a manifest must carry for pruning to treat
// its directory as this command's.
const DHCPManifestCommand = "pveforge network dhcp ensure"

// HookHeader is the first line of the pveforge-managed hook. A file at the
// hook's path without it is a foreign file: never overwritten (a refusal).
const HookHeader = "# pveforge-managed hook v1"

// KeepBackups is how many pveforge-owned run directories a success keeps.
const KeepBackups = 3

var (
	runIDRe  = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}$`)
	ifaceRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,14}$`)
	labelRe  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	phaseSet = map[string]bool{DHCPApplying: true, DHCPCommitted: true, DHCPReverting: true, DHCPReverted: true}
)

// CheckDHCPIface refuses an interface name the verb will not manage: one that
// is not a plain Linux interface name (no dot, so no VLAN sub-interface; no
// colon, so no alias), and so cannot reach a shell or a pattern.
func CheckDHCPIface(name string) error {
	if !ifaceRe.MatchString(name) {
		return fmt.Errorf("interface %q is not a plain interface name (1 to 15 of letters, digits, _ and -; a VLAN sub-interface or alias is not supported)", name)
	}
	return nil
}

// ValidRunID reports whether s has the shape of a run id.
func ValidRunID(s string) bool { return runIDRe.MatchString(s) }

// NewRunID is a run id: a UTC timestamp and six random hex digits.
func NewRunID(now time.Time, rnd [3]byte) string {
	return fmt.Sprintf("%s-%02x%02x%02x", now.UTC().Format("20060102T150405Z"), rnd[0], rnd[1], rnd[2])
}

// DHCPState is the state file's one value: where the node's single managed
// interface is in its apply, and which run owns it.
type DHCPState struct {
	Phase, Run, Iface string
}

// String is the file's content, without the newline.
func (s DHCPState) String() string { return s.Phase + ":" + s.Run + ":" + s.Iface }

// ParseDHCPState reads a state file's content. Anything that is not exactly
// <phase>:<run>:<iface> with a known phase is an error: an unreadable state
// is never read as "no state".
func ParseDHCPState(content string) (DHCPState, error) {
	parts := strings.Split(strings.TrimSpace(content), ":")
	if len(parts) != 3 || !phaseSet[parts[0]] || !ValidRunID(parts[1]) || CheckDHCPIface(parts[2]) != nil {
		return DHCPState{}, fmt.Errorf("the node's pveforge state file does not hold <phase>:<run>:<iface>")
	}
	return DHCPState{Phase: parts[0], Run: parts[1], Iface: parts[2]}, nil
}

// Live reports whether the phase is one a hook of the same run and interface
// may write /etc/hosts in.
func (s DHCPState) Live() bool { return s.Phase == DHCPApplying || s.Phase == DHCPCommitted }

// The post-apply time budget (the Chair's F3). Every phase is bounded by the
// bounded runner or a context; the minimum --revert-after is their sum plus
// the margin, computed here and never written as a second constant, so editing
// one without the other is impossible (DHCPMinRevertAfter).
const (
	DHCPPhaseApply     = 30 * time.Second // arm + backups + the apply command
	DHCPPhaseReconnect = 90 * time.Second // reconnect and the client settling
	DHCPPhaseRead      = 45 * time.Second // one e1-e8 read-back
	DHCPPhaseStable    = 10 * time.Second // the stability pass
	DHCPPhaseCommit    = 10 * time.Second // commit and fence
	DHCPMargin         = 60 * time.Second // jitter, latency, the unmodelled
	// DHCPDefaultRevertAfter is the default --revert-after.
	DHCPDefaultRevertAfter = 300 * time.Second
)

// DHCPMinRevertAfter is the smallest --revert-after the verb accepts.
func DHCPMinRevertAfter() time.Duration {
	return DHCPPhaseApply + DHCPPhaseReconnect + DHCPPhaseRead + DHCPPhaseStable + DHCPPhaseCommit + DHCPMargin
}

// CommitAllowed is the F3 decision: whether, `elapsed` after the revert timer
// was armed, there is still time to commit and have the fence proven before
// the timer fires, with the margin to spare. false means do not commit.
func CommitAllowed(elapsed, revertAfter time.Duration) bool {
	return elapsed+DHCPPhaseCommit+DHCPMargin <= revertAfter
}

// CheckRevertAfter refuses a --revert-after the budget cannot fit in.
func CheckRevertAfter(d time.Duration) error {
	if d < DHCPMinRevertAfter() {
		return fmt.Errorf("--revert-after %s is below the %s the post-apply budget needs (apply %s + reconnect %s + read-back %s + stability %s + commit %s + margin %s)",
			d, DHCPMinRevertAfter(), DHCPPhaseApply, DHCPPhaseReconnect, DHCPPhaseRead, DHCPPhaseStable, DHCPPhaseCommit, DHCPMargin)
	}
	return nil
}

// ValidDHCPName reports whether s is a DNS hostname made of valid labels
// (lower case, digits and hyphens): the only names the hook may be rendered
// with, so a name can never reach a shell or a sed pattern.
func ValidDHCPName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if !labelRe.MatchString(l) {
			return false
		}
	}
	return true
}
