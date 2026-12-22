package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/suykerbuyk/pveforge/internal/idempotent"
	"github.com/suykerbuyk/pveforge/internal/lock"
	"github.com/suykerbuyk/pveforge/internal/netunit"
	"github.com/suykerbuyk/pveforge/internal/pvefake"
	"github.com/suykerbuyk/pveforge/internal/roster"
)

// dhcpNode is a thin model of a PVE node behind pvefake's SSH server: it
// answers the verb's facts command from a few fields and applies the verb's
// scripts by their tag. The scripts themselves are exercised against a real
// sh and flock in internal/idempotent; this model only lets the verb's whole
// flow (flags, roster, lock, gate, exit codes, rendering) run end to end.
// NOT VERIFIABLE HERE: any real dhclient, ifreload or sshd behaviour.
type dhcpNode struct {
	mu              sync.Mutex
	p               idempotent.DHCPPaths
	ifaces          string
	hosts           string
	hook            string
	hookOK          bool
	state           string
	units           []string
	corosync        string
	addr            string
	bound           bool
	noBind          bool
	dropReads       bool // after the reload every read fails: the session never returns
	failFinal       bool // the final read breaks a check
	commitDone      bool
	dropReserve     bool   // the reserve's reply is lost: a transport failure after the send
	raceOnReserve   string // set to a state another process wrote between our read and our reserve
	refusedReserves int
	createdOnRefuse bool              // the refused reserve had to create the state directory
	cmds            []string          // every command, in order
	reloaded        bool              // the reload ran: networking.service holds a completed ExecReload record and the client
	netProps        map[string]string // overrides of the unit's properties (a refusal)
	files           map[string]string
}

const (
	cFQDN  = "qemu-dev-pve.lab.quantum.com"
	cShort = "qemu-dev-pve"
	cAddr  = "10.20.246.50"
	cRun   = "20261213T101500Z-a1b2c3"
	cIfs0  = "auto lo\niface lo inet loopback\n\nauto vmbr0\niface vmbr0 inet static\n\taddress 10.20.246.50/24\n\tgateway 10.20.246.1\n\tbridge-ports nic0\n\tbridge-stp off\n\tbridge-fd 0\n"
	cHost0 = "127.0.0.1 localhost\n10.20.246.50 qemu-dev-pve.lab.quantum.com qemu-dev-pve\n"
)

func newDHCPNode() *dhcpNode {
	return &dhcpNode{p: idempotent.DefaultDHCPPaths(), ifaces: cIfs0, hosts: cHost0, addr: cAddr, files: map[string]string{}}
}

const cUnitCG = "/system.slice/networking.service"

// netShow is networking.service as the node answers `systemctl show`: every
// property netunit asks for (netunit.Props, so a property added there is served
// here), an idle oneshot before the reload and, after it, a completed ExecReload
// record and the client in the unit's cgroup.
func (n *dhcpNode) netShow() string {
	rec := "{ path=/x ; argv[]=/x reload ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
	cg := ""
	if n.reloaded {
		rec = "{ path=/x ; argv[]=/x reload ; ignore_errors=no ; start_time=[Sun 2026-12-13 10:00:05.000000 UTC] ; stop_time=[Sun 2026-12-13 10:00:06.000000 UTC] ; pid=1 ; code=exited ; status=0 }"
		cg = cUnitCG
	}
	vals := map[string]string{"LoadState": "loaded", "ActiveState": "active", "Type": "oneshot", "RemainAfterExit": "yes",
		"ExecReload": rec, "CanReload": "yes", "KillMode": "control-group", "Delegate": "no", "ControlGroup": cg,
		"FragmentPath": "/lib/systemd/system/networking.service", "DropInPaths": "", "TimeoutStartUSec": "infinity"}
	for k, v := range n.netProps {
		vals[k] = v
	}
	var b strings.Builder
	for _, p := range netunit.Props {
		v, ok := vals[p]
		if !ok {
			panic("dhcpNode: no value for the property " + p)
		}
		fmt.Fprintf(&b, "%s=%s\n", p, v)
	}
	return b.String()
}

func dsec(b *strings.Builder, name string, rc int, body string) {
	if body != "" && !strings.HasSuffix(body, "\n") {
		body += "\n"
	}
	fmt.Fprintf(b, "@@begin %s\n%s\n@@end %s rc=%d\n", name, body, name, rc)
}

func (n *dhcpNode) facts() string {
	var b strings.Builder
	dsec(&b, "interfaces", 0, n.ifaces)
	dsec(&b, "hostname", 0, cShort)
	dsec(&b, "hostname_f", 0, cFQDN)
	dsec(&b, "hosts", 0, n.hosts)
	dsec(&b, "getent", 0, cAddr+" "+cFQDN+" "+cShort)
	dsec(&b, "addr", 0, "2: vmbr0    inet "+n.addr+"/24 scope global vmbr0")
	dsec(&b, "link", 0, "2: vmbr0: <UP>\\    link/ether bc:24:11:aa:bb:cc brd ff:ff:ff:ff:ff:ff")
	if n.bound {
		dsec(&b, "pidfile", 0, "4242")
		dsec(&b, "pidstart0", 0, "987654")
		dsec(&b, "exe", 0, "/usr/sbin/dhclient")
		dsec(&b, "cmdline", 0, strings.Join([]string{"/sbin/dhclient", "-pf", n.p.PidDir + "/dhclient.vmbr0.pid", "-lf", n.p.LeaseDir + "/dhclient.vmbr0.leases", "vmbr0"}, "\n"))
		dsec(&b, "cgroup", 0, "0::"+cUnitCG)
		dsec(&b, "pidstart1", 0, "987654")
		dsec(&b, "lease", 0, "lease {\n  interface \"vmbr0\";\n  fixed-address "+n.addr+";\n  option dhcp-server-identifier 10.20.246.1;\n  expire 3 2026/12/16 10:00:00;\n}\n")
	} else {
		// as the real script prints them for an absent pidfile (idempotent's
		// TestFacts_NoClient_* runs the real one): exe and cmdline fail "no client"
		dsec(&b, "pidfile", 1, "cat: no such file")
		dsec(&b, "exe", 1, "no client: the pidfile is absent or not a pid")
		dsec(&b, "cmdline", 1, "no client: the pidfile is absent or not a pid")
		dsec(&b, "cgroup", 1, "no client: the pidfile is absent or not a pid")
		dsec(&b, "pidstart0", 1, "no client: the pidfile is absent or not a pid")
		dsec(&b, "pidstart1", 1, "no client: the pidfile is absent or not a pid")
		dsec(&b, "lease", 1, "cat: no such file")
	}
	dsec(&b, "now", 0, fmt.Sprint(time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC).Unix()))
	dsec(&b, "dhclientconf", 0, "1:send host-name = gethostname();")
	dsec(&b, "iscclient", 0, "install ok installed")
	if n.hookOK {
		dsec(&b, "hook", 0, n.hook)
		dsec(&b, "hookstat", 0, "644 root:root")
		dsec(&b, "hooksyn", 0, "")
	} else {
		dsec(&b, "hook", 1, "")
		dsec(&b, "hookstat", 1, "")
		dsec(&b, "hooksyn", 1, "")
	}
	if n.state == "" {
		dsec(&b, "state", 1, "")
	} else {
		dsec(&b, "state", 0, n.state)
	}
	dsec(&b, "dirs", 0, "")
	dsec(&b, "backups", 0, "")
	var us strings.Builder
	for _, u := range n.units {
		us.WriteString(u + ".timer loaded active waiting\n")
	}
	dsec(&b, "units", 0, us.String())
	dsec(&b, "svc", 0, "active\nactive\nactive\nactive")
	dsec(&b, "pvesh", 0, "{}")
	dsec(&b, "https", 0, "200")
	if n.corosync == "" {
		dsec(&b, "corosync", 1, "")
		dsec(&b, "corosync_sha", 1, "")
	} else {
		dsec(&b, "corosync", 0, n.corosync)
		dsec(&b, "corosync_sha", 0, idempotent.Sha256Hex([]byte(n.corosync))+"  x")
	}
	dsec(&b, "tools", 0, "")
	dsec(&b, "ssh", 0, "10.0.0.9 5555 "+cAddr+" 22")
	dsec(&b, "netunit", 0, n.netShow())
	dsec(&b, "netjobs", 0, "")
	dsec(&b, "selfcgroup", 0, "0::/user.slice/user-0.slice/session-1.scope")
	dsec(&b, "netdefaults", 1, "cat: /etc/default/networking: No such file or directory")
	dsec(&b, "bootid", 0, "11111111-2222-3333-4444-555555555555")
	dsec(&b, "netpkg", 0, "4.0.0")
	dsec(&b, "startnet", 0, "x  "+netunit.StartNetworking)
	return b.String()
}

var (
	b64Re = regexp.MustCompile(`printf '%s' '([^']*)' \| base64 -d > '([^']*)'`)
	mvRe  = regexp.MustCompile(`mv '([^']*)' '([^']*)'`)
)

// isWrite reports whether a command is one the verb sends as a write (anything
// that is not the facts or ring-names read).
func isWriteCmd(cmd string) bool {
	return !strings.Contains(cmd, idempotent.TagFacts) && !strings.Contains(cmd, idempotent.TagRingDNS)
}

func (n *dhcpNode) exec(cmd string) (string, string, int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.cmds = append(n.cmds, cmd)
	switch {
	case strings.Contains(cmd, idempotent.TagFacts):
		if n.bound && n.dropReads {
			return "", "connection lost", 255
		}
		if n.commitDone && n.failFinal {
			n.hosts = strings.Replace(n.hosts, cAddr, "10.9.9.9", 1)
		}
		return n.facts(), "", 0
	case strings.Contains(cmd, idempotent.TagRingDNS):
		return "", "", 0
	case b64Re.MatchString(cmd):
		m, mv := b64Re.FindStringSubmatch(cmd), mvRe.FindStringSubmatch(cmd)
		raw, _ := base64.StdEncoding.DecodeString(m[1])
		dest := mv[2]
		n.files[dest] = string(raw)
		switch dest {
		case n.p.HookFile():
			n.hook, n.hookOK = string(raw), true
		case n.p.Interfaces:
			n.ifaces = string(raw)
		}
		return "", "", 0
	case strings.Contains(cmd, idempotent.TagPrep):
		d := n.p.RunDir(cRun)
		return idempotent.Sha256Hex([]byte(n.ifaces)) + "  " + d + "/interfaces\n" + idempotent.Sha256Hex([]byte(n.hosts)) + "  " + d + "/hosts\n", "", 0
	case strings.Contains(cmd, idempotent.TagArm):
		n.units = append(n.units, idempotent.RevertUnit(cRun))
	case strings.Contains(cmd, idempotent.TagReserve):
		if n.dropReserve {
			return "", "connection lost", 255
		}
		if n.raceOnReserve != "" { // another process reserved after our read
			n.state, n.raceOnReserve = n.raceOnReserve, ""
		}
		if n.state != "" && !strings.HasPrefix(n.state, "reverted:") && !strings.Contains(cmd, "\"$cur\" != '"+n.state+"'") {
			n.cmds = n.cmds[:len(n.cmds)-1] // a refused reserve wrote nothing: it is a read
			n.refusedReserves++
			if n.createdOnRefuse {
				return "state=" + n.state + "\ncreated=dir\n", "", 20
			}
			return "state=" + n.state + "\ncreated=\n", "", 20
		}
		n.state = "applying:" + cRun + ":vmbr0"
		return "state=" + n.state + "\n", "", 0
	case strings.Contains(cmd, idempotent.TagRelease):
		if n.state == "applying:"+cRun+":vmbr0" {
			n.state = "reverted:" + cRun + ":vmbr0"
		}
	case strings.Contains(cmd, idempotent.TagReload):
		n.reloaded = true
		if !n.noBind {
			n.bound = true
		}
	case strings.Contains(cmd, idempotent.TagCommit):
		if n.state != "applying:"+cRun+":vmbr0" {
			return "state=" + n.state + "\n", "", 10
		}
		n.state, n.units, n.commitDone = "committed:"+cRun+":vmbr0", nil, true
		return "state=" + n.state + "\nunits:\n", "", 0
	case strings.Contains(cmd, idempotent.TagRevert):
		n.ifaces, n.hosts, n.hookOK, n.units, n.bound = cIfs0, cHost0, false, nil, false
		n.state = "reverted:" + cRun + ":vmbr0"
	case strings.Contains(cmd, idempotent.TagPrune):
	default:
		panic("dhcpNode: unrecognised command " + cmd)
	}
	return "", "", 0
}

func (n *dhcpNode) writes() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	var w []string
	for _, c := range n.cmds {
		if isWriteCmd(c) {
			w = append(w, c)
		}
	}
	return w
}

func (n *dhcpNode) converted() *dhcpNode {
	n.ifaces, _ = idempotent.ConvertInterfaces(cIfs0, "vmbr0")
	n.hook, n.hookOK = idempotent.RenderHook(n.p, cRun, "vmbr0", cFQDN, cShort), true
	n.state, n.bound, n.reloaded = "committed:"+cRun+":vmbr0", true, true
	return n
}

// dhcpSetup starts the fakes and fast virtual time for the Op's loops.
func dhcpSetup(t *testing.T, n *dhcpNode) (rosterPath string, fs *pvefake.SSHServer) {
	t.Helper()
	srv, _ := newRouteFake(t, map[string]string{})
	fs = pvefake.NewSSHServer(t)
	fs.HandleExec(n.exec)
	rosterPath = newTestRosterWithSSHTarget(t, srv, fs)
	t.Setenv(roster.PassphraseEnvVar, rosterPassphrase)
	rootAt(t, fs)
	clock := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	dhcpOpSeams = func(op *idempotent.DHCPEnsure) {
		op.Now = func() time.Time { return clock }
		op.Sleep = func(_ context.Context, d time.Duration) { clock = clock.Add(d) }
		op.RunID = func() string { return cRun }
		op.Resolve = func(context.Context, string) ([]string, error) { return []string{cAddr}, nil }
	}
	t.Cleanup(func() { dhcpOpSeams = nil })
	return rosterPath, fs
}

func TestDHCPEnsure_DryRunWritesNothingAndPrintsThePlan(t *testing.T) {
	n := newDHCPNode()
	path, _ := dhcpSetup(t, n)
	code, out, errOut := runRootArgs("network", "dhcp", "ensure", "--roster", path, "--dry-run", "qa-pve-01", "vmbr0")
	if code != 0 || !strings.Contains(out, "outcome=plan") || !strings.Contains(out, "dry_run=true") || !strings.Contains(out, "plan=") {
		t.Fatalf("exit %d\nstdout %q\nstderr %q", code, out, errOut)
	}
	if w := n.writes(); len(w) != 0 {
		t.Errorf("a dry run wrote: %d commands", len(w))
	}
}

func TestDHCPEnsure_ConvertsAndProves(t *testing.T) {
	n := newDHCPNode()
	path, _ := dhcpSetup(t, n)
	code, out, errOut := runRootArgs("network", "dhcp", "ensure", "--roster", path, "--yes", "qa-pve-01", "vmbr0")
	if code != 0 {
		t.Fatalf("exit %d\nstdout %q\nstderr %q", code, out, errOut)
	}
	for _, w := range []string{"outcome=converted", "changed=true", "fence=committed", "stable=pass", "e1=pass", "e8=pass", "run_id=" + cRun,
		"strategy=systemctl-reload-networking", "reload_status=0", "client_unit=" + cUnitCG} {
		if !strings.Contains(out, w) {
			t.Errorf("stdout lacks %q:\n%s", w, out)
		}
	}
	// idempotent: the second run is a no-op that writes nothing
	n.mu.Lock()
	n.cmds = nil
	n.mu.Unlock()
	code, out, _ = runRootArgs("network", "dhcp", "ensure", "--roster", path, "--yes", "qa-pve-01", "vmbr0")
	if code != 0 || !strings.Contains(out, "outcome=unchanged") || len(n.writes()) != 0 {
		t.Errorf("second run: exit %d, writes %d\n%s", code, len(n.writes()), out)
	}
}

func TestDHCPEnsure_NoTerminalNoYesIsRefusedWithNothingWritten(t *testing.T) {
	n := newDHCPNode()
	path, _ := dhcpSetup(t, n)
	code, out, errOut := runRootArgs("network", "dhcp", "ensure", "--roster", path, "qa-pve-01", "vmbr0")
	if code != 4 || len(n.writes()) != 0 {
		t.Errorf("exit %d writes %d\nstdout %q\nstderr %q", code, len(n.writes()), out, errOut)
	}
}

// Invariant 2 at the verb: every refusal is exit 4 and the node saw no write;
// and the converse, a failure after the first write is never 4.
func TestDHCPEnsure_RefusalsAreExit4WithZeroWrites(t *testing.T) {
	cases := []struct {
		name string
		set  func(*dhcpNode)
		args []string
	}{
		{"second interface", func(n *dhcpNode) { n.state = "committed:" + cRun + ":vmbr1" }, nil},
		{"foreign hook", func(n *dhcpNode) { n.hook, n.hookOK = "#!/bin/sh\n", true }, nil},
		{"ring on the interface", func(n *dhcpNode) {
			n.corosync = "nodelist {\n  node {\n    name: qemu-dev-pve\n    ring0_addr: 10.20.246.50\n  }\n}\n"
		}, nil},
		{"revert pending", func(n *dhcpNode) { n.units = []string{idempotent.RevertUnit(cRun)} }, nil},
		{"vlan-aware", func(n *dhcpNode) {
			n.ifaces = strings.Replace(cIfs0, "bridge-fd 0\n", "bridge-fd 0\n\tbridge-vlan-aware yes\n", 1)
		}, nil},
	}
	for _, c := range cases {
		n := newDHCPNode()
		c.set(n)
		path, _ := dhcpSetup(t, n)
		code, out, errOut := runRootArgs(append([]string{"network", "dhcp", "ensure", "--roster", path, "--yes", "qa-pve-01", "vmbr0"}, c.args...)...)
		if code != 4 || len(n.writes()) != 0 {
			t.Errorf("%s: exit %d writes %d\nstdout %q\nstderr %q", c.name, code, len(n.writes()), out, errOut)
		}
		if !strings.Contains(out, "outcome=refused") {
			t.Errorf("%s: stdout %q lacks outcome=refused", c.name, out)
		}
	}
}

func TestDHCPEnsure_FlagRefusalsHappenBeforeAnyConnection(t *testing.T) {
	for name, args := range map[string][]string{
		"revert-after below the minimum": {"--revert-after", "4m"},
		"bad interface name":             {"--yes"},
		"fqdn with a newline":            {"--fqdn", "a\nb"},
	} {
		n := newDHCPNode()
		path, fs := dhcpSetup(t, n)
		base := fs.Connections() // the roster fixture dialled once to capture the host key
		iface := "vmbr0"
		if name == "bad interface name" {
			iface = "vm br0;reboot"
		}
		code, _, errOut := runRootArgs(append([]string{"network", "dhcp", "ensure", "--roster", path, "qa-pve-01", iface}, args...)...)
		if code != 4 || len(n.cmds) != 0 || fs.Connections() != base {
			t.Errorf("%s: exit %d, commands %d, connections %d (baseline %d)\n%s", name, code, len(n.cmds), fs.Connections(), base, errOut)
		}
	}
	// exactly the minimum is accepted
	n := newDHCPNode()
	path, _ := dhcpSetup(t, n)
	if code, out, errOut := runRootArgs("network", "dhcp", "ensure", "--roster", path, "--yes", "--revert-after", idempotent.DHCPMinRevertAfter().String(), "qa-pve-01", "vmbr0"); code != 0 {
		t.Errorf("minimum: exit %d\n%s\n%s", code, out, errOut)
	}
}

func TestDHCPEnsure_RingWarnsOnEveryRunWithTheFlagAndOnANoOp(t *testing.T) {
	ring := "nodelist {\n  node {\n    name: qemu-dev-pve\n    ring0_addr: 10.20.246.50\n  }\n}\n"
	n := newDHCPNode()
	n.corosync = ring
	path, _ := dhcpSetup(t, n)
	code, _, errOut := runRootArgs("network", "dhcp", "ensure", "--roster", path, "--yes", "--allow-ring-on-dhcp", "qa-pve-01", "vmbr0")
	if code != 0 || !strings.Contains(errOut, "warning: qa-pve-01: corosync ring") {
		t.Fatalf("exit %d stderr %q", code, errOut)
	}
	code, out, errOut := runRootArgs("network", "dhcp", "ensure", "--roster", path, "--yes", "--allow-ring-on-dhcp", "qa-pve-01", "vmbr0")
	if code != 0 || !strings.Contains(out, "outcome=unchanged") || !strings.Contains(errOut, "warning: qa-pve-01: corosync ring") {
		t.Errorf("no-op: exit %d stdout %q stderr %q", code, out, errOut)
	}
}

func TestDHCPEnsure_ExitCodesAfterTheFirstWriteAreNever4(t *testing.T) {
	// the read-back never passes: reverted, exit 1
	n := newDHCPNode()
	n.noBind = true
	path, _ := dhcpSetup(t, n)
	code, out, _ := runRootArgs("network", "dhcp", "ensure", "--roster", path, "--yes", "qa-pve-01", "vmbr0")
	if code != 1 || !strings.Contains(out, "outcome=reverted") || len(n.writes()) == 0 {
		t.Errorf("not converted: exit %d\n%s", code, out)
	}
	// the session never returns: outcome unknown, exit 3
	n = newDHCPNode()
	n.dropReads = true
	path, _ = dhcpSetup(t, n)
	code, out, errOut := runRootArgs("network", "dhcp", "ensure", "--roster", path, "--yes", "qa-pve-01", "vmbr0")
	if code != 3 || !strings.Contains(out, "outcome=unknown") || !strings.Contains(out, "recover=") {
		t.Errorf("unobserved: exit %d\nstdout %q\nstderr %q", code, out, errOut)
	}
	// the final read breaks after the commit: exit 1, never 0, never 4
	n = newDHCPNode()
	n.failFinal = true
	path, _ = dhcpSetup(t, n)
	code, out, _ = runRootArgs("network", "dhcp", "ensure", "--roster", path, "--yes", "qa-pve-01", "vmbr0")
	if code != 1 || !strings.Contains(out, "outcome=converted_unverified") || !strings.Contains(out, "rollback=none") {
		t.Errorf("final read fails: exit %d\n%s", code, out)
	}
}

func TestDHCPEnsure_LockWaitTimeoutIsExit4(t *testing.T) {
	n := newDHCPNode()
	path, _ := dhcpSetup(t, n)
	holdLock(t, path, lock.ObjectKey{TargetID: "qa-pve-01", Kind: "network", ID: "qa-pve-01"})
	code, _, errOut := runRootArgs("network", "dhcp", "ensure", "--roster", path, "--yes", "--lock-wait", "200ms", "qa-pve-01", "vmbr0")
	if code != 4 || len(n.writes()) != 0 {
		t.Errorf("exit %d writes %d\n%s", code, len(n.writes()), errOut)
	}
}

func TestDHCPEnsure_FQDNFlagMustAgreeWithTheNode(t *testing.T) {
	n := newDHCPNode()
	path, _ := dhcpSetup(t, n)
	code, _, errOut := runRootArgs("network", "dhcp", "ensure", "--roster", path, "--yes", "--fqdn", "other.example", "qa-pve-01", "vmbr0")
	if code != 4 || len(n.writes()) != 0 || !strings.Contains(errOut, "--fqdn") {
		t.Errorf("exit %d writes %d\n%s", code, len(n.writes()), errOut)
	}
}

func TestDHCPEnsure_TheNodeLeftConvertedHasTheStateCommittedAndNoUnit(t *testing.T) {
	n := newDHCPNode()
	path, _ := dhcpSetup(t, n)
	if code, _, _ := runRootArgs("network", "dhcp", "ensure", "--roster", path, "--yes", "qa-pve-01", "vmbr0"); code != 0 {
		t.Fatal("not converted")
	}
	if n.state != "committed:"+cRun+":vmbr0" || len(n.units) != 0 {
		t.Errorf("state %q units %v", n.state, n.units)
	}
	if got := n.files[n.p.HookFile()]; got != idempotent.RenderHook(n.p, cRun, "vmbr0", cFQDN, cShort) {
		t.Error("the hook the node got is not the hook that was rendered")
	}
}

// The blocker: two CLI processes pass the preflight on the same node; the
// second's reserve (the first node-side act, under the node lock) is refused,
// and that is exit 4 with nothing written.
func TestDHCPEnsure_LostTheReserveRaceIsExit4WithNothingWritten(t *testing.T) {
	n := newDHCPNode()
	n.raceOnReserve = "applying:20261213T100000Z-aaaaaa:vmbr0"
	path, _ := dhcpSetup(t, n)
	code, out, errOut := runRootArgs("network", "dhcp", "ensure", "--roster", path, "--yes", "qa-pve-01", "vmbr0")
	if code != 4 || n.refusedReserves != 1 || len(n.writes()) != 0 {
		t.Fatalf("exit %d, refused reserves %d, writes %d\nstdout %q\nstderr %q", code, n.refusedReserves, len(n.writes()), out, errOut)
	}
	if !strings.Contains(errOut, "held by applying:20261213T100000Z-aaaaaa:vmbr0") || n.state != "applying:20261213T100000Z-aaaaaa:vmbr0" {
		t.Errorf("stderr %q state %q", errOut, n.state)
	}
}

func TestDHCPEnsure_ReserveReplyLostIsExit3(t *testing.T) {
	n := newDHCPNode()
	n.dropReserve = true
	path, _ := dhcpSetup(t, n)
	code, _, errOut := runRootArgs("network", "dhcp", "ensure", "--roster", path, "--yes", "qa-pve-01", "vmbr0")
	if code != 3 {
		t.Errorf("exit %d\n%s", code, errOut)
	}
}

// the node cannot do `systemctl --no-block reload networking`: a refusal, exit
// 4, before ANY write (the reserve included); the message names the property.
func TestDHCPEnsure_APlanPassRefusalIsExit4WithNothingWritten(t *testing.T) {
	n := newDHCPNode()
	n.netProps = map[string]string{"KillMode": "process"}
	path, _ := dhcpSetup(t, n)
	code, out, errOut := runRootArgs("network", "dhcp", "ensure", "--roster", path, "--yes", "qa-pve-01", "vmbr0")
	if code != 4 || len(n.writes()) != 0 || !strings.Contains(errOut, "KillMode=process") {
		t.Errorf("exit %d writes %d\nstdout %q\nstderr %q", code, len(n.writes()), out, errOut)
	}
}

// --dry-run prints the new strategy's plan line and writes nothing
func TestDHCPEnsure_DryRunPlanNamesTheReloadStrategy(t *testing.T) {
	n := newDHCPNode()
	path, _ := dhcpSetup(t, n)
	code, out, errOut := runRootArgs("network", "dhcp", "ensure", "--roster", path, "--dry-run", "qa-pve-01", "vmbr0")
	if code != 0 || len(n.writes()) != 0 || !strings.Contains(out, "systemctl --no-block reload networking") || strings.Contains(out, "detached ifreload") {
		t.Errorf("exit %d writes %d\nstdout %q\nstderr %q", code, len(n.writes()), out, errOut)
	}
}

// the two additive report keys: absent when not read, present and typed when read
func TestDHCPEnsure_ReportKeysReloadStatusAndClientUnit(t *testing.T) {
	r := dhcpReportOf("t", &idempotent.DHCPEnsure{})
	if r.ReloadStatus != nil || r.ClientUnit != "" {
		t.Errorf("unread keys are present: %+v %q", r.ReloadStatus, r.ClientUnit)
	}
	op := &idempotent.DHCPEnsure{}
	op.Report.ReloadStatusSet, op.Report.ReloadStatus, op.Report.ClientUnit = true, 0, "/system.slice/networking.service"
	r = dhcpReportOf("t", op)
	if r.ReloadStatus == nil || *r.ReloadStatus != 0 || r.ClientUnit != "/system.slice/networking.service" {
		t.Errorf("status 0 must be reported as 0, not dropped: %+v %q", r.ReloadStatus, r.ClientUnit)
	}
}
