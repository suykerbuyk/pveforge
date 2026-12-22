package idempotent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/suykerbuyk/pveforge/internal/sshexec"
)

// fakeNode is a model of a PVE node as the verb sees it: it answers the facts
// command with sectioned output derived from its model, and it applies the
// scripts the Op sends by their tag, as the real scripts would (the real
// scripts are exercised separately, against a real sh and flock, in
// nodedhcp_scripts_test.go). It records every Read and Write in order.
//
// What it cannot show: how a real dhclient, ifreload or sshd behave.
type fakeNode struct {
	t    *testing.T
	p    DHCPPaths
	tree *dhcpTree

	clock    time.Time
	readCost time.Duration

	ifaces, hosts string
	hook          string
	hookExists    bool
	state         string // "" = no state file
	units         []string
	backups       []fakeBackup
	dirsOut       string // the `dirs` section body; "" = both fine
	corosync      string
	ringNames     map[string]string // name -> address, for the ring-names read
	extraArgv     []string          // extra dhclient arguments (an F2 case)

	addr, leaseFixed string
	bound            bool
	preAddr          string
	newAddr          string

	// behaviour knobs
	noBind         bool          // the reload does not produce a lease
	dropAfterBind  int           // this many facts reads fail after the reload
	flipOnRead     int           // the Nth facts read after binding sees another address
	commitRC       int           // forces the commit's exit status
	commitErr      error         // the commit write fails at the transport
	commitDelay    time.Duration // the clock advances this much when the commit is sent
	afterCommit    func(*fakeNode)
	prepWrongSum   bool
	revertNowFails bool
	noSendHostName bool
	noISC          bool
	missingTool    string
	pendingReverts int

	// networking.service, the client process, and the reload's behaviour
	net         fakeNet
	client      clientModel
	reloadMode  string // "", ok, fail, pending, placeholder-active, inactive-after, stale, slow, two-queued
	reloadRC    int    // the reload command's exit status
	reloadErr   error  // the reload command fails at the transport
	slowReads   int
	slowLeft    int
	finalRec    *execRec
	unitCGAfter string // the unit's ControlGroup once the reload ran
	reloads     int
	germanAfter bool // after the reload the node's ExecReload timestamps are German (HAND-WRITTEN fixture)

	// the record
	log          []string // "read:facts", "write:prep", "writefile:<path>", ...
	factsReads   int
	readsAfterBd int
	commitAt     int // index in log of the commit
	pruned       []string
	reserves     int
	sent         []string
}

type fakeBackup struct {
	name     string
	manifest []string
}

const (
	nodeFQDN  = "qemu-dev-pve.lab.quantum.com"
	nodeShort = "qemu-dev-pve"
	oldAddr   = "10.20.246.50"
)

func newFakeNode(t *testing.T) *fakeNode {
	tree := newDHCPTree(t)
	return &fakeNode{
		t: t, p: tree.P, tree: tree,
		clock: time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC), readCost: time.Second,
		ifaces: tIfs0, hosts: tHosts0, addr: oldAddr, preAddr: oldAddr, newAddr: oldAddr,
		commitAt: -1,
		net:      fakeNet{netModel: defaultNet()},
		client:   clientModel{cg: unitCG, start: 987654}, unitCGAfter: unitCG,
	}
}

func (n *fakeNode) argv() string {
	a := []string{"/sbin/dhclient", "-pf", n.p.PidDir + "/dhclient." + tIface + ".pid", "-lf", n.p.LeaseDir + "/dhclient." + tIface + ".leases", tIface}
	return strings.Join(append(a, n.extraArgv...), "\n")
}

func sec(b *strings.Builder, name string, rc int, body string) {
	if body != "" && !strings.HasSuffix(body, "\n") {
		body += "\n" // a command's own last newline, as the real probes print it
	}
	fmt.Fprintf(b, "@@begin %s\n%s\n@@end %s rc=%d\n", name, body, name, rc)
}

func (n *fakeNode) factsOut() string {
	var b strings.Builder
	sec(&b, "interfaces", 0, n.ifaces)
	sec(&b, "hostname", 0, nodeShort)
	sec(&b, "hostname_f", 0, nodeFQDN)
	sec(&b, "hosts", 0, n.hosts)
	own := n.ownHostsAddr()
	sec(&b, "getent", 0, own+" "+nodeFQDN+" "+nodeShort)
	sec(&b, "addr", 0, fmt.Sprintf("2: %s    inet %s/24 brd 10.20.246.255 scope global %s", tIface, n.addr, tIface))
	sec(&b, "link", 0, fmt.Sprintf("2: %s: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\\    link/ether bc:24:11:aa:bb:cc brd ff:ff:ff:ff:ff:ff", tIface))
	// the client's and the networking probes: the REAL script's text over the staged tree
	b.WriteString(n.factsSubset())
	if n.bound {
		fixed := n.leaseFixed
		sec(&b, "lease", 0, fmt.Sprintf("lease {\n  interface \"%s\";\n  fixed-address %s;\n  option dhcp-server-identifier 10.20.246.1;\n  option domain-name \"other.example\";\n  expire 3 2026/12/16 10:00:00;\n}\n", tIface, fixed))
	} else {
		// No client: the pidfile is TRULY absent (stageNet), and the probes' text
		// is what the REAL script prints for that, never a hand-written failure:
		// see TestFacts_NoClient_*.
		sec(&b, "lease", 1, "cat: no such file")
	}
	sec(&b, "now", 0, fmt.Sprint(n.clock.Unix()))
	if n.noSendHostName {
		sec(&b, "dhclientconf", 1, "")
	} else {
		sec(&b, "dhclientconf", 0, "12:send host-name = gethostname();")
	}
	if n.noISC {
		sec(&b, "iscclient", 1, "dpkg-query: no packages found")
	} else {
		sec(&b, "iscclient", 0, "install ok installed")
	}
	if n.hookExists {
		sec(&b, "hook", 0, n.hook)
		sec(&b, "hookstat", 0, "644 root:root")
		sec(&b, "hooksyn", 0, "")
	} else {
		sec(&b, "hook", 1, "cat: no such file")
		sec(&b, "hookstat", 1, "stat: cannot stat")
		sec(&b, "hooksyn", 2, "sh: cannot open")
	}
	if n.state == "" {
		sec(&b, "state", 1, "cat: no such file")
	} else {
		sec(&b, "state", 0, n.state)
	}
	dirs := n.dirsOut
	if dirs == "" {
		dirs = "700 root directory /var/lib/pveforge-dhcp\n700 root directory /root/pveforge-dhcp"
	}
	sec(&b, "dirs", 0, dirs)
	var bk strings.Builder
	for _, x := range n.backups {
		fmt.Fprintf(&bk, "DIR %s\n", x.name)
		if x.manifest == nil {
			bk.WriteString("NOMANIFEST\n")
		}
		for _, l := range x.manifest {
			fmt.Fprintf(&bk, "M %s\n", l)
		}
	}
	sec(&b, "backups", 0, bk.String())
	var us strings.Builder
	for _, u := range n.units {
		fmt.Fprintf(&us, "%s.timer loaded active waiting\n", u)
	}
	sec(&b, "units", 0, us.String())
	sec(&b, "svc", 0, "active\nactive\nactive\nactive")
	sec(&b, "pvesh", 0, "{}")
	sec(&b, "https", 0, "200")
	if n.corosync == "" {
		sec(&b, "corosync", 1, "cat: no such file")
		sec(&b, "corosync_sha", 1, "sha256sum: no such file")
	} else {
		sec(&b, "corosync", 0, n.corosync)
		sec(&b, "corosync_sha", 0, Sha256Hex([]byte(n.corosync))+"  "+n.p.Corosync)
	}
	tools := ""
	if n.missingTool != "" {
		tools = "MISSING " + n.missingTool
	}
	sec(&b, "tools", 0, tools)
	sec(&b, "ssh", 0, "10.0.0.9 5555 "+n.preAddr+" 22")
	return b.String()
}

func (n *fakeNode) ownHostsAddr() string {
	for _, l := range strings.Split(n.hosts, "\n") {
		f := strings.Fields(l)
		for _, w := range f[min(1, len(f)):] {
			if w == nodeFQDN || w == nodeShort {
				return f[0]
			}
		}
	}
	return ""
}

func (n *fakeNode) setOwnHosts(addr string) {
	var out []string
	done := false
	for _, l := range strings.Split(strings.TrimRight(n.hosts, "\n"), "\n") {
		f := strings.Fields(l)
		own := false
		for _, w := range f[min(1, len(f)):] {
			if w == nodeFQDN || w == nodeShort {
				own = true
			}
		}
		if own {
			if !done {
				out = append(out, addr+" "+nodeFQDN+" "+nodeShort)
				done = true
			}
			continue
		}
		out = append(out, l)
	}
	n.hosts = strings.Join(out, "\n") + "\n"
}

// converted makes the node look like one that was converted earlier, with the
// hook installed and the state committed for run (the no-op case).
func (n *fakeNode) converted(run string) {
	n.ifaces, _ = ConvertInterfaces(tIfs0, tIface)
	n.hook, n.hookExists = RenderHook(n.p, run, tIface, nodeFQDN, nodeShort), true
	n.state = "committed:" + run + ":" + tIface
	n.bound, n.leaseFixed = true, n.addr
	n.net.cg, n.client.cg = unitCG, unitCG
	n.net.rec = execRec{start: stamp(n.clock.Add(-time.Hour)), stop: stamp(n.clock.Add(-time.Hour + time.Second)), code: "exited", status: "0"}
}

func (n *fakeNode) result(out string, rc int) (NodeResult, error) {
	return NodeResult{Stdout: out, ExitCode: rc}, nil
}

func (n *fakeNode) Read(_ context.Context, cmd string) (NodeResult, error) {
	switch {
	case strings.Contains(cmd, TagFacts):
		n.log = append(n.log, "read:facts")
		n.factsReads++
		if n.reloads > 0 {
			n.tickReload()
		}
		n.clock = n.clock.Add(n.readCost)
		if n.bound && n.dropAfterBind > 0 {
			n.dropAfterBind--
			return NodeResult{}, errors.New("connection reset by peer")
		}
		if n.bound {
			n.readsAfterBd++
			if n.flipOnRead > 0 && n.readsAfterBd == n.flipOnRead {
				saved := n.addr
				n.addr = "10.20.246.88"
				defer func() { n.addr = saved }()
			}
		}
		return n.result(n.factsOut(), 0)
	case strings.Contains(cmd, TagReserve):
		// The REAL reserve script, run with sh and flock against a temporary tree
		// holding this node's state: the model does not re-implement the check.
		if n.state == "" {
			_ = os.Remove(n.tree.P.State())
		} else {
			n.tree.setState(n.state)
		}
		out, errOut, rc := n.tree.runRaw(cmd)
		if rc == 0 {
			n.log = append(n.log, "read:reserve-accepted")
			n.state = strings.TrimSpace(n.tree.read(n.tree.P.State()))
			n.reserves++
		} else {
			n.log = append(n.log, "read:reserve-refused")
		}
		return NodeResult{Stdout: out, Stderr: errOut, ExitCode: rc}, nil
	case strings.Contains(cmd, TagRingDNS):
		n.log = append(n.log, "read:ring-names")
		var b strings.Builder
		for name, a := range n.ringNames {
			fmt.Fprintf(&b, "@@name %s\n%s %s\n", name, a, name)
		}
		return n.result(b.String(), 0)
	}
	n.t.Fatalf("fakeNode.Read: unrecognised command %.80q", cmd)
	return NodeResult{}, nil
}

func (n *fakeNode) Write(_ context.Context, cmd string) (NodeResult, error) {
	n.sent = append(n.sent, cmd)
	switch {
	case strings.Contains(cmd, TagPrep):
		n.log = append(n.log, "write:prep")
		ifs, hs := Sha256Hex([]byte(n.ifaces)), Sha256Hex([]byte(n.hosts))
		if n.prepWrongSum {
			hs = strings.Repeat("0", 64)
		}
		return n.result(fmt.Sprintf("%s  %s/interfaces\n%s  %s/hosts\n", ifs, n.runDirOf(cmd), hs, n.runDirOf(cmd)), 0)
	case strings.Contains(cmd, TagArm):
		n.log = append(n.log, "write:arm")
		n.units = append(n.units, RevertUnit(n.runOf(cmd)))
		return n.result("", 0)
	case strings.Contains(cmd, TagRelease):
		n.log = append(n.log, "write:release")
		if n.state == "applying:"+n.runOf(cmd)+":"+tIface {
			n.state = "reverted:" + n.runOf(cmd) + ":" + tIface
		}
		return n.result("", 0)
	case strings.Contains(cmd, TagReload):
		n.log = append(n.log, "write:reload")
		n.reloads++
		if n.reloadErr != nil && errors.Is(n.reloadErr, sshexec.ErrNoCommandSent) {
			return NodeResult{}, n.reloadErr // never sent: the node did nothing
		}
		if n.reloadRC != 0 {
			return NodeResult{Stderr: "Job type reload is not applicable for unit networking.service.", ExitCode: n.reloadRC}, nil
		}
		n.onReload() // a transport error after the send (reloadErr) is the same reload, with a dead session
		if !n.noBind {
			n.bound, n.addr, n.leaseFixed = true, n.newAddr, n.newAddr
			if n.hookExists && (strings.HasPrefix(n.state, "applying:") || strings.HasPrefix(n.state, "committed:")) {
				n.setOwnHosts(n.newAddr)
			}
		}
		if n.reloadErr != nil {
			return NodeResult{}, n.reloadErr
		}
		return n.result("", 0)
	case strings.Contains(cmd, TagCommit):
		n.commitAt = len(n.log)
		n.log = append(n.log, "write:commit")
		n.clock = n.clock.Add(n.commitDelay)
		if n.commitErr != nil {
			return NodeResult{}, n.commitErr
		}
		if n.commitRC != 0 {
			return n.result("state="+n.state+"\n", n.commitRC)
		}
		run := n.runOf(cmd)
		if n.state != "applying:"+run+":"+tIface {
			return n.result("state="+n.state+"\n", 10)
		}
		n.state = "committed:" + run + ":" + tIface
		n.units = nil
		if n.afterCommit != nil {
			n.afterCommit(n)
		}
		return n.result("state="+n.state+"\nunits:\n", 0)
	case strings.Contains(cmd, TagRevert):
		n.log = append(n.log, "write:revert-now")
		if n.revertNowFails {
			return n.result("", 1)
		}
		run := n.runOf(cmd)
		n.ifaces, n.hosts, n.hookExists = tIfs0, tHosts0, false
		n.state = "reverted:" + run + ":" + tIface
		n.units = nil
		n.bound = false
		n.addr = n.preAddr
		return n.result("", 0)
	case strings.Contains(cmd, TagPrune):
		n.log = append(n.log, "write:prune")
		for _, b := range n.backups {
			if strings.Contains(cmd, b.name) {
				n.pruned = append(n.pruned, b.name)
			}
		}
		return n.result("", 0)
	}
	n.t.Fatalf("fakeNode.Write: unrecognised command %.80q", cmd)
	return NodeResult{}, nil
}

func (n *fakeNode) WriteFile(_ context.Context, path string, content []byte, mode string) error {
	n.log = append(n.log, "writefile:"+path)
	switch path {
	case n.p.HookFile():
		n.hook, n.hookExists = string(content), true
	case n.p.Interfaces:
		n.ifaces = string(content)
	}
	return nil
}

func (n *fakeNode) Redial(context.Context) error { n.log = append(n.log, "redial"); return nil }

func (n *fakeNode) runOf(cmd string) string {
	for _, w := range strings.FieldsFunc(cmd, func(r rune) bool { return r == '/' || r == ' ' || r == '\'' || r == ':' || r == '\n' }) {
		if ValidRunID(w) {
			return w
		}
		if strings.HasPrefix(w, "pveforge-dhcp-revert-") && ValidRunID(strings.TrimPrefix(w, "pveforge-dhcp-revert-")) {
			return strings.TrimPrefix(w, "pveforge-dhcp-revert-")
		}
	}
	n.t.Fatalf("no run id in %.100q", cmd)
	return ""
}

func (n *fakeNode) runDirOf(cmd string) string { return n.p.RunDir(n.runOf(cmd)) }

func (n *fakeNode) wrote() []string {
	var w []string
	for _, l := range n.log {
		if strings.HasPrefix(l, "write:") || strings.HasPrefix(l, "writefile:") {
			w = append(w, l)
		}
	}
	return w
}

func (n *fakeNode) op() *DHCPEnsure {
	return &DHCPEnsure{
		ReserveInPreflight: true,
		Shell:              n, Iface: tIface, RevertAfter: 300 * time.Second, Paths: n.p,
		Now:   func() time.Time { return n.clock },
		Sleep: func(_ context.Context, d time.Duration) { n.clock = n.clock.Add(d) },
		RunID: func() string { return tRun },
		Resolve: func(context.Context, string) ([]string, error) {
			return []string{n.addr}, nil
		},
	}
}

// ensure is Run's contract in miniature: Read, then (unless satisfied)
// Preflight, then Apply. It reports which step ended it.
func ensure(ctx context.Context, op *DHCPEnsure) (step string, err error) {
	if _, err := op.Read(ctx); err != nil {
		return "read", err
	}
	if op.Satisfied("") {
		return "satisfied", nil
	}
	if err := op.Preflight(ctx); err != nil {
		return "preflight", err
	}
	return "apply", op.Apply(ctx)
}

// expectOf pulls the expected state out of a reserve command: the quoted
// operand of `[ "$cur" != '<expect>' ]`.
func (n *fakeNode) expectOf(cmd string) string {
	const key = `"$cur" != '`
	i := strings.Index(cmd, key)
	if i < 0 {
		n.t.Fatalf("no expected state in %.200q", cmd)
	}
	rest := cmd[i+len(key):]
	return rest[:strings.Index(rest, "'")]
}
