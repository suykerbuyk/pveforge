package idempotent

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/suykerbuyk/pveforge/internal/dispatch"
)

var bg = context.Background()

func mustIdx(t *testing.T, log []string, what string) int {
	t.Helper()
	i := slices.Index(log, what)
	if i < 0 {
		t.Fatalf("%q never happened; log %v", what, log)
	}
	return i
}

// ---- invariant 1: no success without the post-commit final read and the fence ----

func TestEnsure_HappyPathOrderAndProof(t *testing.T) {
	n := newFakeNode(t)
	op := n.op()
	step, err := ensure(bg, op)
	if step != "apply" || err != nil {
		t.Fatalf("step %s err %v", step, err)
	}
	r := op.Report
	if r.Outcome != "converted" || r.Fence != "committed" || !r.Changed || r.Stable != CheckPass || r.Rollback != "" {
		t.Errorf("report = %+v", r)
	}
	want := []string{"write:prep", "writefile:" + n.p.RevertScript(tRun), "writefile:" + n.p.Manifest(tRun), "write:arm",
		"writefile:" + n.p.HookFile(), "writefile:" + n.p.Interfaces, "write:reload"}
	if got := n.wrote(); !slices.Equal(got[:len(want)], want) {
		t.Errorf("write order:\n got  %v\n want %v", got[:len(want)], want)
	}
	// the reserve is the first node-side act, before the backup
	if n.log[1] != "read:reserve-accepted" || n.log[2] != "write:prep" {
		t.Errorf("the reserve must come first, then the backup: %v", n.log[:4])
	}
	// the final read is a facts read made AFTER the commit, on a fresh connection
	c := mustIdx(t, n.log, "write:commit")
	after := n.log[c+1:]
	if len(after) < 2 || after[0] != "redial" || after[1] != "read:facts" {
		t.Errorf("after the commit the log is %v: want a redial, then a facts read", after)
	}
	if n.state != "committed:"+tRun+":"+tIface || len(n.units) != 0 {
		t.Errorf("node state %q units %v", n.state, n.units)
	}
	if r.DNS == "" || r.Prune == "" {
		t.Errorf("dns %q prune %q", r.DNS, r.Prune)
	}
	// idempotent: the converted node is satisfied and a second run writes nothing
	n2 := newFakeNode(t)
	n2.converted(tRun)
	op2 := n2.op()
	if step, err := ensure(bg, op2); step != "satisfied" || err != nil || len(n2.wrote()) != 0 {
		t.Errorf("no-op run: step %s err %v wrote %v", step, err, n2.wrote())
	}
}

func TestEnsure_NoSuccessWithoutAPassingFinalRead(t *testing.T) {
	// The final read (after the commit) fails a check each way a read can fail.
	breaks := map[string]func(*fakeNode){
		"hosts line wrong":  func(n *fakeNode) { n.setOwnHosts("10.9.9.9") },
		"lease gone":        func(n *fakeNode) { n.leaseFixed = "10.1.1.1" },
		"state not held":    func(n *fakeNode) { n.state = "applying:" + tRun + ":" + tIface },
		"interfaces static": func(n *fakeNode) { n.ifaces = tIfs0 },
	}
	for name, brk := range breaks {
		n := newFakeNode(t)
		n.afterCommit = brk
		op := n.op()
		_, err := ensure(bg, op)
		if err == nil {
			t.Errorf("%s: the run succeeded though the final read does not pass", name)
			continue
		}
		if op.Report.Outcome != "converted_unverified" || op.Report.Rollback != "none" || len(op.Report.Recover) == 0 {
			t.Errorf("%s: report outcome %q rollback %q recover %v", name, op.Report.Outcome, op.Report.Rollback, op.Report.Recover)
		}
		if slices.Contains(n.log, "write:revert-now") {
			t.Errorf("%s: a failure AFTER the commit must not roll back automatically", name)
		}
	}
}

func TestEnsure_FenceNotProvenIsNeverSuccess(t *testing.T) {
	// the revert unit is still listed after the commit
	n := newFakeNode(t)
	n.afterCommit = func(n *fakeNode) { n.units = []string{RevertUnit(tRun)} }
	op := n.op()
	if _, err := ensure(bg, op); err == nil || op.Report.Fence == "committed" {
		t.Errorf("err %v fence %q: a surviving revert unit must fail the run", err, op.Report.Fence)
	}
}

func TestEnsure_FinalReadUnavailableIsExit3NotSuccess(t *testing.T) {
	n := newFakeNode(t)
	n.afterCommit = func(n *fakeNode) { n.dropAfterBind = 1000 }
	op := n.op()
	_, err := ensure(bg, op)
	if !IsDHCPUnknown(err) || op.Report.Rollback != "none" {
		t.Errorf("err %v unknown=%t rollback %q", err, IsDHCPUnknown(err), op.Report.Rollback)
	}
}

// FinalOK and SameMoment, called directly, both directions.
func TestFinalOK_Direct(t *testing.T) {
	var pass, fail DHCPChecks
	for i := range pass.E {
		pass.E[i] = CheckPass
		fail.E[i] = CheckPass
	}
	fail.E[5] = CheckFail
	unread := pass
	unread.E[2] = CheckUnread
	for _, c := range []struct {
		name  string
		ck    DHCPChecks
		fence bool
		want  bool
	}{{"all pass, fenced", pass, true, true}, {"all pass, fence unproven", pass, false, false}, {"one fail, fenced", fail, true, false},
		{"one unread, fenced", unread, true, false}, {"one fail, unfenced", fail, false, false}} {
		if got := FinalOK(c.ck, c.fence); got != c.want {
			t.Errorf("%s: FinalOK = %t", c.name, got)
		}
	}
}

func TestSameMoment_Direct(t *testing.T) {
	a, b := newFakeNode(t), newFakeNode(t)
	a.converted(tRun)
	b.converted(tRun)
	fa, fb := ParseDHCPFacts(a.factsOut()), ParseDHCPFacts(b.factsOut())
	if !SameMoment(fa, fb, tIface, nodeFQDN, nodeShort) {
		t.Error("identical reads are not the same moment")
	}
	b.addr = "10.20.246.88"
	if SameMoment(fa, ParseDHCPFacts(b.factsOut()), tIface, nodeFQDN, nodeShort) {
		t.Error("a different address is the same moment")
	}
	b.addr, b.leaseFixed = a.addr, "10.20.246.88"
	if SameMoment(fa, ParseDHCPFacts(b.factsOut()), tIface, nodeFQDN, nodeShort) {
		t.Error("a different lease fixed-address is the same moment")
	}
	b.leaseFixed = a.leaseFixed
	b.setOwnHosts("10.20.246.99")
	if SameMoment(fa, ParseDHCPFacts(b.factsOut()), tIface, nodeFQDN, nodeShort) {
		t.Error("a different own-name hosts line is the same moment")
	}
}

// ---- invariant 8 (F1): the stability pass ----

func TestEnsure_StabilityMismatchReverts(t *testing.T) {
	n := newFakeNode(t)
	n.newAddr = "10.20.246.77"
	n.flipOnRead = 3 // the completion wait reads once, the first settle read passes; the next sees another address
	op := n.op()
	_, err := ensure(bg, op)
	if err == nil || op.Report.Outcome != "reverted" || op.Report.Stable != CheckFail {
		t.Fatalf("err %v outcome %q stable %q", err, op.Report.Outcome, op.Report.Stable)
	}
	if slices.Contains(n.log, "write:commit") {
		t.Error("committed despite an unstable address")
	}
	if n.state != "reverted:"+tRun+":"+tIface {
		t.Errorf("state %q", n.state)
	}
}

// ---- F3: the budget ----

func TestBudget_SumAndBoundary(t *testing.T) {
	sum := DHCPPhaseApply + DHCPPhaseReconnect + DHCPPhaseRead + DHCPPhaseStable + DHCPPhaseCommit + DHCPMargin
	if sum != 245*time.Second || DHCPMinRevertAfter() != 245*time.Second {
		t.Errorf("budget sum %s min %s, want 245s", sum, DHCPMinRevertAfter())
	}
	if DHCPDefaultRevertAfter != 300*time.Second {
		t.Errorf("default %s", DHCPDefaultRevertAfter)
	}
	// invariant 9, directly: below the minimum is refused, the minimum is not
	if CheckRevertAfter(DHCPMinRevertAfter()-time.Second) == nil {
		t.Error("one second below the minimum was accepted")
	}
	if err := CheckRevertAfter(DHCPMinRevertAfter()); err != nil {
		t.Errorf("exactly the minimum refused: %v", err)
	}
	if CheckRevertAfter(0) == nil || CheckRevertAfter(-time.Minute) == nil {
		t.Error("zero or negative accepted")
	}
	// CommitAllowed: the margin must remain
	ra := 300 * time.Second
	limit := ra - DHCPPhaseCommit - DHCPMargin
	if !CommitAllowed(limit, ra) || CommitAllowed(limit+time.Nanosecond, ra) {
		t.Errorf("CommitAllowed boundary wrong at %s", limit)
	}
	if !CommitAllowed(0, ra) || CommitAllowed(ra, ra) {
		t.Error("CommitAllowed at the extremes")
	}
}

func TestEnsure_BudgetSpentRevertsWithoutCommit(t *testing.T) {
	n := newFakeNode(t)
	n.readCost = 150 * time.Second // each read eats the budget
	op := n.op()
	_, err := ensure(bg, op)
	if err == nil || slices.Contains(n.log, "write:commit") || op.Report.Outcome != "reverted" {
		t.Errorf("err %v outcome %q log %v", err, op.Report.Outcome, n.log)
	}
}

// ---- invariant 9 through the Op: below the minimum is a refusal before any write ----

func TestEnsure_RevertAfterBelowMinimumRefusedBeforeAnyWrite(t *testing.T) {
	n := newFakeNode(t)
	op := n.op()
	op.RevertAfter = DHCPMinRevertAfter() - time.Second
	step, err := ensure(bg, op)
	if step != "preflight" || err == nil || len(n.wrote()) != 0 {
		t.Errorf("step %s err %v wrote %v", step, err, n.wrote())
	}
	n2 := newFakeNode(t)
	op2 := n2.op()
	op2.RevertAfter = DHCPMinRevertAfter()
	if step, err := ensure(bg, op2); err != nil || step != "apply" {
		t.Errorf("exactly the minimum: %s %v", step, err)
	}
}

// ---- invariant 3 (commit side): a lost race is reverted, not success ----

func TestEnsure_CommitRefusedAndNothingReadBackIsExit3(t *testing.T) {
	n := newFakeNode(t)
	n.commitRC = 10 // refused; the node's state still says applying, so no 'reverted' is ever read back
	op := n.op()
	_, err := ensure(bg, op)
	if err == nil || !IsDHCPUnknown(err) {
		t.Errorf("a refused commit with no reverted state read back must be exit 3, got %v", err)
	}
}

func TestEnsure_CommitRaceLostAndRevertedIsAFailureNotUnknown(t *testing.T) {
	n := newFakeNode(t)
	n.commitRC = 10
	op := n.op()
	op.Read(bg)
	_ = op.Preflight(bg)
	// flip the node to reverted as the commit is refused
	op.Shell = &revertWins{fakeNode: n}
	err := op.Apply(bg)
	if err == nil || IsDHCPUnknown(err) || op.Report.Outcome != "reverted" {
		t.Errorf("err %v unknown=%t outcome %q", err, IsDHCPUnknown(err), op.Report.Outcome)
	}
}

type revertWins struct{ *fakeNode }

func (r *revertWins) Write(ctx context.Context, cmd string) (NodeResult, error) {
	res, err := r.fakeNode.Write(ctx, cmd)
	if strings.Contains(cmd, TagCommit) {
		r.ifaces, r.hosts, r.hookExists, r.units = tIfs0, tHosts0, false, nil
		r.state = "reverted:" + tRun + ":" + tIface
	}
	return res, err
}

func TestEnsure_CommitTransportErrorIsUnknown(t *testing.T) {
	n := newFakeNode(t)
	n.commitErr = errors.New("connection lost")
	op := n.op()
	_, err := ensure(bg, op)
	if !IsDHCPUnknown(err) || len(op.Report.Recover) == 0 {
		t.Errorf("err %v", err)
	}
}

// ---- failure to read back: revert, or unknown ----

func TestEnsure_ReadBackNeverPassesReverts(t *testing.T) {
	n := newFakeNode(t)
	n.noBind = true
	op := n.op()
	_, err := ensure(bg, op)
	if err == nil || IsDHCPUnknown(err) || op.Report.Outcome != "reverted" || slices.Contains(n.log, "write:commit") {
		t.Errorf("err %v outcome %q", err, op.Report.Outcome)
	}
}

func TestEnsure_SessionNeverReturnsIsUnknown(t *testing.T) {
	n := newFakeNode(t)
	n.dropAfterBind = 1 << 20
	op := n.op()
	_, err := ensure(bg, op)
	if !IsDHCPUnknown(err) || op.Report.Outcome != "unknown" || len(op.Report.Recover) == 0 {
		t.Errorf("err %v outcome %q", err, op.Report.Outcome)
	}
}

func TestEnsure_RevertNowFailingIsUnknown(t *testing.T) {
	n := newFakeNode(t)
	n.noBind, n.revertNowFails = true, true
	op := n.op()
	_, err := ensure(bg, op)
	if !IsDHCPUnknown(err) {
		t.Errorf("err %v", err)
	}
}

func TestEnsure_BackupMismatchStopsBeforeTheRevertIsArmed(t *testing.T) {
	n := newFakeNode(t)
	n.prepWrongSum = true
	op := n.op()
	_, err := ensure(bg, op)
	if err == nil || slices.Contains(n.log, "write:arm") || slices.Contains(n.log, "write:reload") {
		t.Errorf("err %v log %v", err, n.log)
	}
}

// ---- invariants 2 and 5 and 6: refusals, each with ZERO writes ----

func TestPreflight_RefusalsWriteNothing(t *testing.T) {
	cases := []struct {
		name string
		set  func(*fakeNode)
		want string
	}{
		{"second interface, committed", func(n *fakeNode) { n.state = "committed:" + tRun2 + ":vmbr1" }, "vmbr1"},
		{"second interface, applying", func(n *fakeNode) { n.state = "applying:" + tRun2 + ":vmbr1" }, "vmbr1"},
		{"second interface, reverting", func(n *fakeNode) { n.state = "reverting:" + tRun2 + ":vmbr1" }, "vmbr1"},
		{"a revert that stopped part-way (F-a), same interface", func(n *fakeNode) { n.state = "reverting:" + tRun2 + ":" + tIface }, "revert.sh"},
		{"unparseable state", func(n *fakeNode) { n.state = "garbage" }, "does not hold <phase>:<run>:<iface>"},
		{"foreign hook", func(n *fakeNode) { n.hook, n.hookExists = "#!/bin/sh\necho mine\n", true }, "never overwritten"},
		{"state dir mode 755", func(n *fakeNode) {
			n.dirsOut = "755 root directory /var/lib/pveforge-dhcp\n700 root directory /root/pveforge-dhcp"
		}, "pveforge-dhcp"},
		{"backup root not owned by root", func(n *fakeNode) { n.dirsOut = "700 johns directory /root/pveforge-dhcp" }, "johns"},
		{"backup root is a symlink", func(n *fakeNode) { n.dirsOut = "700 root symbolic link /root/pveforge-dhcp" }, "symbolic"},
		{"a revert pending", func(n *fakeNode) { n.units = []string{RevertUnit(tRun2)} }, "still pending or retrying on the node"},
		{"no send host-name", func(n *fakeNode) { n.noSendHostName = true }, "send host-name"},
		{"no isc client", func(n *fakeNode) { n.noISC = true }, "isc-dhcp-client"},
		{"missing tool", func(n *fakeNode) { n.missingTool = "flock" }, "flock"},
		{"ring on the interface", func(n *fakeNode) { n.corosync = ringConf(oldAddr) }, "corosync"},
		{"running client with another argv", func(n *fakeNode) { n.bound, n.extraArgv, n.leaseFixed = true, []string{"-cf", "/tmp/x.conf"}, oldAddr }, "argv"},
		{"vlan-aware bridge", func(n *fakeNode) {
			n.ifaces = strings.Replace(tIfs0, "bridge-fd 0\n", "bridge-fd 0\n\tbridge-vlan-aware yes\n", 1)
		}, "bridge-vlan-aware"},
	}
	for _, c := range cases {
		n := newFakeNode(t)
		c.set(n)
		op := n.op()
		step, err := ensure(bg, op)
		if step != "preflight" || err == nil {
			t.Errorf("%s: step %s err %v: want a preflight refusal", c.name, step, err)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v does not mention %q", c.name, err, c.want)
		}
		if w := n.wrote(); len(w) != 0 {
			t.Errorf("%s: wrote %v before refusing", c.name, w)
		}
	}
}

func ringConf(addr string) string {
	return "nodelist {\n  node {\n    name: " + nodeShort + "\n    nodeid: 1\n    ring0_addr: " + addr + "\n  }\n  node {\n    name: other\n    nodeid: 2\n    ring0_addr: 10.20.246.51\n  }\n}\n"
}

func TestPreflight_SecondInterfaceNamesTheOtherInterface(t *testing.T) {
	n := newFakeNode(t)
	n.state = "committed:" + tRun2 + ":vmbr1"
	_, err := ensure(bg, n.op())
	if err == nil || !strings.Contains(err.Error(), "vmbr1") || !strings.Contains(err.Error(), "vmbr0") {
		t.Errorf("err %v must name the managed interface and the requested one", err)
	}
}

func TestPreflight_ReadOnlyOnReadyNode(t *testing.T) {
	// a revert in a 'reverted' phase, the same interface or another, is not a block
	for _, st := range []string{"reverted:" + tRun2 + ":vmbr1", "reverted:" + tRun2 + ":vmbr0", "committed:" + tRun2 + ":vmbr0"} {
		n := newFakeNode(t)
		n.state = st
		if step, err := ensure(bg, n.op()); err != nil || step != "apply" {
			t.Errorf("state %s: %s %v", st, step, err)
		}
	}
}

// CheckSecondIface, called directly, both directions.
func TestCheckSecondIface_Direct(t *testing.T) {
	mk := func(ph, ifc string) DHCPState { return DHCPState{Phase: ph, Run: tRun, Iface: ifc} }
	cases := []struct {
		name    string
		st      DHCPState
		present bool
		perr    error
		iface   string
		refuse  bool
		units   int
	}{
		{"no state", DHCPState{}, false, nil, "vmbr0", false, 0},
		{"same interface, committed", mk(DHCPCommitted, "vmbr0"), true, nil, "vmbr0", false, 0},
		{"other interface, committed", mk(DHCPCommitted, "vmbr1"), true, nil, "vmbr0", true, 0},
		{"other interface, applying", mk(DHCPApplying, "vmbr1"), true, nil, "vmbr0", true, 0},
		{"other interface, reverting", mk(DHCPReverting, "vmbr1"), true, nil, "vmbr0", true, 0},
		{"other interface, reverted", mk(DHCPReverted, "vmbr1"), true, nil, "vmbr0", false, 0},
		{"unparseable", DHCPState{}, true, errors.New("bad"), "vmbr0", true, 0},
		{"same interface, reverting, no unit left (F-a)", mk(DHCPReverting, "vmbr0"), true, nil, "vmbr0", true, 0},
		{"same interface, reverting, a unit remains", mk(DHCPReverting, "vmbr0"), true, nil, "vmbr0", false, 1},
		{"same interface, reverted", mk(DHCPReverted, "vmbr0"), true, nil, "vmbr0", false, 0},
	}
	for _, c := range cases {
		err := CheckSecondIface(c.st, c.present, c.perr, c.iface, "/x/node.state", "/x/revert.sh", c.units)
		if (err != nil) != c.refuse {
			t.Errorf("%s: err %v, want refuse=%t", c.name, err, c.refuse)
		}
	}
}

func TestCheckHookOwnershipAndDirs_Direct(t *testing.T) {
	if CheckHookOwnership("", false, "/h") != nil {
		t.Error("an absent hook refused")
	}
	if CheckHookOwnership(HookHeader+"\nbody\n", true, "/h") != nil {
		t.Error("our own hook refused")
	}
	if CheckHookOwnership("#!/bin/sh\n", true, "/h") == nil || CheckHookOwnership("", true, "/h") == nil {
		t.Error("a foreign or empty existing file accepted")
	}
	if CheckPrivateDirs(nil) != nil || CheckPrivateDirs([]string{"/x (mode 755)"}) == nil {
		t.Error("CheckPrivateDirs wrong")
	}
	f := func(dirs string) []string {
		n := newFakeNode(t)
		n.dirsOut = dirs
		return ParseDHCPFacts(n.factsOut()).BadPrivateDirs()
	}
	if len(f("700 root directory /a\n700 root directory /b")) != 0 {
		t.Error("good dirs flagged")
	}
	if len(f("stat: cannot statx '/a': No such file or directory")) != 0 {
		t.Error("an absent dir flagged")
	}
	for _, bad := range []string{"755 root directory /a", "700 bob directory /a", "700 root symbolic link /a", "700 root regular file /a", "770 root directory /a", "0 root directory /a"} {
		if len(f(bad)) != 1 {
			t.Errorf("%q not flagged", bad)
		}
	}
}

// ---- invariant 10: cluster rings ----

func TestRings_RefuseWithoutFlagWarnWithIt_AndOnANoOp(t *testing.T) {
	// refuse
	n := newFakeNode(t)
	n.corosync = ringConf(oldAddr)
	op := n.op()
	if step, err := ensure(bg, op); step != "preflight" || err == nil || len(n.wrote()) != 0 || len(op.Report.RingOnIface) == 0 {
		t.Fatalf("no flag: step %s err %v", step, err)
	}
	// allowed: proceeds, and warns
	n = newFakeNode(t)
	n.corosync = ringConf(oldAddr)
	op = n.op()
	op.AllowRing = true
	if step, err := ensure(bg, op); step != "apply" || err != nil {
		t.Fatalf("with flag: %s %v", step, err)
	}
	if !warnsRing(op.Report.Warnings) {
		t.Errorf("no ring warning with the flag: %v", op.Report.Warnings)
	}
	// a no-op still warns
	n = newFakeNode(t)
	n.corosync = ringConf(oldAddr)
	n.converted(tRun)
	op = n.op()
	op.AllowRing = true
	if step, err := ensure(bg, op); step != "satisfied" || err != nil || len(n.wrote()) != 0 || !warnsRing(op.Report.Warnings) {
		t.Errorf("no-op: step %s err %v wrote %v warnings %v", step, err, n.wrote(), op.Report.Warnings)
	}
	// a ring on another interface neither refuses nor warns
	n = newFakeNode(t)
	n.corosync = ringConf("192.168.9.9")
	op = n.op()
	if step, err := ensure(bg, op); step != "apply" || err != nil || warnsRing(op.Report.Warnings) {
		t.Errorf("ring elsewhere: %s %v %v", step, err, op.Report.Warnings)
	}
	// a ring named, not numbered, is resolved on the node
	n = newFakeNode(t)
	n.corosync = ringConf("ring.lab.example")
	n.ringNames = map[string]string{"ring.lab.example": oldAddr}
	if step, err := ensure(bg, n.op()); step != "preflight" || err == nil {
		t.Errorf("named ring on the interface: %s %v", step, err)
	}
}

func warnsRing(w []string) bool {
	for _, s := range w {
		if strings.Contains(s, "corosync ring") {
			return true
		}
	}
	return false
}

func TestCheckRing_Direct(t *testing.T) {
	for _, c := range []struct {
		rings  []string
		allow  bool
		refuse bool
	}{{nil, false, false}, {nil, true, false}, {[]string{"10.0.0.1"}, false, true}, {[]string{"10.0.0.1"}, true, false}} {
		if err := CheckRing(c.rings, c.allow, "vmbr0"); (err != nil) != c.refuse {
			t.Errorf("rings %v allow %t: %v", c.rings, c.allow, err)
		}
	}
}

// ---- invariant 7: pruning never removes a directory without an owning manifest ----

func owned(run string) fakeBackup {
	return fakeBackup{run, []string{"command=" + DHCPManifestCommand, "run=" + run}}
}

func TestPruneSet_Direct(t *testing.T) {
	runs := []string{"20261201T000000Z-aaaaaa", "20261202T000000Z-bbbbbb", "20261203T000000Z-cccccc", "20261204T000000Z-dddddd", "20261205T000000Z-eeeeee"}
	var all []Backup
	for _, r := range runs {
		all = append(all, Backup{Name: r, Manifest: []string{"command=" + DHCPManifestCommand, "run=" + r}, Has: true})
	}
	got := PruneSet(all, 3, "20261206T000000Z-ffffff")
	if !slices.Equal(got, runs[:2]) {
		t.Errorf("PruneSet = %v, want the two oldest", got)
	}
	// never the current run, even if old
	if got := PruneSet(all, 3, runs[0]); !slices.Equal(got, runs[1:2]) {
		t.Errorf("current run pruned: %v", got)
	}
	// a directory without a manifest, with another command, with another run, or a non-run name
	foreign := []Backup{
		{Name: "20261101T000000Z-111111"},
		{Name: "20261102T000000Z-222222", Manifest: []string{"command=something else", "run=20261102T000000Z-222222"}, Has: true},
		{Name: "20261103T000000Z-333333", Manifest: []string{"command=" + DHCPManifestCommand, "run=20261199T000000Z-999999"}, Has: true},
		{Name: "my-precious-notes", Manifest: []string{"command=" + DHCPManifestCommand, "run=my-precious-notes"}, Has: true},
		{Name: "../etc", Manifest: []string{"command=" + DHCPManifestCommand, "run=../etc"}, Has: true},
	}
	if got := PruneSet(append(foreign, all...), 3, "x"); !slices.Equal(got, runs[:2]) {
		t.Errorf("a foreign directory entered the prune set: %v", got)
	}
	if got := PruneSet(foreign, 0, "x"); len(got) != 0 {
		t.Errorf("only foreign directories, keep 0: %v", got)
	}
	if got := PruneSet(all, 5, "x"); len(got) != 0 {
		t.Errorf("fewer than keep+1: %v", got)
	}
}

func TestEnsure_PruneNeverTouchesForeignDirectories(t *testing.T) {
	n := newFakeNode(t)
	n.backups = []fakeBackup{owned("20261201T000000Z-aaaaaa"), owned("20261202T000000Z-bbbbbb"), owned("20261203T000000Z-cccccc"), owned("20261204T000000Z-dddddd"),
		{"20261100T000000Z-ffffff", nil}, {"notes", []string{"command=" + DHCPManifestCommand, "run=notes"}}}
	op := n.op()
	if _, err := ensure(bg, op); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(n.pruned, []string{"20261201T000000Z-aaaaaa"}) {
		t.Errorf("pruned %v: want only the oldest OWNED directory", n.pruned)
	}
	if !slices.Contains(op.Report.Leftovers, "foreign:notes") {
		t.Errorf("leftovers %v: a foreign directory must be reported", op.Report.Leftovers)
	}
}

// ---- invariant 8 (F2): the exact dhclient argv ----

func TestClientArgvOK_ExactCases(t *testing.T) {
	p := DefaultDHCPPaths()
	base := []string{"/sbin/dhclient", "-pf", p.PidDir + "/dhclient.vmbr0.pid", "-lf", p.LeaseDir + "/dhclient.vmbr0.leases", "vmbr0"}
	if !ClientArgvOK(base, "vmbr0", p) {
		t.Fatal("the ifupdown2 argv rejected")
	}
	alt := slices.Clone(base)
	alt[0] = "/usr/sbin/dhclient"
	if !ClientArgvOK(alt, "vmbr0", p) {
		t.Error("/usr/sbin/dhclient rejected")
	}
	mut := func(f func([]string) []string) []string { return f(slices.Clone(base)) }
	for name, a := range map[string][]string{
		"-cf added":       mut(func(a []string) []string { return append(a[:1], append([]string{"-cf", "/x"}, a[1:]...)...) }),
		"-sf added":       append(slices.Clone(base), "-sf", "/x"),
		"-v added":        mut(func(a []string) []string { return append(a[:1], append([]string{"-v"}, a[1:]...)...) }),
		"other pidfile":   mut(func(a []string) []string { a[2] = "/tmp/pid"; return a }),
		"other leasefile": mut(func(a []string) []string { a[4] = "/tmp/lease"; return a }),
		"other iface":     mut(func(a []string) []string { a[5] = "vmbr1"; return a }),
		"other binary":    mut(func(a []string) []string { a[0] = "/tmp/dhclient"; return a }),
		"too short":       base[:5],
		"empty":           nil,
		"reordered":       {base[0], base[3], base[4], base[1], base[2], base[5]},
	} {
		if ClientArgvOK(a, "vmbr0", p) {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestEnsure_E2RejectsAnExtraClientFlagAfterTheChange(t *testing.T) {
	n := newFakeNode(t)
	n.afterCommit = nil
	op := n.op()
	op.Read(bg)
	f := ParseDHCPFacts(n.factsOut())
	n.bound, n.leaseFixed, n.extraArgv = true, n.addr, []string{"-cf", "/tmp/x"}
	n.converted(tRun)
	f = ParseDHCPFacts(n.factsOut())
	ck := EvaluateDHCP(f, nil, DHCPWant{Iface: tIface, FQDN: nodeFQDN, Short: nodeShort, Phase: DHCPCommitted}, n.p)
	if ck.E[1] != CheckFail {
		t.Errorf("e2 = %s with an extra -cf", ck.E[1])
	}
}

// ---- the checks: unread is not pass; each check can fail on its own ----

func TestEvaluateDHCP_EachCheckFailsAlone_UnreadIsNotAPass(t *testing.T) {
	want := DHCPWant{Iface: tIface, FQDN: nodeFQDN, Short: nodeShort, Phase: DHCPCommitted, Unit: true}
	mkn := func() *fakeNode { n := newFakeNode(t); n.converted(tRun); return n }
	g := mkn()
	good := EvaluateDHCP(g.asFacts(), nil, want, g.p)
	if !good.AllPass() {
		t.Fatalf("the converted fixture does not pass: %v %v", good.E, good.Detail)
	}
	breaks := []struct {
		idx int
		set func(*fakeNode)
	}{
		{0, func(n *fakeNode) { n.ifaces = tIfs0 }},
		{1, func(n *fakeNode) { n.extraArgv = []string{"-x"} }},
		{2, func(n *fakeNode) { n.leaseFixed = "10.0.0.1" }},
		{3, func(n *fakeNode) { n.noSendHostName = true }},
		{4, func(n *fakeNode) { n.setOwnHosts("10.20.246.99") }},
		{5, func(n *fakeNode) { n.state = "reverted:" + tRun + ":" + tIface }},
		{5, func(n *fakeNode) { n.hook = n.hook + "# tampered\n" }},
		{5, func(n *fakeNode) { n.state = "committed:" + tRun2 + ":" + tIface }},
	}
	for _, b := range breaks {
		n := mkn()
		b.set(n)
		ck := EvaluateDHCP(ParseDHCPFacts(n.factsOut()), nil, want, n.p)
		if ck.E[b.idx] != CheckFail {
			t.Errorf("e%d = %s after its break", b.idx+1, ck.E[b.idx])
		}
		for i, e := range ck.E {
			if i != b.idx && i != 4 && e != CheckPass && b.idx != 4 {
				t.Errorf("break of e%d also moved e%d to %s", b.idx+1, i+1, e)
			}
		}
	}
	// a lease that expired by the node's clock
	n := mkn()
	n.clock = n.clock.Add(10 * 24 * time.Hour)
	if ck := EvaluateDHCP(ParseDHCPFacts(n.factsOut()), nil, want, n.p); ck.E[2] != CheckFail {
		t.Errorf("an expired lease: e3 = %s", ck.E[2])
	}
	// every section removed: unread, never pass
	for _, name := range []string{"interfaces", "pidfile", "lease", "dhclientconf", "getent", "hook", "svc", "corosync_sha"} {
		nn := mkn()
		out := nn.factsOut()
		i := strings.Index(out, "@@begin "+name+"\n")
		j := strings.Index(out[i:], "@@end "+name+" ")
		cut := out[:i] + out[i+j+strings.Index(out[i+j:], "\n")+1:]
		ck := EvaluateDHCP(ParseDHCPFacts(cut), nn.asFacts(), want, nn.p)
		if ck.AllPass() {
			t.Errorf("with %q unprinted the checks still all pass", name)
		}
		for _, e := range ck.E {
			if e == CheckPass {
				continue
			}
			if e != CheckUnread && e != CheckFail {
				t.Errorf("odd verdict %q", e)
			}
		}
	}
}

func (n *fakeNode) asFacts() *DHCPFacts { return ParseDHCPFacts(n.factsOut()) }

func TestSatisfied_RequiresCommittedStateAndNoPendingUnit(t *testing.T) {
	for name, mod := range map[string]func(*fakeNode){
		"applying state":   func(n *fakeNode) { n.state = "applying:" + tRun + ":" + tIface },
		"a pending unit":   func(n *fakeNode) { n.units = []string{RevertUnit(tRun)} },
		"no state":         func(n *fakeNode) { n.state = "" },
		"state is another": func(n *fakeNode) { n.state = "committed:" + tRun + ":vmbr1" },
	} {
		n := newFakeNode(t)
		n.converted(tRun)
		mod(n)
		op := n.op()
		op.Read(bg)
		if op.Satisfied("") {
			t.Errorf("%s: satisfied", name)
		}
	}
}

func TestSettle_NamesAreTheNodesOwn(t *testing.T) {
	n := newFakeNode(t)
	op := n.op()
	op.FQDNFlag = "evil.example"
	if _, err := op.Read(bg); err != nil {
		t.Fatal(err)
	}
	if err := op.Preflight(bg); err == nil || !strings.Contains(err.Error(), "--fqdn") {
		t.Errorf("a --fqdn that is not the node's name: %v", err)
	}
	op = n.op()
	op.FQDNFlag = nodeFQDN
	op.Read(bg)
	if err := op.Preflight(bg); err != nil {
		t.Errorf("--fqdn equal to the node's own refused: %v", err)
	}
	if op.Report.LeaseDomain != "" && strings.Contains(op.Report.FQDN, op.Report.LeaseDomain) {
		t.Error("the lease's domain-name leaked into the name")
	}
}

// ---- state, names, run ids ----

func TestStateAndNames(t *testing.T) {
	for _, s := range []string{"applying:" + tRun + ":vmbr0", "committed:" + tRun + ":vmbr0\n", "reverting:" + tRun + ":vmbr0", "reverted:" + tRun + ":vmbr0"} {
		if _, err := ParseDHCPState(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{"", "applying", "applying:" + tRun, "weird:" + tRun + ":vmbr0", "applying:../x:vmbr0", "applying:" + tRun + ":vm br0", "applying:" + tRun + ":vmbr0:extra", "applying:" + tRun + ":"} {
		if _, err := ParseDHCPState(s); err == nil {
			t.Errorf("%q parsed", s)
		}
	}
	for _, s := range []string{"vmbr0", "eth0", "enp3s0", "vmbr0.100"} {
		_ = CheckDHCPIface(s)
	}
	for _, s := range []string{"", "a b", "a;b", "$(x)", "../x", "-x", strings.Repeat("a", 40)} {
		if CheckDHCPIface(s) == nil {
			t.Errorf("iface %q accepted", s)
		}
	}
	if !ValidRunID(tRun) || ValidRunID("x") || ValidRunID(tRun+"/..") {
		t.Error("ValidRunID")
	}
	if !ValidDHCPName("qemu-dev-pve.lab.example") || ValidDHCPName("a b") || ValidDHCPName("a;b") || ValidDHCPName("") || ValidDHCPName(".a") {
		t.Error("ValidDHCPName")
	}
}

// ---- review blocker: the check-and-reserve is atomic across processes ----

// TestInterleave_SecondOpRefusedAtReserve_Exit4_WritesNothing: two Ops (two CLI
// processes) against ONE node. Both read the node (empty state) and pass every
// preflight check; the first reserves; the second's reserve then finds
// applying:<first>:vmbr0 under the lock and refuses. The refusal is exit 4
// because the reserve went out on the read channel: the dispatch gate is still
// closed, and nothing of the second run's was written.
func TestInterleave_SecondOpRefusedAtReserve_Exit4_WritesNothing(t *testing.T) {
	n := newFakeNode(t)
	op1, op2 := n.op(), n.op()
	op2.RunID = func() string { return tRun2 }
	if _, err := op1.Read(bg); err != nil {
		t.Fatal(err)
	}
	if _, err := op2.Read(bg); err != nil { // the second process reads BEFORE the first reserves
		t.Fatal(err)
	}
	ctx2, gate2 := dispatch.With(bg)
	_ = gate2
	if err := op1.Preflight(bg); err != nil { // the first reserves
		t.Fatalf("first preflight: %v", err)
	}
	if n.state != "applying:"+tRun+":"+tIface {
		t.Fatalf("state after the first reserve: %q", n.state)
	}
	logBefore := len(n.log)
	err := op2.Preflight(ctx2) // passes every check on its stale read; the reserve refuses
	if err == nil || !strings.Contains(err.Error(), "refused: held by applying:"+tRun+":"+tIface) {
		t.Fatalf("second preflight: %v", err)
	}
	// exit 4, by the gate's own rule: Refuse marks only while the gate is closed
	if dispatch.Opened(ctx2) || !dispatch.IsRefused(dispatch.Refuse(ctx2, err)) {
		t.Errorf("the gate opened, or the refusal is not marked: it would be exit 1")
	}
	if IsDHCPUnknown(err) {
		t.Error("a refusal read as outcome-unknown")
	}
	// the second run wrote nothing: the node's state is the first run's, and the only
	// thing the second run sent after its read was the refused reserve
	if n.state != "applying:"+tRun+":"+tIface {
		t.Errorf("state %q: the second run changed it", n.state)
	}
	after := n.log[logBefore:]
	if len(after) != 1 || after[0] != "read:reserve-refused" {
		t.Errorf("the second run's node traffic = %v, want only the refused reserve", after)
	}
	if n.reserves != 1 {
		t.Errorf("%d reserves accepted, want 1", n.reserves)
	}
	// and Apply on the first still works end to end
	if err := op1.Apply(bg); err != nil {
		t.Errorf("first Apply: %v", err)
	}
}

// The interleave through Run's own order: the refused reserve happens before
// the gate-open, so a context carrying a gate that Run would open is still
// closed at that point.
func TestReserve_SentOnTheReadChannel_GateStaysClosedWhenRefused(t *testing.T) {
	n := newFakeNode(t)
	op := n.op()
	op.Read(bg)
	n.state = "applying:" + tRun2 + ":" + tIface // another process reserved after our read
	ctx, _ := dispatch.With(bg)
	if err := op.Preflight(ctx); err == nil {
		t.Fatal("not refused")
	}
	if dispatch.Opened(ctx) {
		t.Error("the gate was opened by a refused reserve")
	}
}

func TestReserve_ConnectionLostIsOutcomeUnknownNotARefusal(t *testing.T) {
	n := newFakeNode(t)
	op := n.op()
	op.Shell = &reserveDrops{fakeNode: n}
	op.Read(bg)
	err := op.Preflight(bg)
	if !IsDHCPUnknown(err) {
		t.Errorf("err %v: a reply that was not seen must be exit 3, not a refusal", err)
	}
}

type reserveDrops struct{ *fakeNode }

func (r *reserveDrops) Read(ctx context.Context, cmd string) (NodeResult, error) {
	if strings.Contains(cmd, TagReserve) {
		return NodeResult{}, errors.New("connection reset by peer")
	}
	return r.fakeNode.Read(ctx, cmd)
}

// A failure before the dead-man revert is armed gives the reservation back.
func TestApply_FailureBeforeTheArmReleasesTheReservation(t *testing.T) {
	n := newFakeNode(t)
	n.prepWrongSum = true
	op := n.op()
	if _, err := ensure(bg, op); err == nil {
		t.Fatal("expected a failure")
	}
	if n.state != "reverted:"+tRun+":"+tIface || !slices.Contains(n.log, "write:release") {
		t.Errorf("state %q log %v: the reservation was not released", n.state, n.log)
	}
	// and a different run can now take the node
	n2 := newFakeNode(t)
	n2.state = n.state
	if step, err := ensure(bg, n2.op()); err != nil || step != "apply" {
		t.Errorf("after the release: %s %v", step, err)
	}
}

// An Apply reached without a Preflight reserve (a caller that did not set the
// flag) still reserves, and still refuses on a held state.
func TestApply_ReservesItselfWhenPreflightDidNot(t *testing.T) {
	n := newFakeNode(t)
	op := n.op()
	op.ReserveInPreflight = false
	if _, err := ensure(bg, op); err != nil || n.reserves != 1 {
		t.Errorf("err %v reserves %d", err, n.reserves)
	}
	n = newFakeNode(t)
	op = n.op()
	op.ReserveInPreflight = false
	op.Read(bg)
	_ = op.Preflight(bg)
	n.state = "applying:" + tRun2 + ":" + tIface
	if err := op.Apply(bg); err == nil || slices.Contains(n.log, "write:prep") {
		t.Errorf("err %v: Apply must refuse before any write", err)
	}
}

// A plan pass (--dry-run, the confirm) never reserves.
func TestPreflight_WithoutTheFlagWritesNothing(t *testing.T) {
	n := newFakeNode(t)
	op := n.op()
	op.ReserveInPreflight = false
	op.Read(bg)
	if err := op.Preflight(bg); err != nil || n.reserves != 0 || n.state != "" {
		t.Errorf("err %v reserves %d state %q", err, n.reserves, n.state)
	}
}

// A refusal that came after this invocation created the state directory is not
// a clean refusal: the gate is told of the write (so the exit is not 4) and the
// report names the directory.
func TestReserve_RefusalAfterCreatingTheStateDirIsNotExit4(t *testing.T) {
	n := newFakeNode(t)
	must(t, os.RemoveAll(n.tree.P.StateDir))
	must(t, os.RemoveAll(n.tree.P.BackupRoot))
	n.tree.stubFlock(`printf 'applying:` + tRun2 + `:` + tIface + `\n' > "$T_STATE"; exit 0` + "\n")
	op := n.op()
	op.Read(bg)
	ctx, _ := dispatch.With(bg)
	err := op.Preflight(ctx)
	if err == nil || !strings.Contains(err.Error(), "refused: held by applying:"+tRun2+":"+tIface) || !strings.Contains(err.Error(), "directory "+n.p.StateDir) {
		t.Fatalf("err %v", err)
	}
	if !dispatch.Opened(ctx) || dispatch.IsRefused(dispatch.Refuse(ctx, err)) {
		t.Error("a refusal after a write must not be marked exit 4")
	}
	if !slices.Contains(op.Report.Leftovers, "created:"+n.p.StateDir) {
		t.Errorf("leftovers %v", op.Report.Leftovers)
	}
	if _, e := os.Stat(n.p.BackupRoot); e == nil {
		t.Error("the backup root exists after a refusal")
	}
	// and the ordinary refusal (state dir already there) stays a clean exit 4
	n2 := newFakeNode(t)
	op2 := n2.op()
	op2.Read(bg)
	n2.state = "applying:" + tRun2 + ":" + tIface
	ctx2, _ := dispatch.With(bg)
	err = op2.Preflight(ctx2)
	if err == nil || dispatch.Opened(ctx2) || !dispatch.IsRefused(dispatch.Refuse(ctx2, err)) || len(op2.Report.Leftovers) != 0 {
		t.Errorf("ordinary refusal: err %v opened %t leftovers %v", err, dispatch.Opened(ctx2), op2.Report.Leftovers)
	}
}

// The message and leftovers name exactly what this invocation created.
func TestReserve_RefusalNamesExactlyWhatWasCreated(t *testing.T) {
	// only the lock file: the state directory was already there
	n := newFakeNode(t)
	_ = os.Remove(n.p.Lock())
	n.tree.stubFlock(`printf 'applying:` + tRun2 + `:` + tIface + `\n' > "$T_STATE"; exit 0` + "\n")
	op := n.op()
	op.Read(bg)
	ctx, _ := dispatch.With(bg)
	err := op.Preflight(ctx)
	if err == nil || !strings.Contains(err.Error(), "the lock file "+n.p.Lock()) || strings.Contains(err.Error(), "directory") {
		t.Fatalf("err %v: want only the lock file named", err)
	}
	if !slices.Equal(op.Report.Leftovers, []string{"created:" + n.p.Lock()}) || !dispatch.Opened(ctx) {
		t.Errorf("leftovers %v opened %t", op.Report.Leftovers, dispatch.Opened(ctx))
	}
	// both: a fresh node
	n = newFakeNode(t)
	must(t, os.RemoveAll(n.p.StateDir))
	n.tree.stubFlock(`printf 'applying:` + tRun2 + `:` + tIface + `\n' > "$T_STATE"; exit 0` + "\n")
	op = n.op()
	op.Read(bg)
	err = op.Preflight(bg)
	if err == nil || !strings.Contains(err.Error(), "the directory "+n.p.StateDir+" and the lock file "+n.p.Lock()) {
		t.Errorf("err %v: want both named", err)
	}
	if !slices.Equal(op.Report.Leftovers, []string{"created:" + n.p.StateDir, "created:" + n.p.Lock()}) {
		t.Errorf("leftovers %v", op.Report.Leftovers)
	}
}
