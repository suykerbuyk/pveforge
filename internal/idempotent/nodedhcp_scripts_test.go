package idempotent

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/suykerbuyk/pveforge/internal/dispatch"
)

// These tests run the scripts pveforge sends to a node (the hook, revert.sh,
// the commit, the prep, the facts command) with the REAL /bin/sh and flock
// against a temporary tree, with stubs only for the commands that would change
// a live host (ifreload, systemctl, systemd-run, logger). Nothing is rendered
// differently for the test: the text under test is the text production sends.
// What this cannot show: how the real ifreload, dhclient and systemd behave
// (NOT VERIFIABLE WITHOUT A LIVE PVE HOST).

const (
	tIface  = "vmbr0"
	tRun    = "20261213T101500Z-a1b2c3"
	tRun2   = "20261213T111500Z-d4e5f6"
	tFQDN   = "qemu-dev-pve.lab.quantum.com"
	tShort  = "qemu-dev-pve"
	tHosts0 = "127.0.0.1 localhost\n10.20.246.50 qemu-dev-pve.lab.quantum.com qemu-dev-pve\n10.20.246.51 qemu-dev-pve2.lab.quantum.com qemu-dev-pve2\n"
	tIfs0   = "auto lo\niface lo inet loopback\n\nauto vmbr0\niface vmbr0 inet static\n\taddress 10.20.246.50/24\n\tgateway 10.20.246.1\n\tbridge-ports nic0\n\tbridge-stp off\n\tbridge-fd 0\n"
)

type dhcpTree struct {
	t    *testing.T
	root string
	P    DHCPPaths
	bin  string
	log  string
}

func newDHCPTree(t *testing.T) *dhcpTree {
	t.Helper()
	root := t.TempDir()
	tr := &dhcpTree{t: t, root: root, bin: filepath.Join(root, "bin"), log: filepath.Join(root, "events.log")}
	tr.P = DHCPPaths{
		Interfaces:   filepath.Join(root, "etc/network/interfaces"),
		Hosts:        filepath.Join(root, "etc/hosts"),
		HookDir:      filepath.Join(root, "etc/dhcp/dhclient-exit-hooks.d"),
		DhclientConf: filepath.Join(root, "etc/dhcp/dhclient.conf"),
		LeaseDir:     filepath.Join(root, "var/lib/dhcp"),
		PidDir:       filepath.Join(root, "run"),
		StateDir:     filepath.Join(root, "var/lib/pveforge-dhcp"),
		BackupRoot:   filepath.Join(root, "root/pveforge-dhcp"),
		Corosync:     filepath.Join(root, "etc/pve/corosync.conf"),
		Proc:         filepath.Join(root, "proc"),
		NetDefaults:  filepath.Join(root, "etc/default/networking"),
	}
	for _, d := range []string{filepath.Dir(tr.P.Interfaces), tr.P.HookDir, tr.P.LeaseDir, tr.P.PidDir, tr.bin, filepath.Dir(tr.P.Corosync)} {
		must(t, os.MkdirAll(d, 0o755))
	}
	must(t, os.MkdirAll(tr.P.StateDir, 0o700))
	must(t, os.MkdirAll(tr.P.BackupRoot, 0o700))
	tr.write(tr.P.Lock(), "") // a node that has been through a prep: the lock file exists
	tr.write(tr.P.Interfaces, tIfs0)
	tr.write(tr.P.Hosts, tHosts0)
	// a v2 node that is not running a client: the probe's own cgroup and a boot id
	tr.write(filepath.Join(tr.P.Proc, "self/cgroup"), "0::/user.slice/user-0.slice/session-1.scope\n")
	tr.write(filepath.Join(tr.P.Proc, "sys/kernel/random/boot_id"), "11111111-2222-3333-4444-555555555555\n")
	stub := func(name, body string) {
		must(t, os.WriteFile(filepath.Join(tr.bin, name), []byte("#!/bin/sh\n"+body), 0o755))
	}
	stub("ifreload", `{ echo "ifreload state=$(cat "$T_STATE") hook=$([ -e "$T_HOOK" ] && echo present || echo absent) hosts=$(sha256sum < "$T_HOSTS" | cut -c1-16) ifaces=$(sha256sum < "$T_IFACES" | cut -c1-16)"; } >> "$T_LOG"
[ -n "$T_IFRELOAD_SLEEP" ] && sleep "$T_IFRELOAD_SLEEP"
if [ -n "$T_IFRELOAD_FAILS" ]; then
  [ "$(grep -c '^ifreload ' "$T_LOG")" -le "$T_IFRELOAD_FAILS" ] && { echo "error: Another instance of this program is already running." >&2; exit 1; }
fi
exit ${T_IFRELOAD_RC:-0}
`)
	// show and list-jobs answer from files the test model writes (the bytes of
	// `systemctl show` come from netShowText, which is pinned to bytes measured
	// on a real systemd: TestShowSamples_*); a missing file is an unanswered probe.
	stub("systemctl", `echo "systemctl $*" >> "$T_LOG"
case "$1" in
list-units) [ -f "$T_UNITS" ] && cat "$T_UNITS" ;;
show) if [ -f "$T_NETSHOW" ]; then cat "$T_NETSHOW"; exit "$(cat "$T_NETSHOW.rc" 2>/dev/null || echo 0)"; fi; echo "Failed to connect to the system bus (stub: no show model)"; exit 1 ;;
list-jobs) [ -f "$T_NETJOBS" ] && cat "$T_NETJOBS" ;;
esac
exit 0
`)
	// sleep is the real one unless a test stubs it (to count or to skip waits).
	stub("sleep", `[ -n "$T_SLEEP_LOG" ] && { echo "sleep $*" >> "$T_LOG"; exit 0; }
PATH=/usr/bin:/bin exec sleep "$@"
`)
	stub("systemd-run", `echo "systemd-run $*" >> "$T_LOG"; exit 0
`)
	stub("logger", `echo "logger $*" >> "$T_LOG"; exit 0
`)
	return tr
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (tr *dhcpTree) write(path, content string) {
	tr.t.Helper()
	must(tr.t, os.MkdirAll(filepath.Dir(path), 0o755))
	must(tr.t, os.WriteFile(path, []byte(content), 0o644))
}

func (tr *dhcpTree) read(path string) string {
	tr.t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		return "<" + err.Error() + ">"
	}
	return string(b)
}

func (tr *dhcpTree) env(extra ...string) []string {
	return append(append(os.Environ(),
		"PATH="+tr.bin+":"+os.Getenv("PATH"),
		"T_STATE="+tr.P.State(), "T_HOOK="+tr.P.HookFile(), "T_HOSTS="+tr.P.Hosts, "T_IFACES="+tr.P.Interfaces,
		"T_LOG="+tr.log, "T_UNITS="+filepath.Join(tr.root, "units"),
		"T_NETSHOW="+filepath.Join(tr.root, "netshow"), "T_NETJOBS="+filepath.Join(tr.root, "netjobs")), extra...)
}

// run runs the script the way a node runs a command (NodeCommand: sh -c '<script>').
func (tr *dhcpTree) run(script string, extra ...string) (stdout, stderr string, rc int) {
	tr.t.Helper()
	c := exec.Command("sh", "-c", NodeCommand(script))
	c.Env = tr.env(extra...)
	var o, e bytes.Buffer
	c.Stdout, c.Stderr = &o, &e
	err := c.Run()
	rc = 0
	if err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			tr.t.Fatalf("run: %v", err)
		}
		rc = ee.ExitCode()
	}
	return o.String(), e.String(), rc
}

// runRaw runs an already-wrapped command (NodeCommand output) as sent.
func (tr *dhcpTree) runRaw(cmd string) (stdout, stderr string, rc int) {
	tr.t.Helper()
	c := exec.Command("sh", "-c", cmd)
	c.Env = tr.env()
	var o, e bytes.Buffer
	c.Stdout, c.Stderr = &o, &e
	if err := c.Run(); err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			tr.t.Fatalf("runRaw: %v", err)
		}
		return o.String(), e.String(), ee.ExitCode()
	}
	return o.String(), e.String(), 0
}

func (tr *dhcpTree) events() string { return tr.read(tr.log) }

func (tr *dhcpTree) setState(s string) {
	tr.t.Helper()
	tr.write(tr.P.State(), s+"\n")
}

// backup makes the run's backup directory the way RenderPrep does.
func (tr *dhcpTree) backup(run string) {
	tr.t.Helper()
	_, errOut, rc := tr.run(RenderPrep(tr.P, run))
	if rc != 0 {
		tr.t.Fatalf("prep exited %d: %s", rc, errOut)
	}
}

// installRun makes the node look as it does just after Apply's live changes:
// backups taken, revert.sh written, state applying, the hook installed, the
// interfaces file converted and a lease address in hosts.
func (tr *dhcpTree) installRun(run string, state string) {
	tr.t.Helper()
	tr.backup(run)
	tr.write(tr.P.RevertScript(run), RenderRevert(tr.P, run, tIface))
	must(tr.t, os.Chmod(tr.P.RevertScript(run), 0o700))
	tr.setState(state)
	tr.write(tr.P.HookFile(), RenderHook(tr.P, run, tIface, tFQDN, tShort))
	conv, err := ConvertInterfaces(tIfs0, tIface)
	must(tr.t, err)
	tr.write(tr.P.Interfaces, conv)
	tr.write(tr.P.Hosts, strings.Replace(tHosts0, "10.20.246.50", "10.20.246.77", 1))
}

func sha16(s string) string { return Sha256Hex([]byte(s))[:16] }

// ---- revert.sh ---------------------------------------------------------------

func TestRevert_RestoresEverythingInOrder(t *testing.T) {
	tr := newDHCPTree(t)
	tr.installRun(tRun, "applying:"+tRun+":"+tIface)
	_, errOut, rc := tr.run(tr.P.RevertScript(tRun))
	if rc != 0 {
		t.Fatalf("revert exited %d: %s", rc, errOut)
	}
	if got := tr.read(tr.P.Hosts); got != tHosts0 {
		t.Errorf("hosts not restored: %q", got)
	}
	if got := tr.read(tr.P.Interfaces); got != tIfs0 {
		t.Errorf("interfaces not restored: %q", got)
	}
	if _, err := os.Stat(tr.P.HookFile()); err == nil {
		t.Error("the hook is still installed after the revert")
	}
	if got := strings.TrimSpace(tr.read(tr.P.State())); got != "reverted:"+tRun+":"+tIface {
		t.Errorf("state = %q, want reverted", got)
	}
	// B2's order, observed at the moment ifreload ran: state reverting, hook
	// already gone, both files already restored.
	want := "ifreload state=reverting:" + tRun + ":" + tIface + " hook=absent hosts=" + sha16(tHosts0) + " ifaces=" + sha16(tIfs0)
	if ev := strings.TrimSpace(tr.events()); ev != want {
		t.Errorf("at ifreload:\n got  %q\n want %q", ev, want)
	}
}

func TestRevert_NoOpOnCommitted_Mutex(t *testing.T) {
	tr := newDHCPTree(t)
	tr.installRun(tRun, "committed:"+tRun+":"+tIface)
	conv, hooks := tr.read(tr.P.Interfaces), tr.read(tr.P.HookFile())
	hosts := tr.read(tr.P.Hosts)
	_, _, rc := tr.run(tr.P.RevertScript(tRun))
	if rc != 0 {
		t.Fatalf("revert exited %d, want 0 (a no-op)", rc)
	}
	if tr.read(tr.P.Interfaces) != conv || tr.read(tr.P.HookFile()) != hooks || tr.read(tr.P.Hosts) != hosts {
		t.Error("a revert against a COMMITTED state changed the node")
	}
	if got := strings.TrimSpace(tr.read(tr.P.State())); got != "committed:"+tRun+":"+tIface {
		t.Errorf("state = %q: the revert disturbed a committed state", got)
	}
	if ev := tr.events(); strings.Contains(ev, "ifreload") {
		t.Errorf("the revert reloaded the interfaces after a commit: %s", ev)
	}
}

func TestRevert_NoOpOnOtherStates(t *testing.T) {
	for _, st := range []string{
		"reverted:" + tRun + ":" + tIface,
		"reverting:" + tRun2 + ":" + tIface, // another run's half-finished revert
		"reverting:" + tRun + ":vmbr1",
		"applying:" + tRun2 + ":" + tIface,  // a stale unit of an older run against a later run's state
		"applying:" + tRun + ":vmbr1",       // the same run id, another interface
		"committed:" + tRun2 + ":" + tIface, // a later run committed
	} {
		tr := newDHCPTree(t)
		tr.installRun(tRun, "applying:"+tRun+":"+tIface)
		tr.setState(st)
		before := tr.read(tr.P.Interfaces)
		_, _, rc := tr.run(tr.P.RevertScript(tRun))
		if rc != 0 || tr.read(tr.P.Interfaces) != before || strings.Contains(tr.events(), "ifreload") {
			t.Errorf("state %q: revert rc=%d, touched the node: %s", st, rc, tr.events())
		}
		if got := strings.TrimSpace(tr.read(tr.P.State())); got != st {
			t.Errorf("state %q was rewritten to %q", st, got)
		}
	}
}

func TestRevert_ForceActsOnCommitted(t *testing.T) {
	tr := newDHCPTree(t)
	tr.installRun(tRun, "committed:"+tRun+":"+tIface)
	_, errOut, rc := tr.run(tr.P.RevertScript(tRun) + " --force")
	if rc != 0 {
		t.Fatalf("revert --force exited %d: %s", rc, errOut)
	}
	if tr.read(tr.P.Hosts) != tHosts0 || tr.read(tr.P.Interfaces) != tIfs0 {
		t.Error("--force did not restore the files")
	}
	if got := strings.TrimSpace(tr.read(tr.P.State())); got != "reverted:"+tRun+":"+tIface {
		t.Errorf("state = %q", got)
	}
}

func TestRevert_FailedReloadLeavesRevertingNotReverted(t *testing.T) {
	tr := newDHCPTree(t)
	tr.installRun(tRun, "applying:"+tRun+":"+tIface)
	tr.boundRevert(tRun, 3, 0)
	_, _, rc := tr.run(tr.P.RevertScript(tRun), "T_IFRELOAD_RC=1")
	if rc == 0 {
		t.Fatal("revert reported success although ifreload failed")
	}
	if got := strings.TrimSpace(tr.read(tr.P.State())); got != "reverting:"+tRun+":"+tIface {
		t.Errorf("state = %q: a revert whose reload failed must stay 'reverting' (half-finished), never 'reverted'", got)
	}
}

// ---- the commit ------------------------------------------------------------------

func TestCommit_ApplyingBecomesCommittedAndStopsTheUnits(t *testing.T) {
	tr := newDHCPTree(t)
	tr.installRun(tRun, "applying:"+tRun+":"+tIface)
	out, errOut, rc := tr.run(RenderCommit(tr.P, tRun, tIface, 2))
	if rc != 0 {
		t.Fatalf("commit exited %d: %s", rc, errOut)
	}
	if got := strings.TrimSpace(tr.read(tr.P.State())); got != "committed:"+tRun+":"+tIface {
		t.Errorf("state = %q", got)
	}
	committed, left := ParseCommitOutput(out, tRun, tIface)
	if !committed || left != 0 {
		t.Errorf("ParseCommitOutput = (%t, %d), want (true, 0); output %q", committed, left, out)
	}
	ev := tr.events()
	unit := RevertUnit(tRun)
	for _, w := range []string{"systemctl stop " + unit + ".timer " + unit + ".service", "systemctl reset-failed " + unit + ".timer " + unit + ".service"} {
		if !strings.Contains(ev, w) {
			t.Errorf("the commit never ran %q; events: %s", w, ev)
		}
	}
}

func TestCommit_RefusesOnRevertingAndReverted_Mutex(t *testing.T) {
	for _, st := range []string{"reverting:" + tRun + ":" + tIface, "reverted:" + tRun + ":" + tIface, "committed:" + tRun + ":" + tIface,
		"applying:" + tRun2 + ":" + tIface, "applying:" + tRun + ":vmbr1"} {
		tr := newDHCPTree(t)
		tr.installRun(tRun, "applying:"+tRun+":"+tIface)
		tr.setState(st)
		out, _, rc := tr.run(RenderCommit(tr.P, tRun, tIface, 2))
		if rc != 10 {
			t.Errorf("state %q: commit exited %d, want 10", st, rc)
		}
		if got := strings.TrimSpace(tr.read(tr.P.State())); got != st {
			t.Errorf("state %q was rewritten to %q by a refused commit", st, got)
		}
		if got, ok := StateFromCommitOutput(out); !ok || got.String() != st {
			t.Errorf("state %q: the refused commit printed %q", st, out)
		}
		if strings.Contains(tr.events(), "systemctl stop") {
			t.Errorf("state %q: a refused commit stopped the revert units", st)
		}
	}
}

func TestCommit_LockHeldIsExit11(t *testing.T) {
	tr := newDHCPTree(t)
	tr.installRun(tRun, "applying:"+tRun+":"+tIface)
	holder := exec.Command("flock", tr.P.Lock(), "sleep", "5")
	must(t, holder.Start())
	defer func() { _ = holder.Process.Kill(); _ = holder.Wait() }()
	time.Sleep(300 * time.Millisecond)
	_, _, rc := tr.run(RenderCommit(tr.P, tRun, tIface, 1))
	if rc != 11 {
		t.Errorf("commit with the lock held exited %d, want 11", rc)
	}
	if got := strings.TrimSpace(tr.read(tr.P.State())); got != "applying:"+tRun+":"+tIface {
		t.Errorf("state = %q: a commit that did not get the lock changed it", got)
	}
}

// Exactly one of revert and commit wins, whatever the interleaving, and the node
// ends consistent with the winner.
func TestRevertCommit_RaceExactlyOneWins(t *testing.T) {
	const rounds = 60
	reverted, committed := 0, 0
	for i := 0; i < rounds; i++ {
		tr := newDHCPTree(t)
		tr.installRun(tRun, "applying:"+tRun+":"+tIface)
		var wg sync.WaitGroup
		var crc int
		wg.Add(2)
		go func() { defer wg.Done(); tr.run(tr.P.RevertScript(tRun)) }()
		go func() {
			defer wg.Done()
			time.Sleep(time.Duration(i%15) * 3 * time.Millisecond)
			_, _, crc = tr.run(RenderCommit(tr.P, tRun, tIface, 5))
		}()
		wg.Wait()
		st := strings.TrimSpace(tr.read(tr.P.State()))
		switch st {
		case "committed:" + tRun + ":" + tIface:
			committed++
			if crc != 0 || tr.read(tr.P.Hosts) == tHosts0 {
				t.Fatalf("round %d: committed but commit rc=%d or the files were restored", i, crc)
			}
		case "reverted:" + tRun + ":" + tIface:
			reverted++
			if crc != 10 || tr.read(tr.P.Hosts) != tHosts0 || tr.read(tr.P.Interfaces) != tIfs0 {
				t.Fatalf("round %d: reverted but commit rc=%d or the files are not restored", i, crc)
			}
		default:
			t.Fatalf("round %d: ended in state %q with commit rc=%d", i, st, crc)
		}
	}
	t.Logf("%d rounds: %d reverted, %d committed", rounds, reverted, committed)
	if reverted == 0 || committed == 0 {
		t.Errorf("the race never produced both outcomes (reverted %d, committed %d): the test cannot tell a broken mutex from a working one", reverted, committed)
	}
}

// ---- the hook: every row of spec-r2's interleaving table ----------------------

// hookRun sources the hook the way dhclient-script does (inside a function, so
// 'return' is valid) with the given dhclient environment.
func (tr *dhcpTree) hookRun(reason, iface, ip string, extra ...string) (hosts string, rc int) {
	tr.t.Helper()
	script := `f() { . "$T_HOOKFILE"; }
reason=` + reason + ` interface=` + iface + ` new_ip_address=` + ip + `
f
`
	c := exec.Command("sh", "-c", script)
	c.Env = tr.env(append([]string{"T_HOOKFILE=" + tr.P.HookFile()}, extra...)...)
	err := c.Run()
	rc = 0
	if err != nil {
		rc = err.(*exec.ExitError).ExitCode()
	}
	return tr.read(tr.P.Hosts), rc
}

func wantHosts(ip string) string {
	return "127.0.0.1 localhost\n10.20.246.51 qemu-dev-pve2.lab.quantum.com qemu-dev-pve2\n" + ip + " " + tFQDN + " " + tShort + "\n"
}

func TestHook_WritesOnlyOnItsOwnLiveState(t *testing.T) {
	cases := []struct {
		name, state, iface string
		write              bool
	}{
		{"applying, own run and interface", "applying:" + tRun + ":" + tIface, tIface, true},
		{"committed, own run and interface", "committed:" + tRun + ":" + tIface, tIface, true},
		{"reverting", "reverting:" + tRun + ":" + tIface, tIface, false},
		{"reverted", "reverted:" + tRun + ":" + tIface, tIface, false},
		{"a later run owns the state", "applying:" + tRun2 + ":" + tIface, tIface, false},
		{"a later run committed", "committed:" + tRun2 + ":" + tIface, tIface, false},
		{"the second-interface row: the state names another interface live", "committed:" + tRun + ":vmbr1", tIface, false},
		{"no state file at all", "", tIface, false},
		{"an unparseable state", "garbage", tIface, false},
	}
	for _, c := range cases {
		tr := newDHCPTree(t)
		tr.installRun(tRun, "applying:"+tRun+":"+tIface)
		if c.state == "" {
			must(t, os.Remove(tr.P.State()))
		} else {
			tr.setState(c.state)
		}
		before := tr.read(tr.P.Hosts)
		got, rc := tr.hookRun("BOUND", c.iface, "10.20.246.99")
		if rc != 0 {
			t.Errorf("%s: the hook exited %d", c.name, rc)
		}
		if c.write && got != wantHosts("10.20.246.99") {
			t.Errorf("%s: hosts = %q, want the own-name line rewritten to the lease address: %q", c.name, got, wantHosts("10.20.246.99"))
		}
		if !c.write && got != before {
			t.Errorf("%s: the hook rewrote /etc/hosts (%q) although the state does not name its run and interface live", c.name, got)
		}
	}
}

func TestHook_ReasonInterfaceAndEmptyAddressGuards(t *testing.T) {
	for _, c := range []struct{ reason, iface, ip string }{
		{"RELEASE", tIface, "10.20.246.99"}, {"STOP", tIface, "10.20.246.99"}, {"EXPIRE", tIface, "10.20.246.99"}, {"FAIL", tIface, "10.20.246.99"},
		{"PREINIT", tIface, "10.20.246.99"}, {"BOUND", "eth9", "10.20.246.99"}, {"BOUND", tIface, "''"},
	} {
		tr := newDHCPTree(t)
		tr.installRun(tRun, "committed:"+tRun+":"+tIface)
		before := tr.read(tr.P.Hosts)
		if got, _ := tr.hookRun(c.reason, c.iface, c.ip); got != before {
			t.Errorf("reason=%s interface=%s ip=%s rewrote /etc/hosts: %q", c.reason, c.iface, c.ip, got)
		}
	}
	for _, reason := range []string{"BOUND", "RENEW", "REBIND", "REBOOT"} {
		tr := newDHCPTree(t)
		tr.installRun(tRun, "committed:"+tRun+":"+tIface)
		if got, _ := tr.hookRun(reason, tIface, "10.20.246.99"); got != wantHosts("10.20.246.99") {
			t.Errorf("reason %s: hosts = %q", reason, got)
		}
	}
}

func TestHook_DoesNotTouchOtherHostsLines(t *testing.T) {
	tr := newDHCPTree(t)
	tr.installRun(tRun, "committed:"+tRun+":"+tIface)
	tr.write(tr.P.Hosts, "127.0.0.1 localhost\n10.0.0.1 xqemu-dev-pve\n10.0.0.2 qemu-dev-pve-old\n10.20.246.51 qemu-dev-pve2.lab.quantum.com qemu-dev-pve2\n10.20.246.50 qemu-dev-pve.lab.quantum.com qemu-dev-pve\n")
	got, _ := tr.hookRun("RENEW", tIface, "10.20.246.99")
	want := "127.0.0.1 localhost\n10.0.0.1 xqemu-dev-pve\n10.0.0.2 qemu-dev-pve-old\n10.20.246.51 qemu-dev-pve2.lab.quantum.com qemu-dev-pve2\n10.20.246.99 " + tFQDN + " " + tShort + "\n"
	if got != want {
		t.Errorf("hosts = %q\nwant    %q", got, want)
	}
}

// The Chair's race, built as a test: a hook invocation that has already
// started and is blocked on the lock while the revert runs, then resumes.
func TestHook_WaitingDuringRevertDoesNotWrite(t *testing.T) {
	for _, tc := range []struct {
		name   string
		prior  bool // a pveforge hook of another run is on disk during the revert
		reload string
	}{{"no prior hook", false, "1"}, {"a prior pveforge hook of another run on disk", true, "1"}} {
		tr := newDHCPTree(t)
		tr.installRun(tRun, "applying:"+tRun+":"+tIface)
		revert := exec.Command("sh", "-c", tr.P.RevertScript(tRun))
		revert.Env = tr.env("T_IFRELOAD_SLEEP=" + tc.reload)
		must(t, revert.Start())
		time.Sleep(400 * time.Millisecond) // the revert holds the lock, inside its (stub) ifreload
		if tc.prior {
			tr.write(tr.P.HookFile(), RenderHook(tr.P, tRun2, tIface, tFQDN, tShort))
		}
		hosts, _ := tr.hookRun("RENEW", tIface, "10.20.246.99") // blocks on the lock, then resumes
		must(t, revert.Wait())
		if hosts != tHosts0 {
			t.Errorf("%s: after the revert, hosts = %q, want the backup %q: the waiting hook wrote", tc.name, hosts, tHosts0)
		}
	}
}

// The file test must not be what saves the waiter: here the hook file is still
// present when the waiter resumes, and only the state fences it.
func TestHook_FileStillPresentButStateRevertedDoesNotWrite(t *testing.T) {
	tr := newDHCPTree(t)
	tr.installRun(tRun, "applying:"+tRun+":"+tIface)
	holder := exec.Command("sh", "-c", `exec 9>>"$T_LOCK"; flock 9; sleep 1; printf 'reverting:`+tRun+`:`+tIface+`\n' > "$T_STATE"; sleep 0.3; printf 'reverted:`+tRun+`:`+tIface+`\n' > "$T_STATE"`)
	holder.Env = tr.env("T_LOCK=" + tr.P.Lock())
	must(t, holder.Start())
	time.Sleep(400 * time.Millisecond)
	before := tr.read(tr.P.Hosts)
	got, _ := tr.hookRun("BOUND", tIface, "10.20.246.99")
	must(t, holder.Wait())
	if _, err := os.Stat(tr.P.HookFile()); err != nil {
		t.Fatal("test setup: the hook file must still be present")
	}
	if got != before {
		t.Errorf("hosts = %q: the waiter wrote although the state was reverting/reverted and only the file existed", got)
	}
}

func TestHook_RebootAndPersistentStateWrites(t *testing.T) {
	tr := newDHCPTree(t)
	tr.installRun(tRun, "committed:"+tRun+":"+tIface)
	// A reboot is a fresh process with only the persistent files: /run is
	// empty, the state and the lock live under the state dir.
	must(t, os.RemoveAll(tr.P.PidDir))
	if got, _ := tr.hookRun("REBOOT", tIface, "10.20.246.99"); got != wantHosts("10.20.246.99") {
		t.Errorf("hosts after a simulated reboot = %q", got)
	}
}

func TestHook_LockUnavailableSkipsRatherThanWrites(t *testing.T) {
	tr := newDHCPTree(t)
	tr.installRun(tRun, "committed:"+tRun+":"+tIface)
	must(t, os.RemoveAll(tr.P.StateDir)) // the lock cannot even be opened
	before := tr.read(tr.P.Hosts)
	if got, _ := tr.hookRun("BOUND", tIface, "10.20.246.99"); got != before {
		t.Errorf("hosts = %q: the hook wrote with no lock", got)
	}
}

// ---- prep, facts, syntax ----------------------------------------------------------

func TestPrep_BacksUpByteForByteAndRefusesAnExistingRun(t *testing.T) {
	tr := newDHCPTree(t)
	out, errOut, rc := tr.run(RenderPrep(tr.P, tRun))
	if rc != 0 {
		t.Fatalf("prep exited %d: %s", rc, errOut)
	}
	for name, want := range map[string]string{"interfaces": tIfs0, "hosts": tHosts0} {
		if got := tr.read(tr.P.RunDir(tRun) + "/" + name); got != want {
			t.Errorf("backup %s = %q", name, got)
		}
		if !strings.Contains(out, Sha256Hex([]byte(want))+"  "+tr.P.RunDir(tRun)+"/"+name) {
			t.Errorf("prep did not print the sha256 of the %s copy: %q", name, out)
		}
	}
	if fi, err := os.Stat(tr.P.RunDir(tRun)); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("run dir = %v, %v: want 0700", fi, err)
	}
	for _, d := range []string{tr.P.StateDir, tr.P.BackupRoot} {
		// a fresh node: the prep must create them private
		must(t, os.RemoveAll(d))
	}
	tr2 := tr
	if _, errOut, rc := tr2.run(RenderPrep(tr.P, tRun2)); rc != 0 {
		t.Fatalf("prep on a fresh node: %d %s", rc, errOut)
	}
	for _, d := range []string{tr.P.StateDir, tr.P.BackupRoot} {
		if fi, err := os.Stat(d); err != nil || fi.Mode().Perm() != 0o700 {
			t.Errorf("%s = %v, %v: want 0700", d, fi, err)
		}
	}
	if _, _, rc := tr.run(RenderPrep(tr.P, tRun2)); rc == 0 {
		t.Error("prep succeeded on an existing run directory")
	}
}

func TestScripts_AreValidShell(t *testing.T) {
	tr := newDHCPTree(t)
	for name, s := range map[string]string{
		"facts": FactsScript(tr.P, tIface), "prep": RenderPrep(tr.P, tRun), "arm": RenderArm(tr.P, tRun, 300),
		"reserve": RenderReserve(tr.P, tRun, tIface, "committed:"+tRun2+":"+tIface), "release": RenderRelease(tr.P, tRun, tIface), "reload": RenderReload(tr.P, tRun), "commit": RenderCommit(tr.P, tRun, tIface, 10),
		"revert": RenderRevert(tr.P, tRun, tIface), "revert-now": RenderRevertNow(tr.P, tRun),
		"prune": RenderPrune(tr.P, []string{tRun}), "ring-names": RenderRingNames([]string{"a.example"}), "hook": RenderHook(tr.P, tRun, tIface, tFQDN, tShort),
	} {
		c := exec.Command("sh", "-n")
		c.Stdin = strings.NewReader(s)
		if out, err := c.CombinedOutput(); err != nil {
			t.Errorf("%s does not parse as sh: %v: %s", name, err, out)
		}
		// NodeCommand must round-trip the text through a shell's quoting.
		c = exec.Command("sh", "-c", "printf %s "+strings.TrimPrefix(NodeCommand(s), "sh -c "))
		if out, err := c.Output(); err != nil || string(out) != s {
			t.Errorf("%s: NodeCommand's quoting does not round-trip", name)
		}
	}
}

func TestFacts_EverySectionIsPrintedAndTheFilesAreByteExact(t *testing.T) {
	tr := newDHCPTree(t)
	tr.write(tr.P.Hosts, tHosts0+"no trailing newline")
	out, errOut, rc := tr.run(FactsScript(tr.P, tIface))
	if rc != 0 {
		t.Fatalf("facts exited %d: %s", rc, errOut)
	}
	f := ParseDHCPFacts(out)
	for _, n := range []string{"interfaces", "hostname", "hostname_f", "hosts", "getent", "addr", "link", "pidfile", "exe", "cmdline", "lease", "now",
		"dhclientconf", "iscclient", "hook", "hookstat", "hooksyn", "state", "dirs", "backups", "units", "svc", "pvesh", "https", "corosync", "corosync_sha", "tools", "ssh"} {
		if !f.S[n].Present {
			t.Errorf("section %q was not printed", n)
		}
	}
	if f.Interfaces() != tIfs0 {
		t.Errorf("interfaces body is not byte-exact: %q", f.Interfaces())
	}
	if f.Hosts() != tHosts0+"no trailing newline" {
		t.Errorf("hosts body is not byte-exact: %q", f.Hosts())
	}
	// A probe that failed keeps its exit status and its stderr in the body.
	if s := f.S["pidfile"]; s.RC == 0 || !strings.Contains(s.Body, "pidfile") && !strings.Contains(s.Body, "dhclient") {
		t.Errorf("the failed pidfile probe = %+v: its status and stderr must be recorded, not discarded", s)
	}
}

// ---- review fixes: the atomic reserve, resuming a revert, the hook's sed guard ----

func TestReserve_AcceptsOnlyEmptyRevertedOrTheExpectedState(t *testing.T) {
	exp := "committed:" + tRun2 + ":" + tIface
	cases := []struct {
		name, state string // state "" with absent=false means an empty file
		absent      bool
		accept      bool
	}{
		{"no state file", "", true, true},
		{"empty state file", "", false, true},
		{"reverted, same interface", "reverted:" + tRun2 + ":" + tIface, false, true},
		{"reverted, another interface", "reverted:" + tRun2 + ":vmbr1", false, true},
		{"exactly what preflight judged", exp, false, true},
		{"applying by another process", "applying:" + tRun2 + ":" + tIface, false, false},
		{"applying another interface", "applying:" + tRun2 + ":vmbr1", false, false},
		{"committed another interface", "committed:" + tRun2 + ":vmbr1", false, false},
		{"committed by a different run than preflight saw", "committed:" + tRun + ":" + tIface, false, false},
		{"reverting", "reverting:" + tRun2 + ":" + tIface, false, false},
		{"garbage", "garbage", false, false},
	}
	for _, c := range cases {
		tr := newDHCPTree(t)
		if c.absent {
			_ = os.Remove(tr.P.State())
		} else {
			tr.write(tr.P.State(), c.state+"\n")
			if c.state == "" {
				tr.write(tr.P.State(), "")
			}
		}
		before := tr.read(tr.P.State())
		out, _, rc := tr.run(RenderReserve(tr.P, tRun, tIface, exp))
		after := tr.read(tr.P.State())
		if c.accept {
			if rc != 0 || strings.TrimSpace(after) != "applying:"+tRun+":"+tIface {
				t.Errorf("%s: rc %d state %q: want reserved", c.name, rc, after)
			}
			continue
		}
		if rc != 20 || after != before {
			t.Errorf("%s: rc %d, state %q -> %q: want refused (20) with the state untouched", c.name, rc, before, after)
		}
		if !strings.Contains(out, "state="+strings.TrimSpace(c.state)) {
			t.Errorf("%s: the refusal printed %q, want state=<held>", c.name, out)
		}
	}
}

func TestReserve_FreshNodeCreatesPrivateDirsAndLockHeldIsRefused(t *testing.T) {
	tr := newDHCPTree(t)
	must(t, os.RemoveAll(tr.P.StateDir))
	must(t, os.RemoveAll(tr.P.BackupRoot))
	if _, errOut, rc := tr.run(RenderReserve(tr.P, tRun, tIface, "")); rc != 0 {
		t.Fatalf("reserve on a fresh node: %d %s", rc, errOut)
	}
	for _, d := range []string{tr.P.StateDir, tr.P.BackupRoot} {
		if fi, err := os.Stat(d); err != nil || fi.Mode().Perm() != 0o700 {
			t.Errorf("%s = %v, %v", d, fi, err)
		}
	}
	tr.setState("reverted:" + tRun2 + ":" + tIface)
	holder := exec.Command("flock", tr.P.Lock(), "sleep", "13")
	must(t, holder.Start())
	defer func() { _ = holder.Process.Kill(); _ = holder.Wait() }()
	time.Sleep(300 * time.Millisecond)
	_, _, rc := tr.run(RenderReserve(tr.P, tRun, tIface, ""))
	if rc != 11 || strings.TrimSpace(tr.read(tr.P.State())) != "reverted:"+tRun2+":"+tIface {
		t.Errorf("lock held: rc %d state %q", rc, tr.read(tr.P.State()))
	}
}

// Two reservers at once: exactly one wins, whatever the interleaving.
func TestReserve_ConcurrentExactlyOneWins(t *testing.T) {
	for i := 0; i < 25; i++ {
		tr := newDHCPTree(t)
		_ = os.Remove(tr.P.State())
		var wg sync.WaitGroup
		rcs := make([]int, 2)
		for k, run := range []string{tRun, tRun2} {
			wg.Add(1)
			go func() { defer wg.Done(); _, _, rcs[k] = tr.run(RenderReserve(tr.P, run, tIface, "")) }()
		}
		wg.Wait()
		wins := 0
		for _, rc := range rcs {
			if rc == 0 {
				wins++
			}
		}
		st := strings.TrimSpace(tr.read(tr.P.State()))
		if wins != 1 || (st != "applying:"+tRun+":"+tIface && st != "applying:"+tRun2+":"+tIface) {
			t.Fatalf("round %d: rcs %v, state %q: want exactly one winner", i, rcs, st)
		}
	}
}

func TestRelease_OnlyGivesBackItsOwnReservation(t *testing.T) {
	tr := newDHCPTree(t)
	tr.setState("applying:" + tRun + ":" + tIface)
	if _, _, rc := tr.run(RenderRelease(tr.P, tRun, tIface)); rc != 0 || strings.TrimSpace(tr.read(tr.P.State())) != "reverted:"+tRun+":"+tIface {
		t.Errorf("own reservation not released: %q", tr.read(tr.P.State()))
	}
	for _, st := range []string{"applying:" + tRun2 + ":" + tIface, "committed:" + tRun + ":" + tIface, "reverting:" + tRun + ":" + tIface} {
		tr.setState(st)
		tr.run(RenderRelease(tr.P, tRun, tIface))
		if got := strings.TrimSpace(tr.read(tr.P.State())); got != st {
			t.Errorf("release rewrote %q to %q", st, got)
		}
	}
}

// F-b: a revert that stopped part-way (state reverting) is resumed by --force,
// and only by --force and only for its own run and interface.
func TestRevert_ForceResumesAHalfFinishedRevert(t *testing.T) {
	tr := newDHCPTree(t)
	tr.installRun(tRun, "applying:"+tRun+":"+tIface)
	tr.boundRevert(tRun, 3, 0)
	if _, _, rc := tr.run(tr.P.RevertScript(tRun), "T_IFRELOAD_RC=1"); rc == 0 {
		t.Fatal("setup: the first revert should fail at ifreload")
	}
	if got := strings.TrimSpace(tr.read(tr.P.State())); got != "reverting:"+tRun+":"+tIface {
		t.Fatalf("setup state %q", got)
	}
	if _, errOut, rc := tr.run(tr.P.RevertScript(tRun) + " --force"); rc != 0 {
		t.Fatalf("--force resume: %d %s", rc, errOut)
	}
	if got := strings.TrimSpace(tr.read(tr.P.State())); got != "reverted:"+tRun+":"+tIface || tr.read(tr.P.Hosts) != tHosts0 {
		t.Errorf("after the resume: state %q", got)
	}
	// another run's reverting state is not ours to resume
	tr.setState("reverting:" + tRun2 + ":" + tIface)
	tr.run(tr.P.RevertScript(tRun) + " --force")
	if got := strings.TrimSpace(tr.read(tr.P.State())); got != "reverting:"+tRun2+":"+tIface {
		t.Errorf("--force acted on another run's reverting state: %q", got)
	}
}

// F-c: if sed fails, the hook appends nothing (no duplicate line).
func TestHook_FailedSedAppendsNothing(t *testing.T) {
	tr := newDHCPTree(t)
	tr.installRun(tRun, "committed:"+tRun+":"+tIface)
	must(t, os.WriteFile(filepath.Join(tr.bin, "sed"), []byte("#!/bin/sh\nexit 1\n"), 0o755))
	before := tr.read(tr.P.Hosts)
	if got, _ := tr.hookRun("RENEW", tIface, "10.20.246.99"); got != before {
		t.Errorf("hosts = %q after a failed sed, want it untouched %q", got, before)
	}
}

// ---- review 2: a refused reserve writes nothing (or says what it wrote) ----

func (tr *dhcpTree) stubFlock(body string) {
	tr.t.Helper()
	must(tr.t, os.WriteFile(filepath.Join(tr.bin, "flock"), []byte("#!/bin/sh\n"+body), 0o755))
}

func TestReserve_RefusalNeverTouchesTheBackupRoot(t *testing.T) {
	tr := newDHCPTree(t)
	tr.setState("applying:" + tRun2 + ":vmbr1")
	must(t, os.RemoveAll(tr.P.BackupRoot))
	out, _, rc := tr.run(RenderReserve(tr.P, tRun, tIface, ""))
	if rc != 20 {
		t.Fatalf("rc %d, want 20", rc)
	}
	if _, err := os.Stat(tr.P.BackupRoot); err == nil {
		t.Error("a refused reserve created the backup root")
	}
	if !strings.Contains(out, "created=\n") {
		t.Errorf("the state dir existed: %q", out)
	}
	// an existing backup root is not even re-moded on a refusal
	must(t, os.MkdirAll(tr.P.BackupRoot, 0o755))
	must(t, os.Chmod(tr.P.BackupRoot, 0o755))
	tr.run(RenderReserve(tr.P, tRun, tIface, ""))
	if fi, _ := os.Stat(tr.P.BackupRoot); fi.Mode().Perm() != 0o755 {
		t.Errorf("a refused reserve changed the backup root's mode to %v", fi.Mode().Perm())
	}
	// and an accepted one does create it, private
	tr.setState("reverted:" + tRun2 + ":vmbr1")
	must(t, os.RemoveAll(tr.P.BackupRoot))
	if _, _, rc := tr.run(RenderReserve(tr.P, tRun, tIface, "")); rc != 0 {
		t.Fatalf("accepted reserve rc %d", rc)
	}
	if fi, err := os.Stat(tr.P.BackupRoot); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("backup root after an accepted reserve: %v %v", fi, err)
	}
}

func TestReserve_RefusalAfterCreatingTheStateDirSaysSo(t *testing.T) {
	// a fresh node and another run that wins the lock first (the flock stub plants its state)
	tr := newDHCPTree(t)
	must(t, os.RemoveAll(tr.P.StateDir))
	must(t, os.RemoveAll(tr.P.BackupRoot))
	tr.stubFlock(`printf 'applying:` + tRun2 + `:vmbr1\n' > "$T_STATE"; exit 0` + "\n")
	out, _, rc := tr.run(RenderReserve(tr.P, tRun, tIface, ""))
	if rc != 20 || !strings.Contains(out, "created=dir,lock\n") || !strings.Contains(out, "state=applying:"+tRun2+":vmbr1") {
		t.Fatalf("rc %d out %q", rc, out)
	}
	if _, err := os.Stat(tr.P.StateDir); err != nil {
		t.Error("the state directory was removed: another run may hold its lock")
	}
	if _, err := os.Stat(tr.P.BackupRoot); err == nil {
		t.Error("the backup root was created by a refusal")
	}
	// the lock was not obtained, on a fresh node
	tr = newDHCPTree(t)
	must(t, os.RemoveAll(tr.P.StateDir))
	tr.stubFlock("exit 1\n")
	out, _, rc = tr.run(RenderReserve(tr.P, tRun, tIface, ""))
	if rc != 11 || !strings.Contains(out, "created=dir,lock\n") {
		t.Errorf("lock timeout on a fresh node: rc %d out %q", rc, out)
	}
	// a lock file that did not exist yet counts as created too
	tr = newDHCPTree(t)
	tr.setState("applying:" + tRun2 + ":vmbr1")
	_ = os.Remove(tr.P.Lock())
	if out, _, rc := tr.run(RenderReserve(tr.P, tRun, tIface, "")); rc != 20 || !strings.Contains(out, "created=lock\n") {
		t.Errorf("new lock file: rc %d out %q", rc, out)
	}
	// nothing created: the line says 0
	tr = newDHCPTree(t)
	tr.run(RenderReserve(tr.P, tRun, tIface, "")) // creates the lock file
	tr.setState("applying:" + tRun2 + ":vmbr1")
	if out, _, rc := tr.run(RenderReserve(tr.P, tRun, tIface, "")); rc != 20 || !strings.Contains(out, "created=\n") {
		t.Errorf("nothing created: rc %d out %q", rc, out)
	}
}

func TestReserve_RevertedMustHaveTheFullShape(t *testing.T) {
	for _, st := range []string{"reverted:", "reverted:garbage", "reverted:" + tRun2 + ":", "reverted:" + tRun2 + ":bad iface", "reverted:" + tRun2 + ":vmbr0:extra",
		"reverted:../x:vmbr0", "reverted:" + tRun2 + ":vmbr0.100", "reverted:" + tRun2 + ":a$(reboot)", "reverted:" + tRun2 + ":" + strings.Repeat("a", 16)} {
		tr := newDHCPTree(t)
		tr.write(tr.P.State(), st+"\n")
		if _, _, rc := tr.run(RenderReserve(tr.P, tRun, tIface, "")); rc != 20 {
			t.Errorf("%q accepted (rc %d)", st, rc)
		}
		if got := strings.TrimSpace(tr.read(tr.P.State())); got != st {
			t.Errorf("%q was rewritten to %q", st, got)
		}
	}
	for _, st := range []string{"reverted:" + tRun2 + ":vmbr0", "reverted:" + tRun2 + ":vmbr1", "reverted:" + tRun2 + ":eth_0-a"} {
		tr := newDHCPTree(t)
		tr.write(tr.P.State(), st+"\n")
		if _, _, rc := tr.run(RenderReserve(tr.P, tRun, tIface, "")); rc != 0 {
			t.Errorf("%q refused (rc %d)", st, rc)
		}
	}
}

// ---- review 3: exact creation evidence, and the interleavings that make it matter ----

// plantingStat makes `stat` (which the reserve runs after handling the state
// directory and before it creates the lock) first play the OTHER process: it
// creates node.lock and the state it holds, then runs the real stat.
func (tr *dhcpTree) plantingStat(state string) {
	tr.t.Helper()
	must(tr.t, os.WriteFile(filepath.Join(tr.bin, "stat"), []byte("#!/bin/sh\n: > \"$T_LOCKF\"\nprintf '%s\\n' '"+state+"' > \"$T_STATE\"\nexec /usr/bin/stat \"$@\"\n"), 0o755))
}

func (tr *dhcpTree) runEnv(script string, extra ...string) (stdout, stderr string, rc int) {
	tr.t.Helper()
	c := exec.Command("sh", "-c", NodeCommand(script))
	c.Env = tr.env(extra...)
	var o, e bytes.Buffer
	c.Stdout, c.Stderr = &o, &e
	if err := c.Run(); err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			tr.t.Fatalf("runEnv: %v", err)
		}
		return o.String(), e.String(), ee.ExitCode()
	}
	return o.String(), e.String(), 0
}

// Codex's interleaving: another process creates node.lock between this
// invocation's directory creation and its lock check. This invocation then
// created the directory and NOT the lock: created=dir, and the exit is not 4.
func TestReserve_OtherProcessCreatesTheLockAfterOurDirectory(t *testing.T) {
	tr := newDHCPTree(t)
	must(t, os.RemoveAll(tr.P.StateDir))
	tr.plantingStat("applying:" + tRun2 + ":vmbr1")
	out, _, rc := tr.runEnv(RenderReserve(tr.P, tRun, tIface, ""), "T_LOCKF="+tr.P.Lock())
	if rc != 20 || !strings.Contains(out, "created=dir\n") {
		t.Fatalf("rc %d out %q: want a refusal that says only the directory was created by us", rc, out)
	}
}

// The reverse: the directory already existed and the lock appears from the
// other process before our noclobber create: we created nothing, so the refusal
// is clean (created= empty; Go: exit 4).
func TestReserve_ExistingDirAndLockFromTheOtherProcessIsACleanRefusal(t *testing.T) {
	tr := newDHCPTree(t)
	_ = os.Remove(tr.P.Lock())
	tr.plantingStat("applying:" + tRun2 + ":vmbr1")
	out, _, rc := tr.runEnv(RenderReserve(tr.P, tRun, tIface, ""), "T_LOCKF="+tr.P.Lock())
	if rc != 20 || !strings.Contains(out, "created=\n") {
		t.Fatalf("rc %d out %q: want a clean refusal", rc, out)
	}
}

func TestReserve_AnExistingStateDirThatIsNotPrivateIsNotTrusted(t *testing.T) {
	tr := newDHCPTree(t)
	must(t, os.Chmod(tr.P.StateDir, 0o755))
	if _, _, rc := tr.run(RenderReserve(tr.P, tRun, tIface, "")); rc != 12 {
		t.Errorf("a 0755 state dir: rc %d, want 12", rc)
	}
	if st := strings.TrimSpace(tr.read(tr.P.State())); strings.HasPrefix(st, "applying:") {
		t.Errorf("reserved in an untrusted directory: %q", st)
	}
}

// ---- the empty-pid probe (found live): a missing pidfile must be modelled as TRULY absent ----

// INSTRUMENT THAT LIES GREEN (for doc/instruments-that-lie-green.md): a probe
// path built from an empty variable resolves to a different, real object.
// `/proc/$pid/cmdline` with pid="" is `/proc//cmdline` == /proc/cmdline, the
// kernel command line, rc 0: the probe "succeeds" on the wrong object. The
// fakes had hand-written the absent client as a failing probe, so they could
// never show it; the real script on a tree with NO pidfile does.

// noClientSections is the exe/cmdline/pidfile section text the REAL facts
// script prints for a node with no client (an empty tree: no pidfile at all).
func (tr *dhcpTree) noClientSections() string {
	tr.t.Helper()
	_ = os.Remove(filepath.Join(tr.P.PidDir, "dhclient."+tIface+".pid"))
	out, errOut, rc := tr.run(FactsScript(tr.P, tIface))
	if rc != 0 {
		tr.t.Fatalf("facts exited %d: %s", rc, errOut)
	}
	a := strings.Index(out, "@@begin pidfile")
	b := strings.Index(out, "@@begin lease")
	if a < 0 || b < a {
		tr.t.Fatalf("no pidfile..lease span in %q", out)
	}
	return out[a:b]
}

func (tr *dhcpTree) factsWithPidfile(content string, present bool) *DHCPFacts {
	tr.t.Helper()
	pf := filepath.Join(tr.P.PidDir, "dhclient."+tIface+".pid")
	if present {
		tr.write(pf, content)
	} else {
		_ = os.Remove(pf)
	}
	out, errOut, rc := tr.run(FactsScript(tr.P, tIface))
	if rc != 0 {
		tr.t.Fatalf("facts exited %d: %s", rc, errOut)
	}
	return ParseDHCPFacts(out)
}

func TestFacts_NoClient_AbsentPidfileIsNoClientNotTheKernelCmdline(t *testing.T) {
	f := newDHCPTree(t).factsWithPidfile("", false)
	if argv, ok := f.ClientArgv(); ok {
		t.Fatalf("a node with no pidfile produced a client argv %q (the /proc//cmdline trap)", argv)
	}
	if f.ClientPID() != "" || f.S["exe"].OK() {
		t.Errorf("pid %q exe %+v: want no client", f.ClientPID(), f.S["exe"])
	}
	if b := f.S["cmdline"].Body; !strings.Contains(b, "no client") {
		t.Errorf("cmdline body %q: want the explicit no-client text", b)
	}
}

func TestFacts_NoClient_GarbageAndDeadAndMalformedPids(t *testing.T) {
	// a real exited pid: start and reap a process
	c := exec.Command("true")
	must(t, c.Run())
	dead := fmt.Sprint(c.Process.Pid)
	for name, content := range map[string]string{
		"garbage":      "not-a-pid\n",
		"empty file":   "",
		"zero":         "0\n",
		"leading zero": "01\n",
		"negative":     "-1\n",
		"two lines":    "1\n2\n",
		"a path":       "../self\n",
		"self":         "self\n", // /proc/self is a real object: the probe's own shell
		"dead pid":     dead + "\n",
	} {
		tr := newDHCPTree(t)
		tr.P.Proc = "/proc" // "self" and a dead pid are probed against the real /proc
		f := tr.factsWithPidfile(content, true)
		if argv, ok := f.ClientArgv(); ok {
			t.Errorf("%s: a client argv %q for a pidfile that names no running client", name, argv)
		}
		// a malformed pid is "no client", explicitly, before any /proc path is built
		if name != "dead pid" && !strings.Contains(f.S["cmdline"].Body, "no client") {
			t.Errorf("%s: cmdline body %q, want the explicit no-client result", name, f.S["cmdline"].Body)
		}
	}
}

func TestFacts_NoClient_ARunningPidIsStillRead(t *testing.T) {
	c := exec.Command("sleep", "30")
	must(t, c.Start())
	t.Cleanup(func() { _ = c.Process.Kill(); _, _ = c.Process.Wait() })
	tr := newDHCPTree(t)
	tr.P.Proc = "/proc" // a real running pid: the real /proc
	f := tr.factsWithPidfile(fmt.Sprint(c.Process.Pid)+"\n", true)
	argv, ok := f.ClientArgv()
	if !ok || len(argv) != 2 || argv[0] != "sleep" || argv[1] != "30" {
		t.Fatalf("argv %q ok %t: a valid running pid must be probed", argv, ok)
	}
}

func TestPreflight_StaticNodeWithNoClientIsNotRefusedOnArgv(t *testing.T) {
	n := newFakeNode(t) // unbound: the fake serves the real script's no-client sections
	op := n.op()
	if _, err := op.Read(bg); err != nil {
		t.Fatal(err)
	}
	if err := op.Preflight(bg); err != nil {
		t.Fatalf("Preflight on a static node with no client must proceed (nil), got: %v", err)
	}
	// the no-client facts are really what Preflight saw
	if _, ok := op.pre.ClientArgv(); ok || op.pre.ClientPID() != "" {
		t.Errorf("the facts carry a client: pid %q", op.pre.ClientPID())
	}
}

func TestReserve_AMalformedCallerRunIDIsRefusedBeforeAnyWrite(t *testing.T) {
	for _, bad := range []string{"x", "../a", "a/b", "20261213T101500Z-zzzzzz", "20261213T101500Z-a1b2c3\n"} {
		n := newFakeNode(t)
		op := n.op()
		op.RunID = func() string { return bad }
		if _, err := op.Read(bg); err != nil {
			t.Fatal(err)
		}
		ctx, _ := dispatch.With(bg)
		err := op.Preflight(ctx)
		if err == nil || !strings.Contains(err.Error(), "not a valid run id") {
			t.Errorf("%q: Preflight err %v, want the run-id refusal", bad, err)
		}
		if n.reserves != 0 || dispatch.Opened(ctx) {
			t.Errorf("%q: reserves %d, gate opened %t: something was written", bad, n.reserves, dispatch.Opened(ctx))
		}
		// Apply on its own refuses too (it would otherwise reserve itself)
		op2 := n.op()
		op2.RunID = func() string { return bad }
		_, _ = op2.Read(bg)
		if err := op2.Apply(bg); err == nil || n.reserves != 0 {
			t.Errorf("%q: Apply err %v reserves %d", bad, err, n.reserves)
		}
	}
}

func TestRunDir_RefusesAnInvalidRunID(t *testing.T) {
	p := newDHCPTree(t).P
	for _, bad := range []string{"", "x", "../a", "a/b"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("RunDir(%q) did not panic: it would address the backup root or outside it", bad)
				}
			}()
			_ = p.RunDir(bad)
		}()
	}
}

// ---- the revert's ifreload retry -----------------------------------------------

// boundRevert rewrites the run's revert.sh with a small retry bound.
func (tr *dhcpTree) boundRevert(run string, tries, waitSecs int) {
	tr.t.Helper()
	tr.write(tr.P.RevertScript(run), renderRevert(tr.P, run, tIface, tries, waitSecs))
}

func (tr *dhcpTree) count(prefix string) int {
	n := 0
	for _, l := range strings.Split(tr.events(), "\n") {
		if strings.HasPrefix(l, prefix) {
			n++
		}
	}
	return n
}

func (tr *dhcpTree) wantState(want string) {
	tr.t.Helper()
	if got := strings.TrimSpace(tr.read(tr.P.State())); got != want {
		tr.t.Errorf("state = %q, want %q", got, want)
	}
}

// runWithin runs a script that might never end: at the deadline its process
// group is killed and the test fails.
func (tr *dhcpTree) runWithin(d time.Duration, script string, extra ...string) (stderr string, rc int) {
	tr.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	c := exec.CommandContext(ctx, "sh", "-c", NodeCommand(script))
	c.Env = tr.env(extra...)
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	c.Cancel = func() error { return syscall.Kill(-c.Process.Pid, syscall.SIGKILL) }
	var e bytes.Buffer
	c.Stderr = &e
	err := c.Run()
	if ctx.Err() != nil {
		tr.t.Fatalf("the script did not end within %s", d)
	}
	if ee, ok := err.(*exec.ExitError); ok {
		return e.String(), ee.ExitCode()
	}
	must(tr.t, err)
	return e.String(), 0
}

// The production script against an ifupdown2 that is busy N times.
func TestRevert_RetriesAFailingReloadUntilItSucceeds(t *testing.T) {
	for _, fails := range []int{0, 1, 7} {
		tr := newDHCPTree(t)
		tr.installRun(tRun, "applying:"+tRun+":"+tIface)
		errOut, rc := tr.runWithin(time.Minute, tr.P.RevertScript(tRun), "T_SLEEP_LOG=1", fmt.Sprintf("T_IFRELOAD_FAILS=%d", fails))
		if rc != 0 {
			t.Fatalf("fails=%d: revert exited %d: %s", fails, rc, errOut)
		}
		tr.wantState("reverted:" + tRun + ":" + tIface)
		if a, s := tr.count("ifreload "), tr.count("sleep 5"); a != fails+1 || s != fails {
			t.Errorf("fails=%d: %d attempts and %d waits of 5s", fails, a, s)
		}
		// every attempt saw the restored files, the state reverting and no hook
		for _, l := range strings.Split(tr.events(), "\n") {
			if strings.HasPrefix(l, "ifreload ") && (!strings.Contains(l, "state=reverting:") || !strings.Contains(l, "hook=absent") || !strings.Contains(l, "ifaces="+sha16(tIfs0))) {
				t.Errorf("fails=%d: attempt %q", fails, l)
			}
		}
		if got := strings.Count(errOut, "retrying every"); got != min(fails, 1) {
			t.Errorf("fails=%d: the retry notice was printed %d times", fails, got)
		}
	}
}

// The production bound: 720 attempts, 5s apart, then the failure as before.
func TestRevert_GivesUpAfterTheBound(t *testing.T) {
	tr := newDHCPTree(t)
	tr.installRun(tRun, "applying:"+tRun+":"+tIface)
	errOut, rc := tr.runWithin(time.Minute, tr.P.RevertScript(tRun), "T_SLEEP_LOG=1", "T_IFRELOAD_RC=1")
	if rc != 1 || !strings.Contains(errOut, "giving up") {
		t.Fatalf("revert exited %d: %s", rc, errOut)
	}
	if a, s := tr.count("ifreload "), tr.count("sleep 5"); a != 720 || s != 719 {
		t.Errorf("%d attempts and %d waits, want 720 and 719", a, s)
	}
	tr.wantState("reverting:" + tRun + ":" + tIface)
}

// node.lock is held between the attempts: no commit (and so no other taker of
// the lock) gets in while the revert waits.
func TestRevert_HoldsTheLockBetweenAttempts(t *testing.T) {
	tr := newDHCPTree(t)
	tr.installRun(tRun, "applying:"+tRun+":"+tIface)
	tr.boundRevert(tRun, 3, 2)
	c := exec.Command("sh", "-c", NodeCommand(tr.P.RevertScript(tRun)))
	c.Env = tr.env("T_IFRELOAD_FAILS=1")
	must(t, c.Start())
	for i := 0; tr.count("ifreload ") == 0 && i < 500; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	out, _, rc := tr.run(RenderCommit(tr.P, tRun, tIface, 1))
	if rc != 11 {
		t.Errorf("a commit during the retry exited %d (%s), want 11: lock not obtained", rc, out)
	}
	if err := c.Wait(); err != nil {
		t.Fatalf("revert: %v", err)
	}
	if out, _, rc := tr.run(RenderCommit(tr.P, tRun, tIface, 1)); rc != 10 {
		t.Errorf("a commit after the revert exited %d (%s), want 10", rc, out)
	}
}

// The verb's abort runs revert.sh over SSH under a 30s bound. Cut off while it
// retries (its whole process group killed, as sshd does), the timer's later run
// (no --force) finishes it, and the timer was not stopped.
func TestRevertNow_CutOffWhileRetryingIsResumedByTheTimer(t *testing.T) {
	tr := newDHCPTree(t)
	tr.installRun(tRun, "applying:"+tRun+":"+tIface)
	must(t, os.Chmod(tr.P.RevertScript(tRun), 0o700))
	c := exec.Command("sh", "-c", NodeCommand(RenderRevertNow(tr.P, tRun)))
	c.Env = tr.env("T_IFRELOAD_RC=1")
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	must(t, c.Start())
	for i := 0; tr.count("ifreload ") == 0 && i < 500; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	must(t, syscall.Kill(-c.Process.Pid, syscall.SIGKILL))
	_ = c.Wait()
	tr.wantState("reverting:" + tRun + ":" + tIface)
	if tr.count("systemctl stop") != 0 {
		t.Errorf("the timer was stopped: %s", tr.events())
	}
	if _, errOut, rc := tr.run(tr.P.RevertScript(tRun)); rc != 0 {
		t.Fatalf("the timer's revert exited %d: %s", rc, errOut)
	}
	tr.wantState("reverted:" + tRun + ":" + tIface)
}

func TestRevertNow_StopsTheTimerOnlyWhenTheRevertSucceeded(t *testing.T) {
	for _, c := range []struct {
		env       string
		rc, stops int
	}{{"T_IFRELOAD_RC=0", 0, 1}, {"T_IFRELOAD_RC=1", 1, 0}} {
		tr := newDHCPTree(t)
		tr.installRun(tRun, "applying:"+tRun+":"+tIface)
		tr.boundRevert(tRun, 2, 0)
		must(t, os.Chmod(tr.P.RevertScript(tRun), 0o700))
		_, errOut, rc := tr.run(RenderRevertNow(tr.P, tRun), c.env)
		if rc != c.rc || tr.count("systemctl stop") != c.stops {
			t.Errorf("%s: rc %d, %d stops, want %d and %d: %s", c.env, rc, tr.count("systemctl stop"), c.rc, c.stops, errOut)
		}
	}
}
