package idempotent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The fake node's model of networking.service and of the client's process.
// Neither is hand-written as probe text: the model is written as FILES into the
// temporary tree (a `systemctl show` answer, a list-jobs answer, a /proc
// subtree, /etc/default/networking) and the REAL facts script's client and
// networking probes (factsClientSteps, factsNetSteps) are executed over them
// with the real sh, so a section's text, its exit status and its failure text
// are what the script prints, never a literal of the test's. The one thing a
// test must still supply is the bytes of `systemctl show` itself:
// netShowText renders them in systemd's own property order and format, and
// TestShowSamples_* pins that rendering to bytes measured on a real systemd.

const unitCG = "/system.slice/networking.service"
const sessionCG = "/user.slice/user-0.slice/session-499.scope"

// netModel is networking.service as the node reports it.
type netModel struct {
	load, active, typ, rae, killMode, delegate, canReload string
	execReloadEmpty                                       bool   // no ExecReload at all
	execOverride                                          string // a hand-written ExecReload value
	cg                                                    string // ControlGroup ("" for an idle oneshot)
	frag, dropins, timeoutStart                           string
	showRC                                                int    // non-zero: the probe fails
	showErr                                               string // its stderr
	jobs                                                  []string
	cgroupV1                                              bool
	selfCgroupText                                        string  // overrides /proc/self/cgroup
	defaults                                              *string // nil: /etc/default/networking is absent
	rec                                                   execRec
}

// execRec is the ExecReload record as systemd prints it.
type execRec struct{ start, stop, code, status string }

func idleRec() execRec { return execRec{start: "[n/a]", stop: "[n/a]", code: "(null)", status: "0/0"} }

func defaultNet() netModel {
	return netModel{load: "loaded", active: "active", typ: "oneshot", rae: "yes", killMode: "control-group", delegate: "no",
		canReload: "yes", frag: "/lib/systemd/system/networking.service", timeoutStart: "infinity", rec: idleRec()}
}

const execTimeOut = "Mon 2006-01-02 15:04:05.000000 MST"

func stamp(t time.Time) string { return "[" + t.UTC().Format(execTimeOut) + "]" }

func (r execRec) text(path string) string {
	return fmt.Sprintf("{ path=%s ; argv[]=%s reload ; ignore_errors=no ; start_time=%s ; stop_time=%s ; pid=%d ; code=%s ; status=%s }",
		path, path, r.start, r.stop, map[bool]int{true: 0, false: 1894542}[r.start == "[n/a]"], r.code, r.status)
}

// netShowText renders `systemctl show --timestamp=us+utc` for the model in the
// property order systemd prints and with its exact shapes (pinned to the
// measured samples by TestShowSamples_*).
func netShowText(m netModel, path string) string {
	er := ""
	if !m.execReloadEmpty {
		er = m.rec.text(path)
	}
	if m.execOverride != "" {
		er = m.execOverride
	}
	var b strings.Builder
	for _, kv := range [][2]string{
		{"Type", m.typ}, {"TimeoutStartUSec", m.timeoutStart}, {"RemainAfterExit", m.rae}, {"ExecReload", er},
		{"ControlGroup", m.cg}, {"Delegate", m.delegate}, {"KillMode", m.killMode}, {"LoadState", m.load},
		{"ActiveState", m.active}, {"FragmentPath", m.frag}, {"DropInPaths", m.dropins}, {"CanReload", m.canReload},
	} {
		fmt.Fprintf(&b, "%s=%s\n", kv[0], kv[1])
	}
	return b.String()
}

// fakeNet is netModel plus an override of the whole `systemctl show` answer.
type fakeNet struct {
	netModel
	showText string
}

// clientModel is the dhclient process the node runs (when n.bound).
type clientModel struct {
	cg    string
	start int
}

// stageNet writes the model into the tree: what the stub systemctl answers and
// the /proc subtree the facts script reads.
func (n *fakeNode) stageNet() {
	t, tr := n.t, n.tree
	t.Helper()
	root := tr.root
	if n.net.showText != "" {
		must(t, os.WriteFile(filepath.Join(root, "netshow"), []byte(n.net.showText), 0o644))
	} else {
		must(t, os.WriteFile(filepath.Join(root, "netshow"), []byte(netShowText(n.net.netModel, "/usr/share/ifupdown2/sbin/start-networking")), 0o644))
	}
	rc := n.net.showRC
	must(t, os.WriteFile(filepath.Join(root, "netshow.rc"), []byte(fmt.Sprint(rc)), 0o644))
	if rc != 0 {
		must(t, os.WriteFile(filepath.Join(root, "netshow"), []byte(n.net.showErr+"\n"), 0o644))
	}
	jobs := ""
	for _, j := range n.net.jobs {
		jobs += j + "\n"
	}
	must(t, os.WriteFile(filepath.Join(root, "netjobs"), []byte(jobs), 0o644))
	self := "0::" + sessionCG + "\n"
	if n.net.cgroupV1 {
		self = "12:cpu,cpuacct:/user.slice\n11:memory:/user.slice\n1:name=systemd:/user.slice/user-0.slice/session-1.scope\n"
	}
	if n.net.selfCgroupText != "" {
		self = n.net.selfCgroupText
	}
	must(t, os.WriteFile(filepath.Join(tr.P.Proc, "self/cgroup"), []byte(self), 0o644))
	if n.net.defaults == nil {
		_ = os.Remove(tr.P.NetDefaults)
	} else {
		tr.write(tr.P.NetDefaults, *n.net.defaults)
	}
	// the client
	pf := filepath.Join(tr.P.PidDir, "dhclient."+tIface+".pid")
	_ = os.RemoveAll(filepath.Join(tr.P.Proc, "4242"))
	if !n.bound {
		_ = os.Remove(pf)
		return
	}
	tr.write(pf, "4242\n")
	pd := filepath.Join(tr.P.Proc, "4242")
	must(t, os.MkdirAll(pd, 0o755))
	must(t, os.Symlink("/usr/sbin/dhclient", filepath.Join(pd, "exe")))
	tr.write(filepath.Join(pd, "stat"), fmt.Sprintf("4242 (dhclient) S 1 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 %d 1234567 100 18446744073709551615\n", n.client.start))
	tr.write(filepath.Join(pd, "cmdline"), strings.ReplaceAll(n.argv(), "\n", "\x00")+"\x00")
	tr.write(filepath.Join(pd, "cgroup"), "0::"+n.client.cg+"\n")
}

// factsSubset runs the real client and networking steps of the facts script
// over the staged tree and returns their sections' text.
func (n *fakeNode) factsSubset() string {
	n.t.Helper()
	if n.germanAfter && n.reloads > 0 {
		n.net.showText = netShowText(netModelWith(germanShow), "/x")
	}
	n.stageNet()
	script := factsPrelude(n.p, tIface) + "\n" + factsClientSteps() + "\n" + factsNetSteps()
	out, errOut, rc := n.tree.run(script)
	if rc != 0 {
		n.t.Fatalf("the facts subset exited %d: %s", rc, errOut)
	}
	return out
}

// onReload applies the model's reload outcome to the unit's ExecReload record.
func (n *fakeNode) onReload() {
	m := &n.net
	now := n.clock
	switch n.reloadMode {
	case "", "ok":
		m.rec = execRec{start: stamp(now), stop: stamp(now.Add(time.Second)), code: "exited", status: "0"}
	case "fail":
		m.rec = execRec{start: stamp(now), stop: stamp(now.Add(time.Second)), code: "exited", status: "7"}
	case "pending":
		m.rec = execRec{start: stamp(now), stop: "[n/a]", code: "(null)", status: "0/0"}
		m.active = "reloading"
	case "placeholder-active":
		m.rec = execRec{start: stamp(now), stop: "[n/a]", code: "(null)", status: "0/0"}
	case "inactive-after":
		m.rec = execRec{start: stamp(now), stop: stamp(now.Add(time.Second)), code: "exited", status: "0"}
		m.active = "failed"
	case "stale":
		// no new record: the previous reload's (or none)
	case "slow":
		m.rec = execRec{start: stamp(now), stop: "[n/a]", code: "(null)", status: "0/0"}
		m.active = "reloading"
		n.slowLeft = n.slowReads
	case "rapid-two":
		// two reloads (the first failed, status 7) both finished between polls:
		// only the LAST record exists, the job list never showed two jobs
		m.rec = execRec{start: stamp(now.Add(2 * time.Second)), stop: stamp(now.Add(3 * time.Second)), code: "exited", status: "0"}
	case "two-queued":
		m.rec = execRec{start: stamp(now), stop: "[n/a]", code: "(null)", status: "0/0"}
		m.active = "reloading"
		m.jobs = []string{"9001 networking.service reload running", "9002 networking.service reload waiting"}
		n.slowLeft = n.slowReads
		n.finalRec = &execRec{start: stamp(now.Add(2 * time.Second)), stop: stamp(now.Add(3 * time.Second)), code: "exited", status: "0"}
	}
	if m.cg == "" && (n.reloadMode == "" || n.reloadMode == "ok" || n.reloadMode == "fail" || n.reloadMode == "slow" || n.reloadMode == "pending" || n.reloadMode == "placeholder-active" || n.reloadMode == "inactive-after" || n.reloadMode == "two-queued" || n.reloadMode == "rapid-two") {
		m.cg = n.unitCGAfter
	}
}

// tickReload advances a slow reload by one facts read.
func (n *fakeNode) tickReload() {
	m := &n.net
	if m.active != "reloading" || n.reloadMode == "pending" {
		return
	}
	if n.slowLeft > 0 {
		n.slowLeft--
		return
	}
	if n.finalRec != nil {
		m.rec = *n.finalRec
	} else {
		start, _ := time.Parse(execTimeOut, strings.Trim(m.rec.start, "[]"))
		m.rec = execRec{start: m.rec.start, stop: stamp(start.Add(time.Second)), code: "exited", status: "0"}
	}
	m.active = "active"
	m.jobs = nil
}

// netModelWith is the default idle model with a hand-written ExecReload value.
func netModelWith(execReload string) netModel {
	m := defaultNet()
	m.execOverride = execReload
	return m
}
