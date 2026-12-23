package idempotent

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/suykerbuyk/pveforge/internal/sshexec"
)

// ---- AC-A1 / AC-A2: the reload command, as text and as run by a real sh ----

func TestReload_TheScriptIsExactlyTheOneStrategyCommand(t *testing.T) { // A1-1
	got := RenderReload(DefaultDHCPPaths(), tRun)
	if want := TagReload + "\nsystemctl --no-block reload networking\n"; got != want {
		t.Errorf("RenderReload = %q, want %q", got, want)
	}
	for _, bad := range []string{"setsid", "ifreload", "systemd-run", "nohup", ">", "restart", "&"} {
		if strings.Contains(got, bad) {
			t.Errorf("the reload script contains %q: %q", bad, got)
		}
	}
}

func TestReload_RealShRunsExactlyOneSystemctlWithTheExactArgv(t *testing.T) { // A2-1..3
	for _, rc := range []int{0, 1} {
		tr := newDHCPTree(t)
		dir := t.TempDir()
		stub := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$T_REC\"\nexit " + string(rune('0'+rc)) + "\n"
		must(t, os.WriteFile(filepath.Join(dir, "systemctl"), []byte(stub), 0o755))
		rec := filepath.Join(dir, "rec")
		_, _, got := tr.run(RenderReload(tr.P, tRun), "PATH="+dir+":"+os.Getenv("PATH"), "T_REC="+rec)
		if got != rc {
			t.Errorf("rc %d: the script exited %d (the status must propagate)", rc, got)
		}
		b, err := os.ReadFile(rec)
		if err != nil {
			t.Fatalf("rc %d: the stub was never run: %v", rc, err)
		}
		if string(b) != "--no-block reload networking\n" {
			t.Errorf("rc %d: the commands run were %q, want exactly one `--no-block reload networking`", rc, b)
		}
	}
}

func TestReload_IsTheLastWriteBeforeTheReadBack_AndArmIsTheOnlySystemdRun(t *testing.T) { // A1-2
	n := newFakeNode(t)
	op := n.op()
	if _, err := ensure(bg, op); err != nil {
		t.Fatal(err)
	}
	w := n.wrote()
	r := slices.Index(w, "write:reload")
	if r < 0 || w[r-1] != "writefile:"+n.p.Interfaces {
		t.Fatalf("write order %v: the reload must follow the interfaces file", w)
	}
	if w[r+1] != "write:commit" {
		t.Errorf("after the reload the next write is %q, want the commit (nothing in between)", w[r+1])
	}
	nsd := 0
	for _, s := range n.sent {
		if strings.Contains(s, "systemd-run") {
			nsd++
			if !strings.Contains(s, TagArm) {
				t.Errorf("a systemd-run outside the arm: %.120q", s)
			}
		}
	}
	if nsd != 1 {
		t.Errorf("systemd-run appears in %d commands, want 1 (the arm)", nsd)
	}
}

// ---- AC-A3: the four outcomes of sending the reload ----

func TestSend_ReloadOutcomes(t *testing.T) {
	// (a) rc 0: the completion wait runs, then the node is judged
	n := newFakeNode(t)
	op := n.op()
	if _, err := ensure(bg, op); err != nil || !op.Report.ReloadStatusSet || op.Report.ReloadStatus != 0 {
		t.Fatalf("(a) err %v report %+v", err, op.Report)
	}
	// (b) rc N: a definite failure, armed, exit 1 (not unknown)
	n = newFakeNode(t)
	n.reloadRC = 5
	op = n.op()
	_, err := ensure(bg, op)
	if err == nil || IsDHCPUnknown(err) || !strings.Contains(err.Error(), "reload the interfaces: exited 5") || !strings.Contains(err.Error(), "dead-man revert is armed") {
		t.Errorf("(b) err %v", err)
	}
	// (c) a transport error that is not ErrNoCommandSent: the read-back goes on
	n = newFakeNode(t)
	n.reloadErr = errors.New("connection reset")
	op = n.op()
	if _, err := ensure(bg, op); err != nil {
		t.Errorf("(c) err %v", err)
	}
	if !slices.Contains(n.log, "read:facts") || n.reloads != 1 {
		t.Errorf("(c) log %v", n.log)
	}
	// (d) ErrNoCommandSent: a definite failure, armed
	n = newFakeNode(t)
	n.reloadErr = sshexec.ErrNoCommandSent
	op = n.op()
	_, err = ensure(bg, op)
	if err == nil || IsDHCPUnknown(err) || !strings.Contains(err.Error(), "dead-man revert is armed") {
		t.Errorf("(d) err %v", err)
	}
}

// ---- AC-A4: the plan pass refuses before ANY write ----

func TestPlanPass_Refusals(t *testing.T) {
	str := func(s string) *string { return &s }
	cases := []struct {
		id   string
		mod  func(*fakeNode)
		want string // an observed property=value or reason in the message
	}{
		{"a LoadState", func(n *fakeNode) { n.net.load = "not-found" }, "LoadState=not-found"},
		{"b ActiveState inactive", func(n *fakeNode) { n.net.active = "inactive" }, "ActiveState=inactive"},
		{"b2 ActiveState failed", func(n *fakeNode) { n.net.active = "failed" }, "ActiveState=failed"},
		{"c no ExecReload", func(n *fakeNode) { n.net.execReloadEmpty = true }, "empty ExecReload"},
		{"c2 CanReload no", func(n *fakeNode) { n.net.canReload = "no" }, "CanReload=no"},
		{"d unreadable section", func(n *fakeNode) { n.net.showRC, n.net.showErr = 1, "Failed to connect to bus" }, "could not be read"},
		{"e Type simple", func(n *fakeNode) { n.net.typ = "simple" }, "Type=simple"},
		{"e2 RemainAfterExit no", func(n *fakeNode) { n.net.rae = "no" }, "RemainAfterExit=no"},
		{"f KillMode process", func(n *fakeNode) { n.net.killMode = "process" }, "KillMode=process"},
		{"f2 KillMode none", func(n *fakeNode) { n.net.killMode = "none" }, "KillMode=none"},
		{"g Delegate yes", func(n *fakeNode) { n.net.delegate = "yes" }, "Delegate=yes"},
		{"j cgroup v1", func(n *fakeNode) { n.net.cgroupV1 = true }, "not v2"},
		{"k queued job", func(n *fakeNode) { n.net.jobs = []string{"77 networking.service reload running"} }, "queued job"},
		{"l EXCLUDE_INTERFACES", func(n *fakeNode) { n.net.defaults = str("EXCLUDE_INTERFACES=\"vmbr0 eth9\"\n") }, "EXCLUDE_INTERFACES"},
		{"m EXTRA_ARGS", func(n *fakeNode) { n.net.defaults = str("EXTRA_ARGS=\"--exclude lo -v\"\n") }, "EXTRA_ARGS"},
	}
	for _, c := range cases {
		n := newFakeNode(t)
		c.mod(n)
		op := n.op()
		step, err := ensure(bg, op)
		if step != "preflight" || err == nil {
			t.Errorf("%s: step %q err %v (want a refusal in the plan pass)", c.id, step, err)
			continue
		}
		if IsDHCPUnknown(err) {
			t.Errorf("%s: a refusal is not an unknown outcome", c.id)
		}
		if !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "nothing was written") {
			t.Errorf("%s: message %q lacks %q or the 'nothing was written' remedy", c.id, err, c.want)
		}
		if w := n.wrote(); len(w) != 0 || n.reserves != 0 || slices.Contains(n.log, "read:reserve-accepted") {
			t.Errorf("%s: the log holds a write before the refusal: %v (reserves %d)", c.id, w, n.reserves)
		}
	}
}

func TestPlanPass_OKCases(t *testing.T) { // A4-ok and the idle-unit ruling
	str := func(s string) *string { return &s }
	for name, mod := range map[string]func(*fakeNode){
		"idle unit, empty ControlGroup (the static node)": func(n *fakeNode) { n.net.cg = "" },
		"KillMode mixed":                     func(n *fakeNode) { n.net.killMode = "mixed" },
		"EXCLUDE_INTERFACES not naming it":   func(n *fakeNode) { n.net.defaults = str("EXCLUDE_INTERFACES=\"eth9\"\n") },
		"EXTRA_ARGS only logging":            func(n *fakeNode) { n.net.defaults = str("EXTRA_ARGS=\"-v -d --syslog\"\n") },
		"defaults file unreadable as absent": func(n *fakeNode) { n.net.defaults = nil },
	} {
		n := newFakeNode(t)
		mod(n)
		if step, err := ensure(bg, n.op()); step != "apply" || err != nil {
			t.Errorf("%s: step %q err %v", name, step, err)
		}
	}
}

// ---- AC-A5: e9 ----

func e9Run(t *testing.T, mod func(*fakeNode)) (*fakeNode, *DHCPEnsure, error) {
	t.Helper()
	n := newFakeNode(t)
	mod(n)
	op := n.op()
	_, err := ensure(bg, op)
	return n, op, err
}

func TestE9(t *testing.T) {
	_, op, err := e9Run(t, func(n *fakeNode) {})
	if err != nil || op.Report.ClientUnit != unitCG { // A5-1 control: equal passes
		t.Fatalf("equal: err %v client_unit %q", err, op.Report.ClientUnit)
	}
	for _, c := range []struct{ id, cg string }{
		{"A5-2 a literal path is not the unit's", "/system.slice/other.service"},
		{"A5-3 the session scope", sessionCG},
		{"A5-4 the revert unit", "/system.slice/pveforge-dhcp-revert-" + tRun + ".service"},
		{"A5-5 contains", "/system.slice/not-networking.service"},
		{"A5-6 a descendant", unitCG + "/child"},
		{"A5-7 a prefix", "/system.slice"},
	} {
		n, op, err := e9Run(t, func(n *fakeNode) { n.client.cg = c.cg })
		_ = n
		if err == nil || !strings.Contains(err.Error(), "e9") {
			t.Errorf("%s: err %v, want an e9 failure", c.id, err)
			continue
		}
		if op.Report.ClientUnit != c.cg {
			t.Errorf("%s: client_unit %q, want the client's own %q", c.id, op.Report.ClientUnit, c.cg)
		}
	}
	// the unit's ControlGroup is DERIVED: another path equal on both sides passes
	_, op, err = e9Run(t, func(n *fakeNode) {
		n.unitCGAfter, n.client.cg = "/system.slice/networking-other.service", "/system.slice/networking-other.service"
	})
	if err != nil || op.Report.ClientUnit != "/system.slice/networking-other.service" {
		t.Errorf("a derived path: err %v client_unit %q", err, op.Report.ClientUnit)
	}
	// an EMPTY unit ControlGroup after the reload cannot equal anything
	_, _, err = e9Run(t, func(n *fakeNode) { n.unitCGAfter = "" })
	if err == nil || !strings.Contains(err.Error(), "e9") {
		t.Errorf("an empty ControlGroup: err %v", err)
	}
}

// ---- AC-A6: the no-op re-run ----

func TestNoOp_SessionScopeClientIsReportOnly(t *testing.T) { // A6-1
	n := newFakeNode(t)
	n.converted(tRun)
	n.client.cg = sessionCG
	op := n.op()
	step, err := ensure(bg, op)
	if step != "satisfied" || err != nil || len(n.wrote()) != 0 {
		t.Fatalf("step %s err %v wrote %v", step, err, n.wrote())
	}
	if op.Report.ClientUnit != sessionCG || op.Report.Changed {
		t.Errorf("client_unit %q changed %t", op.Report.ClientUnit, op.Report.Changed)
	}
	if len(op.Report.Warnings) != 1 || !strings.Contains(op.Report.Warnings[0], sessionCG) {
		t.Errorf("warnings %v, want exactly one notice naming the client's cgroup", op.Report.Warnings)
	}
	if n.reserves != 0 || n.reloads != 0 {
		t.Errorf("reserves %d reloads %d", n.reserves, n.reloads)
	}
}

func TestNoOp_UnitClientIsSilent(t *testing.T) { // A6-2
	n := newFakeNode(t)
	n.converted(tRun)
	op := n.op()
	step, err := ensure(bg, op)
	if step != "satisfied" || err != nil || len(op.Report.Warnings) != 0 || op.Report.ClientUnit != unitCG {
		t.Errorf("step %s err %v warnings %v client_unit %q", step, err, op.Report.Warnings, op.Report.ClientUnit)
	}
}

// ---- AC-A11: the completion predicate ----

func TestCompletion(t *testing.T) {
	type c struct {
		id   string
		mod  func(*fakeNode)
		unk  bool
		want string // text of the error, "" = success
	}
	older := func(n *fakeNode) {
		n.net.rec = execRec{start: stamp(n.clock.Add(-time.Hour)), stop: stamp(n.clock.Add(-time.Hour + time.Second)), code: "exited", status: "0"}
	}
	for _, k := range []c{
		{"A11-4 completed success", func(n *fakeNode) {}, false, ""},
		{"A11-4b with an older record as the baseline", func(n *fakeNode) { older(n) }, false, ""},
		{"A11-1 started then failed, status 7", func(n *fakeNode) { n.reloadMode = "fail" }, false, "exited 7"},
		{"A11-2 a stale previous record", func(n *fakeNode) { older(n); n.reloadMode = "stale" }, true, "not seen to complete"},
		{"A11-3 a pending placeholder", func(n *fakeNode) { n.reloadMode = "pending" }, true, "not seen to complete"},
		{"A11-3b placeholder fields with ActiveState=active", func(n *fakeNode) { n.reloadMode = "placeholder-active" }, true, "not seen to complete"},
		{"A11-5 status 0 but the unit is not active", func(n *fakeNode) { n.reloadMode = "inactive-after" }, false, "ActiveState=failed"},
		{"slow: completes on the 3rd read", func(n *fakeNode) { n.reloadMode, n.slowReads = "slow", 2 }, false, ""},
	} {
		n := newFakeNode(t)
		k.mod(n)
		op := n.op()
		_, err := ensure(bg, op)
		switch {
		case k.want == "" && err != nil:
			t.Errorf("%s: err %v", k.id, err)
		case k.want != "" && (err == nil || !strings.Contains(err.Error(), k.want)):
			t.Errorf("%s: err %v, want %q", k.id, err, k.want)
		case err != nil && IsDHCPUnknown(err) != k.unk:
			t.Errorf("%s: unknown=%t, want %t (%v)", k.id, IsDHCPUnknown(err), k.unk, err)
		}
		if k.unk && err != nil { // A11-8: exit 3, armed, NO revert-now, no commit
			if slices.Contains(n.log, "write:revert-now") || slices.Contains(n.log, "write:commit") {
				t.Errorf("%s: a pending reload must not revert now or commit: %v", k.id, n.wrote())
			}
			if op.Report.Outcome != "unknown" || !strings.Contains(err.Error(), "stays armed and starts restoring") || !strings.Contains(err.Error(), "restored only once the reload ends") || len(op.Report.Recover) == 0 {
				t.Errorf("%s: outcome %q recover %v err %v", k.id, op.Report.Outcome, op.Report.Recover, err)
			}
		}
		if k.want == "ActiveState=failed" || k.want == "exited 7" { // the failure path: armed, exit 1, no commit
			if slices.Contains(n.log, "write:commit") || !strings.Contains(err.Error(), "dead-man revert is armed") {
				t.Errorf("%s: a failed reload is an armed failure with no commit: %v / %v", k.id, err, n.wrote())
			}
		}
	}
	// A11-6/7: two queued reloads: the LAST record's status is reported and the
	// run says it is not attributable
	n := newFakeNode(t)
	n.reloadMode, n.slowReads = "two-queued", 1
	op := n.op()
	if _, err := ensure(bg, op); err != nil {
		t.Fatalf("A11-6: %v", err)
	}
	if !strings.Contains(strings.Join(op.Report.Warnings, "|"), "cannot be attributed") || !op.Report.ReloadStatusSet || op.Report.ReloadStatus != 0 {
		t.Errorf("A11-6: warnings %v status %d/%t", op.Report.Warnings, op.Report.ReloadStatus, op.Report.ReloadStatusSet)
	}
}

// the revert deadline must outlast the whole post-apply budget (MV)
func TestRevertDeadline_OutlastsThePostApplyBudget(t *testing.T) {
	want := DHCPPhaseApply + DHCPPhaseReconnect + DHCPPhaseRead + DHCPPhaseStable + DHCPPhaseCommit + DHCPMargin
	if got := DHCPMinRevertAfter(); got != want || got != 245*time.Second {
		t.Errorf("DHCPMinRevertAfter = %s, want %s = 245s", got, want)
	}
	n := newFakeNode(t)
	op := n.op()
	op.RevertAfter = want - time.Second
	if step, err := ensure(bg, op); step != "preflight" && step != "read" || err == nil || len(n.wrote()) != 0 {
		t.Errorf("below the minimum: step %s err %v wrote %v", step, err, n.wrote())
	}
}

// ---- AC-A8: the facts script's sections ----

func TestFacts_ClientCgroupIsReadForOneValidatedPid(t *testing.T) {
	n := newFakeNode(t)
	n.converted(tRun)
	f := ParseDHCPFacts(n.factsOut())
	if cg, ok := f.ClientUnit(); !ok || cg != unitCG { // control
		t.Fatalf("ClientUnit = %q %t", cg, ok)
	}
	for _, name := range []string{"pidstart0", "pidstart1", "cgroup", "netunit", "netjobs", "selfcgroup", "netdefaults", "bootid"} {
		s := f.sec(name)
		if !s.Present {
			t.Errorf("section %s is not printed by the real script", name)
		}
	}
	// A8-1: a malformed pid is not trusted and /proc is never read through it
	for _, pid := range []string{"../self", "0", "12abc", "-1", ""} {
		tr := newDHCPTree(t)
		tr.P.Proc = "/proc"
		ff := tr.factsWithPidfile(pid+"\n", true)
		if _, ok := ff.ClientUnit(); ok {
			t.Errorf("pidfile %q: a client cgroup was read", pid)
		}
		if s := ff.sec("cgroup"); s.RC == 0 {
			t.Errorf("pidfile %q: cgroup section rc 0: %q", pid, s.Text())
		}
	}
	// A8-3: a start time that changed between the two probes: unread, never a mismatch pass
	g := ParseDHCPFacts(strings.Replace(n.factsOut(), "@@begin pidstart1\n"+"987654", "@@begin pidstart1\n"+"987655", 1))
	if _, ok := g.ClientUnit(); ok {
		t.Error("a pid whose start time changed between the probes was trusted")
	}
	// A8-4: no probe's stderr is discarded: a section's failure text reaches the report
	h := ParseDHCPFacts(strings.Replace(n.factsOut(), "@@begin cgroup\n0::"+unitCG, "@@begin cgroup\ncat: /proc/4242/cgroup: Permission denied", 1))
	if s := h.sec("cgroup"); !strings.Contains(s.Text(), "Permission denied") {
		t.Errorf("the failure text is not carried: %q", s.Text())
	}
	if strings.Contains(FactsScript(DefaultDHCPPaths(), tIface), "2>/dev/null\n") && strings.Contains(factsNetSteps(), "2>/dev/null") {
		t.Error("a networking probe discards its stderr")
	}
	if strings.Contains(factsNetSteps(), "2>/dev/null") || strings.Contains(factsClientSteps()[strings.Index(factsClientSteps(), "s pidstart0"):], "2>/dev/null") {
		t.Error("a probe discards its stderr (2>/dev/null)")
	}
}

// ---- AC-A12: where the operator is pointed ----

func TestRecover_PointsAtTheJournalNotAtIfreloadLog(t *testing.T) {
	n := newFakeNode(t)
	n.reloadMode = "pending"
	op := n.op()
	_, err := ensure(bg, op)
	if err == nil {
		t.Fatal("want exit 3")
	}
	all := strings.Join(op.Report.Recover, "\n") + "\n" + err.Error() + "\n" + strings.Join(op.Report.Plan, "\n")
	if !strings.Contains(all, "journalctl -u networking --since '") || !strings.Contains(all, "systemctl show networking -p ExecReload") {
		t.Errorf("no journal pointer:\n%s", all)
	}
	if strings.Contains(all, "ifreload.log") {
		t.Errorf("a text points at ifreload.log:\n%s", all)
	}
	if pl := strings.Join(n.op().PlanLines(), "\n"); !strings.Contains(pl, "systemctl --no-block reload networking") || strings.Contains(pl, "detached") {
		t.Errorf("the plan does not name the strategy: %v", pl)
	}
}

// ---- the schema/docs: an anchored regexp that FAILS when its anchor is absent ----

func repoFile(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// docsStrategy checks that text holds the anchor (so the check cannot pass on a
// file that has lost the paragraph) and that, within its window, the old
// strategy phrase is absent and the new one present.
func docsStrategy(file, text, anchor string) []string {
	var out []string
	re := regexp.MustCompile(`(?s)` + anchor + `.{0,900}`)
	m := re.FindString(text)
	if m == "" {
		return []string{file + ": the anchor " + anchor + " is not in the file: the check would pass on nothing"}
	}
	if regexp.MustCompile(`detached\s+` + "`?" + `ifreload|setsid`).MatchString(m) {
		out = append(out, file+": still describes the detached ifreload strategy")
	}
	if !strings.Contains(m, "systemctl --no-block reload networking") && !strings.Contains(m, "systemctl-reload-networking") {
		out = append(out, file+": does not name the new strategy near its anchor")
	}
	return out
}

func TestDocs_TheStrategyIsDescribedEverywhere(t *testing.T) {
	for _, d := range []struct{ file, anchor string }{
		{"README.md", `rewrites the stanza; reloads`},
		{"docs/man/pveforge-network-dhcp-ensure.1", `rewrites the`},
	} {
		for _, p := range docsStrategy(d.file, repoFile(t, d.file), d.anchor) {
			t.Error(p)
		}
	}
	if repoFile(t, "README.md") != "" && strings.Contains(repoFile(t, "README.md"), "against\n  `systemctl reload networking`) are owed") {
		t.Error("README still lists the strategy choice as owed a live run")
	}
}

func TestDocs_TheCheckFailsWhenItsAnchorIsAbsent(t *testing.T) { // MD2
	if got := docsStrategy("x", "nothing about the verb here", "rewrites the stanza; reloads"); len(got) != 1 || !strings.Contains(got[0], "anchor") {
		t.Errorf("a text without the anchor must FAIL the check, got %v", got)
	}
	if got := docsStrategy("x", "rewrites the stanza; reloads with a detached `ifreload -a`; then", "rewrites the stanza; reloads"); len(got) == 0 {
		t.Error("the old phrase must fail the check")
	}
	if got := docsStrategy("x", "rewrites the stanza; reloads with `systemctl --no-block reload networking`; then", "rewrites the stanza; reloads"); len(got) != 0 {
		t.Errorf("the new phrase must pass: %v", got)
	}
}

// ---- the fake's `systemctl show` bytes are pinned to bytes measured on a real systemd ----

func sampleProps(t *testing.T, name string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "netunit", "testdata", "systemd", name))
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]string{}
	for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		k, v, _ := strings.Cut(l, "=")
		m[k] = v
	}
	return m
}

// (the parser-side pins of the same samples moved to internal/netunit: TestSamples_*)
func TestShowSamples_TheFakesShowBytesHaveTheShapeOfARealSystemd(t *testing.T) {
	re := regexp.MustCompile(`start_time=\[[^\]]*\] ; stop_time=\[[^\]]*\] ; pid=\d+ ; code=\S+ ; status=\S+ }$`)
	for _, name := range []string{"idle_active_never_reloaded.txt", "reloading_placeholder.txt", "completed_ok.txt", "completed_status7.txt"} {
		p := sampleProps(t, name)
		fake := map[string]string{}
		for _, l := range strings.Split(strings.TrimRight(netShowText(defaultNet(), "/x"), "\n"), "\n") {
			k, v, _ := strings.Cut(l, "=")
			fake[k] = v
		}
		for k := range p {
			if _, ok := fake[k]; !ok {
				t.Errorf("%s: the real systemd prints %s, the fake's show does not", name, k)
			}
		}
		for k := range fake {
			if _, ok := p[k]; !ok {
				t.Errorf("%s: the fake prints %s, the real systemd does not", name, k)
			}
		}
		if !re.MatchString(p["ExecReload"]) || !re.MatchString(fake["ExecReload"]) {
			t.Errorf("%s: ExecReload shapes differ: real %q fake %q", name, p["ExecReload"], fake["ExecReload"])
		}
	}
}

// ---- AC-A11-7: the record the verb can read is the LAST reload's ----

// A failed reload followed by a successful one, both finished between two reads:
// only the last record exists and the job list never showed two jobs. The verb
// can prove nothing about attribution; it reports the last record's status and
// the e1-e9 read-back is the independent proof. Nothing it prints claims the
// record is this run's own reload.
func TestLastRecord_RapidCompletionOfTwoReloads(t *testing.T) {
	n := newFakeNode(t)
	n.reloadMode = "rapid-two"
	op := n.op()
	if _, err := ensure(bg, op); err != nil {
		t.Fatalf("the read-back passes, so the run converts: %v", err)
	}
	r := op.Report
	if !r.ReloadStatusSet || r.ReloadStatus != 0 || r.Outcome != "converted" || r.Checks[8] != CheckPass {
		t.Errorf("status %d/%t outcome %q e9 %q", r.ReloadStatus, r.ReloadStatusSet, r.Outcome, r.Checks[8])
	}
	for _, w := range r.Warnings {
		if strings.Contains(w, "this run's reload") || strings.Contains(w, "attributed to this") && !strings.Contains(w, "cannot be attributed") {
			t.Errorf("a notice claims attribution: %q", w)
		}
	}
	if len(r.Warnings) != 0 {
		t.Errorf("the verb saw one job and must not invent a notice: %v", r.Warnings)
	}
}

// the same, but the job list DID show two queued jobs once: the notice says
// "LAST reload", "cannot be attributed" and that it is NOT exhaustive.
func TestLastRecord_TwoQueuedJobsNoticeIsHonestAndNotExhaustive(t *testing.T) {
	n := newFakeNode(t)
	n.reloadMode, n.slowReads = "two-queued", 1
	op := n.op()
	if _, err := ensure(bg, op); err != nil {
		t.Fatal(err)
	}
	r := op.Report
	if !r.ReloadStatusSet || r.ReloadStatus != 0 || len(r.Warnings) != 1 {
		t.Fatalf("status %d/%t warnings %v", r.ReloadStatus, r.ReloadStatusSet, r.Warnings)
	}
	w := r.Warnings[0]
	for _, must := range []string{"LAST reload", "cannot be attributed", "not exhaustive", "independent proof"} {
		if !strings.Contains(w, must) {
			t.Errorf("the notice lacks %q: %q", must, w)
		}
	}
	for _, never := range []string{"this run's reload", "every reload", "exactly one", "all reloads"} {
		if strings.Contains(w, never) {
			t.Errorf("the notice says %q: %q", never, w)
		}
	}
	// and the proof is the read-back: with e9 broken the same record does not make a success
	n = newFakeNode(t)
	n.reloadMode, n.slowReads, n.client.cg = "two-queued", 1, sessionCG
	if _, err := ensure(bg, n.op()); err == nil || !strings.Contains(err.Error(), "e9") {
		t.Errorf("a successful LAST record with a broken read-back must fail: %v", err)
	}
}

// ---- V2: the locale pin and the supported format boundary ----

func TestLocale_TheProbesArePinnedToC(t *testing.T) {
	fs := FactsScript(DefaultDHCPPaths(), tIface)
	for _, want := range []string{"env LC_ALL=C systemctl show --timestamp=us+utc networking.service", "env LC_ALL=C systemctl list-jobs --no-legend"} {
		if strings.Count(fs, want) != 1 {
			t.Errorf("the facts script holds %q %d times, want once", want, strings.Count(fs, want))
		}
	}
	if strings.Contains(strings.ReplaceAll(strings.ReplaceAll(fs, "env LC_ALL=C systemctl show", ""), "env LC_ALL=C systemctl list-jobs", ""), "systemctl show") ||
		strings.Contains(strings.ReplaceAll(fs, "env LC_ALL=C systemctl list-jobs", ""), "systemctl list-jobs") {
		t.Error("a systemctl show/list-jobs read exists outside the pin")
	}
}

// the real sh, under a hostile ambient locale, runs both reads with LC_ALL=C
func TestLocale_RealShRunsTheReadsUnderC(t *testing.T) {
	tr := newDHCPTree(t)
	dir := t.TempDir()
	rec := filepath.Join(dir, "rec")
	stub := "#!/bin/sh\nprintf '%s|%s\\n' \"$LC_ALL\" \"$1\" >> \"$T_REC\"\nexit 0\n"
	must(t, os.WriteFile(filepath.Join(dir, "systemctl"), []byte(stub), 0o755))
	script := factsPrelude(tr.P, tIface) + "\n" + factsNetSteps()
	tr.run(script, "PATH="+dir+":"+os.Getenv("PATH"), "T_REC="+rec, "LC_ALL=de_DE.UTF-8", "LANG=de_DE.UTF-8")
	b, err := os.ReadFile(rec)
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	for _, want := range []string{"C|show", "C|list-jobs"} {
		if !strings.Contains(got, want) {
			t.Errorf("recorded %q lacks %q (the ambient German locale reached systemctl)", got, want)
		}
	}
	if strings.Contains(got, "de_DE") {
		t.Errorf("recorded %q", got)
	}
}

// HAND-WRITTEN (NOT measured): a node that ignored the pin and printed German
// weekday abbreviations. Its shape is the measured one with "Mo"/"Di" for "Mon"/"Tue".
const germanShow = "{ path=/x ; argv[]=/x reload ; ignore_errors=no ; start_time=[Mo 2026-12-21 10:00:05.000000 UTC] ; stop_time=[Mo 2026-12-21 10:00:06.000000 UTC] ; pid=1 ; code=exited ; status=0 }"

func TestLocale_AForeignTimestampIsRefusedByThePlanPassAndNeverACompletion(t *testing.T) {
	n := newFakeNode(t)
	n.net.rec = execRec{} // replaced by the whole-record override below
	n.net.showText = netShowText(netModelWith(germanShow), "/x")
	step, err := ensure(bg, n.op())
	if step != "preflight" || err == nil || !strings.Contains(err.Error(), "not in the supported format") || len(n.wrote()) != 0 {
		t.Errorf("step %s err %v wrote %v", step, err, n.wrote())
	}
	// during the wait (the node's locale flips after the plan pass): PENDING, exit 3, never a completion
	n = newFakeNode(t)
	n.reloadMode, n.germanAfter = "ok", true
	op := n.op()
	_, err = ensure(bg, op)
	if err == nil || !IsDHCPUnknown(err) || !strings.Contains(err.Error(), "not in the supported format") || op.Report.ReloadStatusSet {
		t.Errorf("err %v unknown=%t status set %t", err, IsDHCPUnknown(err), op.Report.ReloadStatusSet)
	}
	if slices.Contains(n.log, "write:commit") || slices.Contains(n.log, "write:revert-now") {
		t.Errorf("a foreign-locale record must neither commit nor revert now: %v", n.wrote())
	}
}
