package netunit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The tests of this package assert its functions directly, on bytes MEASURED on
// a real systemd (testdata/systemd/*.txt: `systemctl --user show --timestamp=us+utc`
// of a scratch oneshot+RemainAfterExit unit), with a property substituted where
// a case needs another value. internal/idempotent keeps one reader of the same
// files (../netunit/testdata/systemd) to pin its fake's `show` shape to them.

func sample(t *testing.T, name string, over map[string]string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "systemd", name))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	seen := map[string]bool{}
	for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		k, v, _ := strings.Cut(l, "=")
		if nv, ok := over[k]; ok {
			v = nv
		}
		seen[k] = true
		out = append(out, k+"="+v)
	}
	for k := range over {
		if !seen[k] {
			t.Fatalf("override %s is not a property of %s", k, name)
		}
	}
	return strings.Join(out, "\n") + "\n"
}

func unitOf(t *testing.T, name string, over map[string]string) Unit {
	t.Helper()
	u, ok := Parse(sample(t, name, over))
	if !ok {
		t.Fatalf("%s does not parse", name)
	}
	return u
}

// ---- Parse / ShowCommand ----

func TestParse_RealBytesAndAnUnreadUnit(t *testing.T) {
	for _, n := range []string{"idle_active_never_reloaded.txt", "reloading_placeholder.txt", "completed_ok.txt", "completed_status7.txt"} {
		u := unitOf(t, n, nil)
		for _, p := range Props {
			if _, ok := u.Props[p]; !ok {
				t.Errorf("%s: property %s missing", n, p)
			}
		}
	}
	if u := unitOf(t, "idle_active_never_reloaded.txt", nil); u.ControlGroup() != "" {
		t.Errorf("an idle oneshot unit has ControlGroup=%q (measured: empty)", u.ControlGroup())
	}
	// one property missing = the unit was not read, never an empty one
	txt := strings.Replace(sample(t, "completed_ok.txt", nil), "KillMode=control-group\n", "", 1)
	if _, ok := Parse(txt); ok {
		t.Error("a unit lacking KillMode parsed as read")
	}
	if _, ok := Parse(""); ok {
		t.Error("empty output parsed as read")
	}
	cmd := ShowCommand()
	if !strings.HasPrefix(cmd, "env LC_ALL=C systemctl show --timestamp=us+utc networking.service") || strings.Contains(cmd, "2>") {
		t.Errorf("ShowCommand = %q", cmd)
	}
	for _, p := range Props {
		if !strings.Contains(cmd, " -p "+p) {
			t.Errorf("ShowCommand lacks -p %s", p)
		}
	}
}

// ---- ParseExecReload on the measured records ----

func TestSamples_ExecReloadRecordKinds(t *testing.T) {
	for _, c := range []struct {
		file             string
		start, stop      bool
		code             string
		status           int
		statusOK, active bool
	}{
		{"idle_active_never_reloaded.txt", false, false, "(null)", 0, true, true},
		{"reloading_placeholder.txt", true, false, "(null)", 0, true, false},
		{"completed_ok.txt", true, true, "exited", 0, true, true},
		{"completed_status7.txt", true, true, "exited", 7, true, true},
	} {
		u := unitOf(t, c.file, nil)
		r := u.Reload()
		if !r.Present || r.StartSet != c.start || r.StopSet != c.stop || r.Code != c.code || r.Status != c.status || r.StatusOK != c.statusOK {
			t.Errorf("%s: %+v", c.file, r)
		}
		if got := u.Props["ActiveState"] == "active"; got != c.active {
			t.Errorf("%s: ActiveState=%s", c.file, u.Props["ActiveState"])
		}
	}
	if r := ParseExecReload(""); r.Present {
		t.Errorf("an empty ExecReload is present: %+v", r)
	}
	// the status is read leniently: the digits before '/'
	if r := ParseExecReload("{ start_time=[n/a] ; stop_time=[n/a] ; code=exited ; status=3/foo }"); !r.StatusOK || r.Status != 3 {
		t.Errorf("status 3/foo: %+v", r)
	}
	if r := ParseExecReload("{ start_time=[n/a] ; stop_time=[n/a] ; code=exited ; status=abc }"); r.StatusOK {
		t.Errorf("status abc read as a number: %+v", r)
	}
}

// ---- Judge: every verdict ----

func TestJudge_EveryVerdict(t *testing.T) {
	idle := unitOf(t, "idle_active_never_reloaded.txt", nil)
	pend := unitOf(t, "reloading_placeholder.txt", nil)
	ok := unitOf(t, "completed_ok.txt", nil)
	bad := unitOf(t, "completed_status7.txt", nil)
	none := Baseline{}
	for _, c := range []struct {
		id     string
		u      Unit
		base   Baseline
		want   Verdict
		status int
		why    string
	}{
		{"A11-4 completed success, no earlier reload", ok, none, Done, 0, "exited 0"},
		{"A11-4 completed success after an older baseline", ok, Baseline{Set: true, Start: ok.Reload().Start.Add(-time.Hour)}, Done, 0, "exited 0"},
		{"A11-1 started then failed, status 7 (Result stays success)", bad, none, Failed, 7, "exited 7"},
		{"A11-2 the previous reload's record (not after the baseline)", ok, BaselineOf(ok), Pending, 0, "not after"},
		{"A11-2 an equal start is not newer", ok, Baseline{Set: true, Start: ok.Reload().Start}, Pending, 0, "not after"},
		{"A11-3 pending placeholder", pend, none, Pending, 0, "has not ended"},
		{"A11-3b placeholder fields with ActiveState=active", unitOf(t, "reloading_placeholder.txt", map[string]string{"ActiveState": "active"}), none, Pending, 0, "has not ended"},
		{"never reloaded", idle, none, Pending, 0, "no reload has started"},
		{"A11-5 status 0 but the unit failed", unitOf(t, "completed_ok.txt", map[string]string{"ActiveState": "failed"}), none, Failed, 0, "ActiveState=failed"},
		{"A11-5 status 0 but the unit is inactive", unitOf(t, "completed_ok.txt", map[string]string{"ActiveState": "inactive"}), none, Failed, 0, "ActiveState=inactive"},
		{"killed: code is not exited", unitOf(t, "completed_ok.txt", map[string]string{"ExecReload": strings.Replace(ok.Props["ExecReload"], "code=exited", "code=killed", 1)}), none, Failed, 0, "code=killed"},
		{"no ExecReload record at all", unitOf(t, "completed_ok.txt", map[string]string{"ExecReload": ""}), none, Pending, 0, "no ExecReload record"},
	} {
		v, st, why := Judge(c.u, c.base)
		if v != c.want || st != c.status || !strings.Contains(why, c.why) {
			t.Errorf("%s: got verdict %d status %d %q; want %d status %d containing %q", c.id, v, st, why, c.want, c.status, c.why)
		}
	}
}

func TestBaselineOf(t *testing.T) {
	if b := BaselineOf(unitOf(t, "idle_active_never_reloaded.txt", nil)); b.Set {
		t.Errorf("never reloaded: %+v", b)
	}
	u := unitOf(t, "completed_ok.txt", nil)
	if b := BaselineOf(u); !b.Set || !b.Start.Equal(u.Reload().Start) {
		t.Errorf("completed: %+v", b)
	}
}

// ---- ParseDefaults and the allowed arguments ----

func TestParseDefaults(t *testing.T) {
	d := ParseDefaults("# c\nEXCLUDE_INTERFACES=\"vmbr0 eth9\"\n  EXTRA_ARGS='-v --syslog'  \nEXCLUDE_INTERFACES=\"eth1\"\nOTHER=1\n")
	if d.ExcludeInterfaces != "eth1" || d.ExtraArgs != "-v --syslog" {
		t.Errorf("%+v (the last assignment wins, quotes are stripped)", d)
	}
	if d := ParseDefaults("#EXCLUDE_INTERFACES=vmbr0\n"); d.ExcludeInterfaces != "" {
		t.Errorf("a comment was read: %+v", d)
	}
	for _, a := range []string{"-v", "-d", "--syslog"} {
		if !allowedExtraArgs[a] {
			t.Errorf("%s must be allowed", a)
		}
	}
	for _, a := range []string{"--exclude", "-X", "-c", "--force"} {
		if allowedExtraArgs[a] {
			t.Errorf("%s must not be allowed", a)
		}
	}
}

// ---- Check: every refusal cell, with its message ----

func okInput(t *testing.T) Input {
	t.Helper()
	return Input{
		Unit:       Probe{Present: true, Text: sample(t, "idle_active_never_reloaded.txt", nil)},
		Jobs:       Probe{Present: true},
		SelfCgroup: Probe{Present: true, Text: "0::/user.slice/user-0.slice/session-1.scope\n"},
		Defaults:   Probe{Present: true, RC: 1, Text: "cat: /etc/default/networking: No such file or directory"},
		Iface:      "vmbr0",
	}
}

func withUnit(t *testing.T, over map[string]string) func(*Input) {
	return func(in *Input) { in.Unit.Text = sample(t, "idle_active_never_reloaded.txt", over) }
}

func TestCheck_OKCases(t *testing.T) { // the measured idle unit passes (ControlGroup is empty: NOT a refusal)
	in := okInput(t)
	if bad := Check(in); len(bad) != 0 {
		t.Errorf("the idle unit is refused: %v", bad)
	}
	for name, mod := range map[string]func(*Input){
		"KillMode mixed":                    withUnit(t, map[string]string{"KillMode": "mixed"}),
		"EXCLUDE_INTERFACES not naming it":  func(in *Input) { in.Defaults = Probe{Present: true, Text: "EXCLUDE_INTERFACES=\"eth9\"\n"} },
		"EXTRA_ARGS only logging":           func(in *Input) { in.Defaults = Probe{Present: true, Text: "EXTRA_ARGS=\"-v -d --syslog\"\n"} },
		"a job on another unit":             func(in *Input) { in.Jobs.Text = "12 ssh.service restart running\n" },
		"an active unit that holds a group": withUnit(t, map[string]string{"ControlGroup": "/system.slice/networking.service"}),
	} {
		in := okInput(t)
		mod(&in)
		if bad := Check(in); len(bad) != 0 {
			t.Errorf("%s: refused: %v", name, bad)
		}
	}
}

func TestCheck_Refusals(t *testing.T) {
	for _, c := range []struct {
		id   string
		mod  func(*Input)
		want string
	}{
		{"a LoadState", withUnit(t, map[string]string{"LoadState": "not-found"}), "networking.service has LoadState=not-found (want loaded)"},
		{"b ActiveState inactive", withUnit(t, map[string]string{"ActiveState": "inactive"}), "ActiveState=inactive (want active)"},
		{"b2 ActiveState failed", withUnit(t, map[string]string{"ActiveState": "failed"}), "ActiveState=failed (want active)"},
		{"b3 ActiveState reloading", withUnit(t, map[string]string{"ActiveState": "reloading"}), "ActiveState=reloading (want active)"},
		{"c no ExecReload", withUnit(t, map[string]string{"ExecReload": ""}), "empty ExecReload"},
		{"c2 CanReload no", withUnit(t, map[string]string{"CanReload": "no"}), "CanReload=no (want yes)"},
		{"d unreadable show", func(in *Input) { in.Unit = Probe{Present: true, RC: 1, Text: "Failed to connect to bus"} }, "systemctl show networking.service could not be read (rc=1"},
		{"d2 show missing", func(in *Input) { in.Unit = Probe{} }, "present=false"},
		{"d3 show lacks a property", func(in *Input) { in.Unit.Text = strings.Replace(in.Unit.Text, "Delegate=no\n", "", 1) }, "could not be read"},
		{"e Type simple", withUnit(t, map[string]string{"Type": "simple"}), "Type=simple (want oneshot)"},
		{"e2 RemainAfterExit no", withUnit(t, map[string]string{"RemainAfterExit": "no"}), "RemainAfterExit=no (want yes)"},
		{"f KillMode process", withUnit(t, map[string]string{"KillMode": "process"}), "KillMode=process (want control-group or mixed)"},
		{"f2 KillMode none", withUnit(t, map[string]string{"KillMode": "none"}), "KillMode=none"},
		{"g Delegate yes", withUnit(t, map[string]string{"Delegate": "yes"}), "Delegate=yes (want no)"},
		{"h jobs unreadable", func(in *Input) { in.Jobs = Probe{Present: true, RC: 1, Text: "boom"} }, "list-jobs could not be read (rc=1"},
		{"i queued job", func(in *Input) { in.Jobs.Text = "77 networking.service reload running\n" }, `has a queued job (list-jobs: "77 networking.service reload running")`},
		{"j cgroup v1", func(in *Input) { in.SelfCgroup.Text = "12:cpu:/user.slice\n1:name=systemd:/user.slice\n" }, "not v2"},
		{"j2 self cgroup unreadable", func(in *Input) { in.SelfCgroup = Probe{Present: true, RC: 1, Text: "denied"} }, "/proc/self/cgroup could not be read"},
		{"k EXCLUDE_INTERFACES names it", func(in *Input) { in.Defaults = Probe{Present: true, Text: "EXCLUDE_INTERFACES=\"vmbr0 eth9\"\n"} }, `EXCLUDE_INTERFACES="vmbr0 eth9", which names vmbr0`},
		{"l EXTRA_ARGS beyond logging", func(in *Input) { in.Defaults = Probe{Present: true, Text: "EXTRA_ARGS=\"--exclude lo -v\"\n"} }, `EXTRA_ARGS="--exclude lo -v"`},
		{"m defaults unreadable", func(in *Input) { in.Defaults = Probe{Present: true, RC: 2, Text: "Permission denied"} }, "/etc/default/networking could not be read (rc=2"},
		{"m2 defaults not printed", func(in *Input) { in.Defaults = Probe{} }, "was not read at all"},
	} {
		in := okInput(t)
		c.mod(&in)
		bad := Check(in)
		if len(bad) == 0 {
			t.Errorf("%s: not refused", c.id)
			continue
		}
		if all := strings.Join(bad, "; "); !strings.Contains(all, c.want) {
			t.Errorf("%s: %q lacks %q", c.id, all, c.want)
		}
	}
	// every failing property is named, not only the first
	in := okInput(t)
	withUnit(t, map[string]string{"ActiveState": "failed", "Delegate": "yes", "KillMode": "none"})(&in)
	if bad := Check(in); len(bad) != 3 {
		t.Errorf("three bad properties gave %d findings: %v", len(bad), bad)
	}
}

func TestReloadCommand_IsExactlyTheStrategy(t *testing.T) {
	if ReloadCommand != "systemctl --no-block reload networking" {
		t.Errorf("ReloadCommand = %q", ReloadCommand)
	}
}

// ---- the locale pin and the supported format boundary ----

func TestEnv_BothProbesArePinnedToC(t *testing.T) {
	if !strings.HasPrefix(ShowCommand(), "env LC_ALL=C systemctl show --timestamp=us+utc ") {
		t.Errorf("ShowCommand = %q", ShowCommand())
	}
	if JobsCommand() != "env LC_ALL=C systemctl list-jobs --no-legend" {
		t.Errorf("JobsCommand = %q", JobsCommand())
	}
}

// HAND-WRITTEN (NOT measured): the measured record shape with German weekday
// abbreviations, as a node that ignored the pin would print them.
const germanRec = "{ path=/x ; argv[]=/x reload ; ignore_errors=no ; start_time=[Di 2026-12-22 03:05:57.536681 UTC] ; stop_time=[Di 2026-12-22 03:05:58.536681 UTC] ; pid=1 ; code=exited ; status=0 }"

func TestLocale_AForeignTimestampIsUnreadableNeverACompletion(t *testing.T) {
	r := ParseExecReload(germanRec)
	if !r.StartBad || !r.StopBad || r.StartSet || r.StopSet {
		t.Errorf("a German timestamp was read: %+v", r)
	}
	// the measured English record is read (control)
	if r := unitOf(t, "completed_ok.txt", nil).Reload(); r.StartBad || r.StopBad || !r.StartSet || !r.StopSet {
		t.Errorf("the measured record is not read: %+v", r)
	}
	u := unitOf(t, "completed_ok.txt", map[string]string{"ExecReload": germanRec})
	for _, base := range []Baseline{{}, {Set: true, Start: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)}} {
		if v, _, why := Judge(u, base); v != Pending || !strings.Contains(why, "supported format") {
			t.Errorf("verdict %d %q: a foreign-locale record must be pending", v, why)
		}
	}
	in := okInput(t)
	withUnit(t, map[string]string{"ExecReload": germanRec})(&in)
	bad := strings.Join(Check(in), "; ")
	if !strings.Contains(bad, "not in the supported format") || !strings.Contains(bad, "Di 2026-12-22") {
		t.Errorf("the plan pass does not say so: %q", bad)
	}
}
