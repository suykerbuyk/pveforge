// Package netunit judges what a node reports about networking.service: the
// unit `network dhcp ensure` reloads to apply a new interfaces file. It parses
// the `systemctl show` answer, decides whether the node can do the reload and
// leave the DHCP client in the unit's own cgroup (the plan pass), and judges
// from the ExecReload record whether THIS run's reload completed.
//
// It is pure (no I/O, no clock) and leaf: the facts script that reads the node
// lives in internal/idempotent.
package netunit

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// The networking.service side of `network dhcp ensure`: what the node reports
// about the unit the reload goes through (the plan pass refuses a node that
// cannot do it), the ExecReload record the completion of THIS run's reload is
// judged by, and the client's own cgroup (e9). Pure: no I/O, no clock.

// Unit is the `systemctl show networking.service` answer, parsed.
type Unit struct {
	Props map[string]string
}

// Name is the unit.
const Name = "networking.service"

// StartNetworking is the script the unit's ExecReload runs.
const StartNetworking = "/usr/share/ifupdown2/sbin/start-networking"

// ReloadCommand is the one command the apply sends (see idempotent.ReloadCommand).
const ReloadCommand = "systemctl --no-block reload networking"

// Props are the properties read, in one `systemctl show`: the plan pass judges
// them (Check), the apply records the ExecReload record before sending the
// reload and judges the completion by it (Judge), and e9 compares ControlGroup
// with the client's own cgroup. --timestamp=us+utc makes the ExecReload
// record's start_time and stop_time microsecond UTC, comparable across reads.
var Props = []string{"LoadState", "ActiveState", "Type", "RemainAfterExit", "ExecReload", "CanReload", "KillMode", "Delegate", "ControlGroup", "FragmentPath", "DropInPaths", "TimeoutStartUSec"}

// Env pins the locale of every systemctl read the node answers: the ExecReload
// timestamps and the job lines then have ONE format. SUPPORTED FORMAT BOUNDARY:
// systemd >= 247 (`--timestamp=us+utc`) read under LC_ALL=C, i.e. English
// weekday abbreviations ("Tue 2026-12-22 03:05:57.536681 UTC"). A timestamp in
// any other shape is unreadable (ExecRecord.StartBad/StopBad): the plan pass
// refuses it and the completion predicate never accepts it. It lives here, in
// the one place both probes are built.
const Env = "env LC_ALL=C"

// JobsCommand is the job-list probe's command line (same locale pin).
func JobsCommand() string { return Env + " systemctl list-jobs --no-legend" }

// ShowCommand is the probe's command line.
func ShowCommand() string {
	var sb strings.Builder
	sb.WriteString(Env + " systemctl show --timestamp=us+utc " + Name)
	for _, p := range Props {
		sb.WriteString(" -p " + p)
	}
	return sb.String()
}

// Parse reads the probe's output. ok is false when it printed none of the
// asked properties or lacks one of them: an unread unit is never read as an
// empty one (`systemctl show -p X` prints "X=" even when X is empty, so a
// missing property was not reported at all).
func Parse(text string) (Unit, bool) {
	u := Unit{Props: map[string]string{}}
	for _, l := range strings.Split(text, "\n") {
		if k, v, ok := strings.Cut(l, "="); ok && k != "" {
			u.Props[k] = v
		}
	}
	for _, p := range Props {
		if _, ok := u.Props[p]; !ok {
			return Unit{}, false
		}
	}
	return u, true
}

// ControlGroup is the unit's own cgroup path, "" while the unit has no process
// (an idle oneshot with RemainAfterExit has none: measured).
func (u Unit) ControlGroup() string { return u.Props["ControlGroup"] }

// ExecRecord is the ExecReload property: the record of the LAST reload the
// manager ran for the unit, not of a job (no systemd interface ties one to the
// other). While a reload runs it holds the new start_time and the placeholders
// stop_time=[n/a] code=(null) status=0/0; when it ends, stop_time, code and
// status.
type ExecRecord struct {
	Present  bool
	StartSet bool
	Start    time.Time
	StopSet  bool
	// StartBad/StopBad: a timestamp is present (not "n/a") but not in the
	// supported C-locale us+utc format; it is never read as a time.
	StartBad, StopBad bool
	Code              string
	Status            int
	StatusOK          bool // the status parsed as a number (the digits before any '/')
}

var (
	execStartRe  = regexp.MustCompile(`start_time=\[([^\]]*)\]`)
	execStopRe   = regexp.MustCompile(`stop_time=\[([^\]]*)\]`)
	execCodeRe   = regexp.MustCompile(`code=([^ ;}]*)`)
	execStatusRe = regexp.MustCompile(`status=([^ ;}]*)`)
)

// systemd prints start_time in the style --timestamp asks for; us+utc is
// "Tue 2026-12-22 03:05:57.536681 UTC".
const execTimeLayout = "Mon 2006-01-02 15:04:05.999999 MST"

// ParseExecReload reads the ExecReload property's value.
func ParseExecReload(v string) ExecRecord {
	r := ExecRecord{Present: strings.TrimSpace(v) != ""}
	if !r.Present {
		return r
	}
	if m := execStartRe.FindStringSubmatch(v); m != nil && m[1] != "n/a" {
		if t, err := time.Parse(execTimeLayout, m[1]); err == nil {
			r.StartSet, r.Start = true, t
		} else {
			r.StartBad = true
		}
	}
	if m := execStopRe.FindStringSubmatch(v); m != nil && m[1] != "n/a" {
		if _, err := time.Parse(execTimeLayout, m[1]); err == nil {
			r.StopSet = true
		} else {
			r.StopBad = true
		}
	}
	if m := execCodeRe.FindStringSubmatch(v); m != nil {
		r.Code = m[1]
	}
	if m := execStatusRe.FindStringSubmatch(v); m != nil {
		num, _, _ := strings.Cut(m[1], "/")
		if n, err := strconv.Atoi(num); err == nil {
			r.Status, r.StatusOK = n, true
		}
	}
	return r
}

// Reload is the unit's ExecReload record.
func (u Unit) Reload() ExecRecord { return ParseExecReload(u.Props["ExecReload"]) }

// Baseline is what the apply pass recorded before it sent the reload.
type Baseline struct {
	Set   bool      // the unit had run a reload before
	Start time.Time // that reload's start_time
}

// BaselineOf records the ExecReload start_time of the last reload the unit ran.
func BaselineOf(u Unit) Baseline {
	r := u.Reload()
	return Baseline{Set: r.StartSet, Start: r.Start}
}

// Verdict is the completion predicate's answer.
type Verdict int

const (
	// Pending: no completion of a reload started after the baseline was
	// seen (it may be running, queued, or never have started).
	Pending Verdict = iota
	// Done: a reload started after the baseline ended with status 0 and
	// the unit is active.
	Done
	// Failed: it ended non-zero, or not exited, or the unit is not active.
	Failed
)

// Judge is the completion predicate (AC-A11): the reload job's own
// answer is never read (--no-block returns 0 once the job is QUEUED, and
// Result stays "success" when ExecReload exits 7). It accepts only an
// ExecReload record that started after the baseline, has a stop_time, ended
// code=exited, and is followed by ActiveState=active; status is its exit
// status. A reload another actor queued in the window cannot be told apart: the
// record is the LAST one, and the e1-e9 read-back is the independent proof.
func Judge(u Unit, base Baseline) (v Verdict, status int, why string) {
	r := u.Reload()
	active := u.Props["ActiveState"]
	switch {
	case !r.Present:
		return Pending, 0, "networking.service reports no ExecReload record"
	case r.StartBad || r.StopBad:
		return Pending, 0, "the ExecReload timestamps are not in the supported format (C locale, --timestamp=us+utc): the record is unreadable"
	case !r.StartSet || (base.Set && !r.Start.After(base.Start)):
		return Pending, 0, "no reload has started since the baseline (ExecReload start_time is not after it)"
	case !r.StopSet || r.Code != "exited":
		if r.StopSet {
			return Failed, r.Status, fmt.Sprintf("the reload ended with code=%s (not exited)", r.Code)
		}
		return Pending, 0, fmt.Sprintf("the reload has not ended (ActiveState=%s, stop_time=[n/a])", active)
	case !r.StatusOK:
		return Failed, 0, "the reload's exit status is unreadable"
	case r.Status != 0:
		return Failed, r.Status, fmt.Sprintf("the reload exited %d", r.Status)
	case active != "active":
		return Failed, r.Status, fmt.Sprintf("the reload exited 0 but networking.service has ActiveState=%s (want active)", active)
	}
	return Done, 0, "the reload exited 0 and networking.service is active"
}

// ---- the plan pass's refusal ------------------------------------------------

// Defaults is /etc/default/networking as the reload reads it (a shell
// fragment: the last assignment wins).
type Defaults struct {
	ExcludeInterfaces string
	ExtraArgs         string
}

var defaultRe = regexp.MustCompile(`^\s*(EXCLUDE_INTERFACES|EXTRA_ARGS)=(.*?)\s*$`)

// ParseDefaults reads the two settings that change what `ifreload -a` does.
func ParseDefaults(text string) Defaults {
	var d Defaults
	for _, l := range strings.Split(text, "\n") {
		m := defaultRe.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		v := strings.Trim(m[2], `"'`)
		if m[1] == "EXCLUDE_INTERFACES" {
			d.ExcludeInterfaces = v
		} else {
			d.ExtraArgs = v
		}
	}
	return d
}

// allowedExtraArgs are the ifreload arguments that change nothing but logging.
var allowedExtraArgs = map[string]bool{"-v": true, "-d": true, "--syslog": true}

// Probe is one section of the facts command as the check reads it.
type Probe struct {
	Present bool // the section was printed at all
	RC      int
	Text    string
}

// OK is a probe that ran and exited 0.
func (p Probe) OK() bool { return p.Present && p.RC == 0 }

// Input is what the plan pass read.
type Input struct {
	Unit       Probe // systemctl show
	Jobs       Probe // systemctl list-jobs
	SelfCgroup Probe // /proc/self/cgroup
	Defaults   Probe // /etc/default/networking
	Iface      string
}

// Check is the plan pass's judgement of the unit the reload goes through. It
// returns no problem when `systemctl --no-block reload networking` will apply
// the change and leave the DHCP client in networking.service's cgroup, else
// EVERY failing observed property=value with a remedy. Each is raised before
// the first write.
//
// What it does not require: a non-empty ControlGroup. An idle oneshot unit
// with RemainAfterExit holds no process, so the manager reports ControlGroup=
// (measured on a user manager and on this workstation's own networking.service
// and other idle oneshot units): the very node the verb converts, a static one
// with no client, has none. The unit's cgroup is read AFTER the reload (e9),
// when the client is in it.
func Check(in Input) []string {
	var bad []string
	add := func(format string, a ...any) { bad = append(bad, fmt.Sprintf(format, a...)) }

	u, ok := Parse(in.Unit.Text)
	if !in.Unit.OK() || !ok {
		add("systemctl show %s could not be read (rc=%d, present=%t: %q): the node must answer it; apply the interface change by hand", Name, in.Unit.RC, in.Unit.Present, trimTo(in.Unit.Text, 160))
	} else {
		want := func(prop, want, remedy string) {
			if got := u.Props[prop]; got != want {
				add("%s has %s=%s (want %s): %s", Name, prop, got, want, remedy)
			}
		}
		want("LoadState", "loaded", "the node has no networking.service; apply the interface change by hand")
		want("ActiveState", "active", "start it, or apply the interface change by hand")
		want("Type", "oneshot", "a different unit type is not supported; apply the interface change by hand")
		want("RemainAfterExit", "yes", "a unit that does not stay active after its start is not supported; apply the interface change by hand")
		want("Delegate", "no", "a delegated cgroup is not the unit's own; apply the interface change by hand")
		if km := u.Props["KillMode"]; km != "control-group" && km != "mixed" {
			add("%s has KillMode=%s (want control-group or mixed): a stop would leave the DHCP client unsupervised; apply the interface change by hand", Name, km)
		}
		if got := u.Props["CanReload"]; got != "yes" {
			add("%s has CanReload=%s (want yes): it has no reload to run; apply the interface change by hand", Name, got)
		}
		if r := u.Reload(); r.StartBad || r.StopBad {
			add("%s has an ExecReload whose timestamps are not in the supported format (C locale, systemd >= 247 --timestamp=us+utc: %q): a completed reload could not be told from a pending one; apply the interface change by hand", Name, trimTo(u.Props["ExecReload"], 160))
		}
		if strings.TrimSpace(u.Props["ExecReload"]) == "" {
			add("%s has an empty ExecReload (want the reload command): a reload would do nothing; apply the interface change by hand", Name)
		}
	}

	if !in.Jobs.OK() {
		add("systemctl list-jobs could not be read (rc=%d, present=%t: %q): a queued job on %s cannot be excluded; re-run when the node answers it", in.Jobs.RC, in.Jobs.Present, trimTo(in.Jobs.Text, 160), Name)
	} else {
		for _, l := range strings.Split(in.Jobs.Text, "\n") {
			if strings.Contains(l, Name) {
				add("%s has a queued job (list-jobs: %q): a reload now could not be told from it; re-run when it has finished", Name, strings.TrimSpace(l))
			}
		}
	}

	switch cg := in.SelfCgroup; {
	case !cg.OK():
		add("/proc/self/cgroup could not be read (rc=%d: %q): the cgroup version is unknown; apply the interface change by hand", cg.RC, trimTo(cg.Text, 160))
	case !hasCgroupV2Line(cg.Text):
		add("the node's cgroups are not v2 (/proc/self/cgroup has no '0::' line): the client's placement cannot be proven; apply the interface change by hand")
	}

	switch nd := in.Defaults; {
	case !nd.Present:
		add("/etc/default/networking was not read at all: re-run")
	case nd.RC != 0 && !strings.Contains(nd.Text, "No such file"):
		add("/etc/default/networking could not be read (rc=%d: %q): what the reload would exclude is unknown", nd.RC, trimTo(nd.Text, 160))
	case nd.RC == 0:
		d := ParseDefaults(nd.Text)
		for _, n := range strings.Fields(d.ExcludeInterfaces) {
			if n == in.Iface {
				add("/etc/default/networking has EXCLUDE_INTERFACES=%q, which names %s: the reload would skip it; remove it from the list, or apply the interface change by hand", d.ExcludeInterfaces, in.Iface)
			}
		}
		for _, a := range strings.Fields(d.ExtraArgs) {
			if !allowedExtraArgs[a] {
				add("/etc/default/networking has EXTRA_ARGS=%q (only -v, -d and --syslog are accepted; %q changes what the reload does): clear it, or apply the interface change by hand", d.ExtraArgs, a)
				break
			}
		}
	}
	return bad
}

func trimTo(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " | ")
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

func hasCgroupV2Line(text string) bool {
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(l, "0::") {
			return true
		}
	}
	return false
}
