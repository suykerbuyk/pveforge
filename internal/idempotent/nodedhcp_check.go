package idempotent

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// DHCPFacts is what one run of the facts command saw, with the derived reads
// every check uses. It is immutable after ParseDHCPFacts.
type DHCPFacts struct {
	S map[string]Section
}

// ParseDHCPFacts parses the facts command's stdout.
func ParseDHCPFacts(out string) *DHCPFacts { return &DHCPFacts{S: ParseSections(out)} }

func (f *DHCPFacts) sec(name string) Section { return f.S[name] }

// Interfaces is the interfaces file's text, byte for byte.
func (f *DHCPFacts) Interfaces() string { return f.sec("interfaces").Body }

// Hosts is /etc/hosts's text.
func (f *DHCPFacts) Hosts() string { return f.sec("hosts").Body }

// Short is `hostname`; FQDN is `hostname -f`.
func (f *DHCPFacts) Short() string { return strings.TrimSpace(f.sec("hostname").Text()) }
func (f *DHCPFacts) FQDN() string  { return strings.TrimSpace(f.sec("hostname_f").Text()) }

// IfaceAddrs are the interface's IPv4 addresses.
func (f *DHCPFacts) IfaceAddrs() []string { return IfaceIPv4s(f.sec("addr").Text()) }

// Addr is the interface's one IPv4 address, "" when it has none or several.
func (f *DHCPFacts) Addr() string {
	a := f.IfaceAddrs()
	if len(a) != 1 {
		return ""
	}
	return a[0]
}

// MAC is the interface's link address.
func (f *DHCPFacts) MAC() string {
	fs := strings.Fields(f.sec("link").Text())
	for i, w := range fs {
		if w == "link/ether" && i+1 < len(fs) {
			return fs[i+1]
		}
	}
	return ""
}

// NodeNow is the node's own clock.
func (f *DHCPFacts) NodeNow() (time.Time, bool) {
	s := f.sec("now")
	n, err := strconv.ParseInt(strings.TrimSpace(s.Text()), 10, 64)
	if !s.OK() || err != nil {
		return time.Time{}, false
	}
	return time.Unix(n, 0).UTC(), true
}

// Lease is the interface's newest lease.
func (f *DHCPFacts) Lease(iface string) (Lease, bool) {
	s := f.sec("lease")
	if !s.OK() {
		return Lease{}, false
	}
	return ParseLatestLease(s.Body, iface)
}

var leaseDomainRe = regexp.MustCompile(`(?m)^\s*option\s+domain-name\s+"([^"]*)";`)

// LeaseDomain is the newest lease's domain-name option, reported and never
// used to name the node.
func (f *DHCPFacts) LeaseDomain() string {
	m := leaseDomainRe.FindAllStringSubmatch(f.sec("lease").Body, -1)
	if len(m) == 0 {
		return ""
	}
	return m[len(m)-1][1]
}

// ClientPID is the pid in the client's pidfile.
func (f *DHCPFacts) ClientPID() string {
	if s := f.sec("pidfile"); s.OK() {
		return strings.TrimSpace(s.Text())
	}
	return ""
}

// ClientArgv is the running client's argv, one entry per line of the probe.
func (f *DHCPFacts) ClientArgv() ([]string, bool) {
	s := f.sec("cmdline")
	if !s.OK() {
		return nil, false
	}
	return strings.Split(s.Text(), "\n"), true
}

// Hook is the pveforge hook file's text, and whether the file exists.
func (f *DHCPFacts) Hook() (string, bool) {
	s := f.sec("hook")
	return s.Body, s.OK()
}

// State is the node-wide state file: (value, present, parse error).
func (f *DHCPFacts) State() (DHCPState, bool, error) {
	s := f.sec("state")
	if !s.OK() {
		return DHCPState{}, false, nil
	}
	st, err := ParseDHCPState(s.Text())
	return st, true, err
}

// Units are the pveforge revert units the node lists.
func (f *DHCPFacts) Units() []string {
	var out []string
	for _, l := range strings.Split(f.sec("units").Text(), "\n") {
		if fs := strings.Fields(l); len(fs) > 0 && strings.HasPrefix(fs[0], "pveforge-dhcp-revert-") {
			out = append(out, fs[0])
		}
	}
	return out
}

// Backup is one directory under the backup root.
type Backup struct {
	Name     string
	Manifest []string
	Has      bool
}

// Backups lists the backup root's directories with their manifests.
func (f *DHCPFacts) Backups() []Backup {
	var out []Backup
	for _, l := range strings.Split(f.sec("backups").Text(), "\n") {
		switch {
		case strings.HasPrefix(l, "DIR "):
			out = append(out, Backup{Name: strings.TrimPrefix(l, "DIR ")})
		case l == "NOMANIFEST":
		case strings.HasPrefix(l, "M ") && len(out) > 0:
			b := &out[len(out)-1]
			b.Manifest, b.Has = append(b.Manifest, strings.TrimPrefix(l, "M ")), true
		}
	}
	return out
}

var dirsRe = regexp.MustCompile(`^(\d+) (\S+) (.*) (/\S*)$`)

// BadPrivateDirs names the pveforge directories that exist but are not a
// root-owned 0700 directory: never trusted.
func (f *DHCPFacts) BadPrivateDirs() []string {
	var bad []string
	for _, l := range strings.Split(f.sec("dirs").Text(), "\n") {
		m := dirsRe.FindStringSubmatch(l)
		if m == nil {
			continue // a "cannot stat" line: the directory is absent, which is fine
		}
		if m[1] != "700" || m[2] != "root" || m[3] != "directory" {
			bad = append(bad, fmt.Sprintf("%s (mode %s, owner %s, %s)", m[4], m[1], m[2], m[3]))
		}
	}
	return bad
}

// MissingTools are the commands the verb needs that the node lacks.
func (f *DHCPFacts) MissingTools() []string {
	s := f.sec("tools")
	if !s.Present {
		return []string{"(the tools probe did not run)"}
	}
	var out []string
	for _, l := range strings.Split(s.Text(), "\n") {
		if t, ok := strings.CutPrefix(l, "MISSING "); ok {
			out = append(out, t)
		}
	}
	return out
}

// ISCClient reports whether isc-dhcp-client is installed.
func (f *DHCPFacts) ISCClient() bool {
	s := f.sec("iscclient")
	return s.OK() && strings.Contains(s.Text(), "install ok installed")
}

// SendHostName reports an active `send host-name` in dhclient.conf.
func (f *DHCPFacts) SendHostName() bool { return f.sec("dhclientconf").OK() }

// Corosync is the cluster fact e8 holds: (present, sha256).
func (f *DHCPFacts) Corosync() (bool, string) {
	s := f.sec("corosync_sha")
	if !s.OK() {
		return false, ""
	}
	fs := strings.Fields(s.Text())
	if len(fs) == 0 {
		return false, ""
	}
	return true, fs[0]
}

// SessionServerAddr is the address the operator's session reached the node on
// (the third field of $SSH_CONNECTION).
func (f *DHCPFacts) SessionServerAddr() string {
	fs := strings.Fields(f.sec("ssh").Text())
	if len(fs) >= 3 {
		return fs[2]
	}
	return ""
}

// Stable is the F1 triple: the address, the lease's fixed-address and the
// own-name hosts line(s). Two reads describe one moment only if they agree.
func (f *DHCPFacts) Stable(iface, fqdn, short string) string {
	l, _ := f.Lease(iface)
	return strings.Join([]string{f.Addr(), l.Fixed, strings.Join(OwnHostsAddrs(f.Hosts(), fqdn, short), ",")}, "|")
}

// ---- the checks ------------------------------------------------------------

// Check results.
const (
	CheckPass   = "pass"
	CheckFail   = "fail"
	CheckUnread = "unread"
	// CheckSkipped is e9 on a run that is not converting: it judges nothing.
	CheckSkipped = "skipped"
)

// DHCPChecks are e1..e9, in order. e9 (the client is supervised by the node's
// own networking.service) is judged only when DHCPWant.Unit is set, that is on
// a run that is converting: it is never a report key of its own.
type DHCPChecks struct {
	E      [9]string
	Detail [9]string
}

// AllPass is true only when every check passed: an unread check is not a pass.
// e9 may be skipped (a run that is not converting), and only e9.
func (c DHCPChecks) AllPass() bool {
	for i, e := range c.E {
		if e != CheckPass && !(i == 8 && e == CheckSkipped) {
			return false
		}
	}
	return true
}

// Failing names the checks that did not pass.
func (c DHCPChecks) Failing() []string {
	var out []string
	for i, e := range c.E {
		if e != CheckPass && !(i == 8 && e == CheckSkipped) {
			out = append(out, fmt.Sprintf("e%d=%s", i+1, e))
		}
	}
	return out
}

// FailingWhy is Failing with e9's detail appended when e9 is among them (e9
// has no report key, so its reason travels in the message).
func (c DHCPChecks) FailingWhy() string {
	out := strings.Join(c.Failing(), ", ")
	if e := c.E[8]; e != CheckPass && e != CheckSkipped {
		out += "; e9: " + c.Detail[8]
	}
	return out
}

// DHCPWant is what the checks hold the node to.
type DHCPWant struct {
	Iface, FQDN, Short string
	// Phase is the phase e6 expects the state file to hold for the hook's own
	// run: applying before the commit, committed after it and at a no-op.
	Phase string
	// Unit asks for e9: the run converted the interface, and the client that
	// now holds the lease must be supervised by the node's own networking.service
	// (its cgroup path equal to the unit's ControlGroup, read in the same facts).
	// It is false for the first read and for a no-op re-run, where a client
	// started under an older strategy may sit in a session scope and is only
	// reported (client_unit and one stderr notice), never failed.
	Unit bool
}

func verdict(ok bool) string {
	if ok {
		return CheckPass
	}
	return CheckFail
}

// EvaluateDHCP judges the facts against want, e1..e9. pre is the first read of
// this run (for "every other stanza unchanged" and "corosync unchanged"); nil
// means there is nothing to compare with, and those two halves hold.
//
// A probe whose section was not printed makes its check "unread", never a
// pass and never a quiet fail.
func EvaluateDHCP(f, pre *DHCPFacts, w DHCPWant, p DHCPPaths) DHCPChecks {
	var c DHCPChecks
	set := func(i int, v, d string) { c.E[i], c.Detail[i] = v, d }
	need := func(names ...string) (string, bool) {
		for _, n := range names {
			if !f.S[n].Present {
				return n, false
			}
		}
		return "", true
	}
	addr := f.Addr()

	// e1: the stanza is dhcp, with no static lines, and nothing else changed.
	if n, ok := need("interfaces"); !ok {
		set(0, CheckUnread, n+" was not read")
	} else if !f.sec("interfaces").OK() {
		set(0, CheckUnread, "the interfaces file could not be read")
	} else {
		same := pre == nil || OtherStanzasEqual(pre.Interfaces(), f.Interfaces(), w.Iface)
		set(0, verdict(StanzaIsDHCP(f.Interfaces(), w.Iface) && same), fmt.Sprintf("dhcp stanza=%t others unchanged=%t", StanzaIsDHCP(f.Interfaces(), w.Iface), same))
	}

	// e2: the running client is the real one, with exactly the ifupdown2 argv.
	if n, ok := need("pidfile", "exe", "cmdline"); !ok {
		set(1, CheckUnread, n+" was not read")
	} else {
		argv, aok := f.ClientArgv()
		ok := f.sec("pidfile").OK() && f.sec("exe").OK() && strings.TrimSpace(f.sec("exe").Text()) == "/usr/sbin/dhclient" && aok && ClientArgvOK(argv, w.Iface, p)
		set(1, verdict(ok), fmt.Sprintf("pidfile ok=%t exe=%q argv ok=%t", f.sec("pidfile").OK(), strings.TrimSpace(f.sec("exe").Text()), aok && ClientArgvOK(argv, w.Iface, p)))
	}

	// e3: an unexpired lease, on this interface, for the address it carries.
	if n, ok := need("lease", "addr", "now"); !ok {
		set(2, CheckUnread, n+" was not read")
	} else if now, nok := f.NodeNow(); !nok {
		set(2, CheckUnread, "the node's clock was not read")
	} else {
		l, lok := f.Lease(w.Iface)
		ok := lok && addr != "" && l.Fixed == addr && l.Current(now) && l.Server != ""
		set(2, verdict(ok), fmt.Sprintf("lease=%t fixed=%q addr=%q current=%t server=%q", lok, l.Fixed, addr, lok && l.Current(now), l.Server))
	}

	// e4: the client sends the hostname: an active send host-name, and the
	// name it sends (gethostname()) is the short name.
	if n, ok := need("dhclientconf", "hostname"); !ok {
		set(3, CheckUnread, n+" was not read")
	} else {
		set(3, verdict(f.SendHostName() && f.sec("hostname").OK() && f.Short() == w.Short), fmt.Sprintf("send host-name=%t hostname=%q", f.SendHostName(), f.Short()))
	}

	// e5: the name resolves (getent, not a file grep) to the interface's
	// non-loopback address, and the own-name hosts lines agree.
	if n, ok := need("getent", "hostname_f", "hosts", "addr"); !ok {
		set(4, CheckUnread, n+" was not read")
	} else {
		gf := strings.Fields(f.sec("getent").Text())
		got := ""
		if f.sec("getent").OK() && len(gf) > 0 {
			got = gf[0]
		}
		own := OwnHostsAddrs(f.Hosts(), w.FQDN, w.Short)
		ownOK := len(own) > 0
		for _, a := range own {
			if a != addr {
				ownOK = false
			}
		}
		ok := addr != "" && got == addr && !Loopback(got) && f.FQDN() == w.FQDN && ownOK
		set(4, verdict(ok), fmt.Sprintf("getent=%q addr=%q hostname -f=%q own hosts lines=%v", got, addr, f.FQDN(), own))
	}

	// e6: the hook is the one this run rendered, the file is private to root,
	// its syntax is valid, and the state file names it live.
	if n, ok := need("hook", "hookstat", "hooksyn", "state"); !ok {
		set(5, CheckUnread, n+" was not read")
	} else {
		hook, hok := f.Hook()
		run := HookRun(hook)
		st, sok, serr := f.State()
		want := ""
		if ValidRunID(run) {
			want = RenderHook(p, run, w.Iface, w.FQDN, w.Short)
		}
		ok := hok && want != "" && hook == want && HookIface(hook) == w.Iface &&
			strings.TrimSpace(f.sec("hookstat").Text()) == "644 root:root" && f.sec("hooksyn").OK() &&
			sok && serr == nil && st == (DHCPState{Phase: w.Phase, Run: run, Iface: w.Iface})
		set(5, verdict(ok), fmt.Sprintf("hook present=%t run=%q state=%q", hok, run, strings.TrimSpace(f.sec("state").Text())))
	}

	// e7: PVE is healthy: four services, the API, the web port.
	if n, ok := need("svc", "pvesh", "https"); !ok {
		set(6, CheckUnread, n+" was not read")
	} else {
		svcOK := f.sec("svc").OK()
		act := strings.Fields(f.sec("svc").Text())
		svcOK = svcOK && len(act) == 4
		for _, a := range act {
			svcOK = svcOK && a == "active"
		}
		httpOK := f.sec("https").OK() && strings.TrimSpace(f.sec("https").Text()) == "200"
		set(6, verdict(svcOK && f.sec("pvesh").OK() && httpOK), fmt.Sprintf("services=%t pvesh=%t https=%t", svcOK, f.sec("pvesh").OK(), httpOK))
	}

	// e8: the cluster facts did not move.
	if pre == nil {
		set(7, CheckPass, "no baseline: nothing to compare")
	} else if !f.sec("corosync_sha").Present {
		set(7, CheckUnread, "corosync_sha was not read")
	} else {
		pp, ps := pre.Corosync()
		cp, cs := f.Corosync()
		set(7, verdict(pp == cp && ps == cs), fmt.Sprintf("present %t->%t", pp, cp))
	}

	// e9: the client holding the lease is in the cgroup of the node's own
	// networking.service. The expected path is what the node reports as the
	// unit's ControlGroup in the SAME read (never a literal), and it must be
	// equal, not a prefix or a descendant (Delegate=no makes one unexpected).
	switch {
	case !w.Unit:
		set(8, CheckSkipped, "not judged: this run is not converting the interface")
	default:
		u, uok := f.NetUnit()
		cl, cok := f.ClientUnit()
		switch {
		case !uok:
			set(8, CheckUnread, "systemctl show networking.service was not read")
		case !cok:
			set(8, CheckUnread, "the client's cgroup was not read for one validated pid (no client, a malformed pid, a changed start time, or an unreadable probe)")
		case u.ControlGroup() == "":
			set(8, CheckFail, fmt.Sprintf("networking.service reports no ControlGroup (no process in it) while the client is in %q", cl))
		default:
			set(8, verdict(cl == u.ControlGroup()), fmt.Sprintf("client cgroup %q, networking.service ControlGroup %q", cl, u.ControlGroup()))
		}
	}
	return c
}

// FencePass is the fence proof, read from a committed state's facts: the state
// is exactly committed:<run>:<iface> and no pveforge revert unit remains.
func FencePass(f *DHCPFacts, run, iface string) bool {
	st, ok, err := f.State()
	return ok && err == nil && st == (DHCPState{Phase: DHCPCommitted, Run: run, Iface: iface}) && f.sec("units").OK() && len(f.Units()) == 0
}

// ParseCommitOutput reads the fence facts RenderCommit prints.
func ParseCommitOutput(out, run, iface string) (committedState bool, unitsLeft int) {
	lines := strings.Split(out, "\n")
	inUnits := false
	for _, l := range lines {
		switch {
		case strings.HasPrefix(l, "state="):
			st, err := ParseDHCPState(strings.TrimPrefix(l, "state="))
			committedState = err == nil && st == DHCPState{Phase: DHCPCommitted, Run: run, Iface: iface}
		case l == "units:":
			inUnits = true
		case inUnits:
			if fs := strings.Fields(l); len(fs) > 0 && strings.HasPrefix(fs[0], "pveforge-dhcp-revert-") {
				unitsLeft++
			}
		}
	}
	return committedState, unitsLeft
}

// StateFromCommitOutput reads the "state=" line a refused commit (exit 10)
// printed.
func StateFromCommitOutput(out string) (DHCPState, bool) {
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(l, "state="); ok {
			st, err := ParseDHCPState(v)
			return st, err == nil
		}
	}
	return DHCPState{}, false
}
