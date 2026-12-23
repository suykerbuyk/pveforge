package idempotent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/suykerbuyk/pveforge/internal/netunit"
	"github.com/suykerbuyk/pveforge/internal/sshexec"
)

// StrategyReloadNetworking is the report's `strategy` value: the apply goes
// through `systemctl --no-block reload networking` (ReloadCommand).
const StrategyReloadNetworking = "systemctl-reload-networking"

// DHCPEnsure is the Op behind `pveforge network dhcp ensure`: it brings one
// interface of a node to DHCP, with the node's hostname sent and PVE healthy,
// and PROVES it by reading the node back (task
// pveforge-node-network-dhcp-hostname-conversion; spec-r2 and the operator's
// one-managed-interface ruling).
//
// Everything is a read or a write on the node's root SSH session (NodeShell).
// There is no compare-and-swap on a node's files: idempotent.Run's mutation
// lock (the node's network lock) is the operator-side serialisation, and the
// node-wide flock inside the scripts is the node-side one. Apply never returns
// ErrConflict.
//
// The Op does its OWN post-apply verification inside Apply, and does not
// implement PostApplier: PostApplier is advisory (Run never fails on it), and
// "never reports success it did not prove" needs a verdict that can fail the
// run. Apply therefore returns nil only after the commit fenced the revert AND
// the post-commit final read passed.
type DHCPEnsure struct {
	Shell       NodeShell
	Iface       string
	FQDNFlag    string // --fqdn: only to supply a name the node lacks
	AllowRing   bool   // --allow-ring-on-dhcp
	RevertAfter time.Duration
	Paths       DHCPPaths

	// ReserveInPreflight makes Preflight end with the atomic check-and-reserve
	// of the node-wide state (RenderReserve), the run's FIRST node-side write.
	// It is set for the run that goes on to Apply and never for the plan pass
	// or --dry-run, which write nothing. The reserve is sent on the READ
	// channel on purpose: dispatch's write gate is opened by idempotent.Run
	// right after Preflight, so a refusal the node makes under its lock (another
	// process reserved first) is still exit 4, which is true: nothing of ours
	// was written. An accepted reserve is followed at once by Run's gate-open.
	ReserveInPreflight bool

	// Seams: the clock, the wait between probes, the run id, the operator-side
	// resolver for the (reported, never gating) DNS line.
	Now     func() time.Time
	Sleep   func(ctx context.Context, d time.Duration)
	RunID   func() string
	Resolve func(ctx context.Context, host string) ([]string, error)

	// Report is what the run found and did; the verb renders it, on failure
	// as well as on success.
	Report DHCPReport

	pre      *DHCPFacts // the first read
	final    *DHCPFacts
	want     DHCPWant
	rings    []string
	satisfy  bool
	wantErr  error // why the names could not be settled, if they could not
	armedAt  time.Time
	hookPrev string
	run      string // this run's id, once chosen
	reserved bool   // the node-wide state holds applying:<run>:<iface> for this run
	preState string // the state text Preflight read, "" when there was none

	baseline    netunit.Baseline // networking.service's last ExecReload start, read before the reload was sent
	manyReloads bool             // list-jobs showed more than one networking job while waiting
}

// NodeResult is one remote command's outcome.
type NodeResult struct {
	Stdout, Stderr string
	ExitCode       int
}

// NodeShell is the root channel the Op runs through. Read never writes: the
// run's write gate stays closed. Write marks the command a root-SSH write
// (the funnel opens the gate when it is sent). WriteFile is the atomic file
// write. Redial drops the session so the next command dials a new one, with
// the target's host-key pin: a pin mismatch is an error, never accepted.
type NodeShell interface {
	Read(ctx context.Context, cmd string) (NodeResult, error)
	Write(ctx context.Context, cmd string) (NodeResult, error)
	WriteFile(ctx context.Context, path string, content []byte, mode string) error
	Redial(ctx context.Context) error
}

// DHCPReport is what the run reports.
type DHCPReport struct {
	Iface, Outcome, Address, MAC, FQDN, LeaseExpires, LeaseDomain, ClientPID string
	HookSHA256, RunID, BackupDir, RevertDeadline, Strategy, State            string
	Checks                                                                   [9]string // e1..e8 are report keys; e9 is not (its reason travels in the message)
	CheckDetail                                                              [9]string
	Stable, Fence, DNS, Prune, Rollback                                      string
	// ClientUnit is the cgroup path of the validated client pid ("" when it was
	// not read). ReloadStatus is the exit status of the completed ExecReload
	// record this run accepted (ReloadStatusSet false when none was observed).
	ClientUnit                                      string
	ReloadStatus                                    int
	ReloadStatusSet                                 bool
	UnitsLeft                                       int
	Changed, RevertArmed, HookRemovedByRevert       bool
	Leftovers, RingOnIface, Warnings, Recover, Plan []string
}

// DHCPError is the Op's error. Unknown marks a change that was sent and whose
// outcome was not observed (exit 3); anything else is a failure (exit 1). The
// verb maps it; this package never builds the dispatch markers itself.
type DHCPError struct {
	Err     error
	Unknown bool
}

func (e *DHCPError) Error() string { return e.Err.Error() }
func (e *DHCPError) Unwrap() error { return e.Err }

// IsDHCPUnknown reports whether err is a DHCPError of unknown outcome.
func IsDHCPUnknown(err error) bool {
	var de *DHCPError
	return errors.As(err, &de) && de.Unknown
}

func unknownErr(format string, a ...any) error {
	return &DHCPError{Err: fmt.Errorf(format, a...), Unknown: true}
}

func failErr(format string, a ...any) error {
	return &DHCPError{Err: fmt.Errorf(format, a...)}
}

func (op *DHCPEnsure) now() time.Time {
	if op.Now != nil {
		return op.Now()
	}
	return time.Now()
}

func (op *DHCPEnsure) sleep(ctx context.Context, d time.Duration) {
	if op.Sleep != nil {
		op.Sleep(ctx, d)
		return
	}
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

func (op *DHCPEnsure) paths() DHCPPaths {
	if op.Paths == (DHCPPaths{}) {
		return DefaultDHCPPaths()
	}
	return op.Paths
}

func (op *DHCPEnsure) factsRead(ctx context.Context) (*DHCPFacts, error) {
	p := op.paths()
	rctx, cancel := context.WithTimeout(sshexec.WithCommandTimeout(ctx, DHCPPhaseRead), DHCPPhaseRead)
	defer cancel()
	res, err := op.Shell.Read(rctx, NodeCommand(FactsScript(p, op.Iface)))
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("the facts command exited %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	return ParseDHCPFacts(res.Stdout), nil
}

// Read gathers the node's facts and settles the names. It never writes.
func (op *DHCPEnsure) Read(ctx context.Context) (string, error) {
	f, err := op.factsRead(ctx)
	if err != nil {
		return "", err
	}
	op.pre = f
	op.settle(f)
	op.report(f)
	if err := op.readRings(ctx, f); err != nil {
		return "", err
	}
	op.want.Phase = DHCPCommitted
	ck := EvaluateDHCP(f, nil, op.want, op.paths())
	op.Report.Checks, op.Report.CheckDetail = ck.E, ck.Detail
	op.satisfy = op.wantErr == nil && ck.AllPass() && len(f.Units()) == 0
	if op.satisfy {
		op.noteUnsupervisedClient(f)
	}
	return strings.Join(append([]string{"iface=" + op.Iface}, ck.Failing()...), " "), nil
}

// noteUnsupervisedClient is the no-op re-run's report-only finding: a client
// that is not in networking.service's cgroup (one an older strategy left in an
// SSH session's scope) is reported once, on stderr, and nothing is written or
// failed: moving it would take an ifdown/ifup, which this verb does not do.
func (op *DHCPEnsure) noteUnsupervisedClient(f *DHCPFacts) {
	cl, cok := f.ClientUnit()
	u, uok := f.NetUnit()
	if !cok || !uok || cl == u.ControlGroup() {
		return
	}
	op.Report.Warnings = append(op.Report.Warnings, fmt.Sprintf(
		"the DHCP client of %s is in the cgroup %q, not networking.service's (%q): it is not supervised by a system unit and depends on that scope not being torn down; nothing was changed, and moving it needs an ifdown/ifup of %s, which this verb does not do",
		op.Iface, cl, u.ControlGroup(), op.Iface))
}

// Satisfied is whether Read found the node already converted, proven: all of
// e1-e8 pass with the hook's state committed, and no revert unit pending.
func (op *DHCPEnsure) Satisfied(string) bool { return op.satisfy }

// ReRead is Run's re-read after a successful Apply: the final read Apply
// already made, not a new one.
func (op *DHCPEnsure) ReRead(context.Context) (string, error) {
	if op.final == nil {
		return "", errors.New("no final read")
	}
	return "iface=" + op.Iface + " converted", nil
}

// settle decides the names: the node's own, never the lease's domain-name.
func (op *DHCPEnsure) settle(f *DHCPFacts) {
	op.wantErr = nil
	short, fqdn := f.Short(), f.FQDN()
	if op.FQDNFlag != "" {
		switch {
		case strings.Contains(fqdn, ".") && fqdn != op.FQDNFlag:
			op.wantErr = fmt.Errorf("--fqdn %q is not the node's own name %q (hostname -f): the flag only supplies a name the node lacks", op.FQDNFlag, fqdn)
		default:
			fqdn = op.FQDNFlag
		}
	}
	op.want = DHCPWant{Iface: op.Iface, FQDN: fqdn, Short: short, Phase: DHCPCommitted}
	if op.wantErr != nil {
		return
	}
	switch {
	case !ValidDHCPName(short) || strings.Contains(short, "."):
		op.wantErr = fmt.Errorf("the node's hostname %q is not a single valid DNS label", short)
	case !ValidDHCPName(fqdn):
		op.wantErr = fmt.Errorf("the node's name %q (hostname -f) is not a valid DNS name", fqdn)
	case fqdn != short && !strings.HasPrefix(fqdn, short+"."):
		op.wantErr = fmt.Errorf("the node's name %q (hostname -f) does not begin with its hostname %q", fqdn, short)
	case len(OwnHostsAddrs(f.Hosts(), fqdn)) == 0:
		op.wantErr = fmt.Errorf("/etc/hosts has no line for %q: the node's own name must resolve before and after the change", fqdn)
	}
}

func (op *DHCPEnsure) report(f *DHCPFacts) {
	r := &op.Report
	r.Iface, r.FQDN, r.Address, r.MAC, r.Strategy = op.Iface, op.want.FQDN, f.Addr(), f.MAC(), StrategyReloadNetworking
	r.ClientUnit, _ = f.ClientUnit()
	r.ClientPID, r.LeaseDomain = f.ClientPID(), f.LeaseDomain()
	if l, ok := f.Lease(op.Iface); ok && !l.Expire.IsZero() {
		r.LeaseExpires = l.Expire.Format(time.RFC3339)
	}
	r.Leftovers = op.leftovers(f)
	if st, ok, err := f.State(); ok && err == nil {
		r.State = st.String()
	}
}

// leftovers is what an earlier run left on the node, read-only: a pending
// revert, a stale state, a revert that fired, directories that are not ours.
func (op *DHCPEnsure) leftovers(f *DHCPFacts) []string {
	var out []string
	for _, u := range f.Units() {
		out = append(out, "pending-revert:"+u)
	}
	if st, ok, err := f.State(); ok {
		switch {
		case err != nil:
			out = append(out, "state-unreadable")
		case st.Phase == DHCPApplying && len(f.Units()) == 0:
			out = append(out, "crashed-apply:"+st.String())
		case st.Phase == DHCPReverting:
			out = append(out, "half-finished-revert:"+st.String())
		case st.Phase == DHCPReverted:
			out = append(out, "reverted:"+st.Run)
		}
	}
	for _, b := range f.Backups() {
		if !OwnedBackup(b.Name, b.Manifest) {
			out = append(out, "foreign:"+b.Name)
		}
	}
	return out
}

// readRings finds this node's corosync ring addresses and which sit on the
// interface (names resolved on the node, by one more read).
func (op *DHCPEnsure) readRings(ctx context.Context, f *DHCPFacts) error {
	op.rings = nil
	op.Report.RingOnIface = nil
	cs := f.sec("corosync")
	if !cs.OK() {
		return nil
	}
	rings, clustered := CorosyncRings(cs.Body, op.want.Short, op.want.FQDN)
	if !clustered {
		return nil
	}
	resolved := map[string][]string{}
	if names := NonLiteralRings(rings); len(names) > 0 {
		res, err := op.Shell.Read(ctx, NodeCommand(RenderRingNames(names)))
		if err != nil {
			return fmt.Errorf("resolve the ring addresses: %w", err)
		}
		cur := ""
		for _, l := range strings.Split(res.Stdout, "\n") {
			if n, ok := strings.CutPrefix(l, "@@name "); ok {
				cur = n
			} else if fs := strings.Fields(l); cur != "" && len(fs) > 0 {
				resolved[cur] = append(resolved[cur], fs[0])
			}
		}
	}
	op.rings = rings
	op.Report.RingOnIface = RingsOnIface(rings, f.IfaceAddrs(), resolved)
	if len(op.Report.RingOnIface) > 0 {
		op.Report.Warnings = append(op.Report.Warnings, fmt.Sprintf(
			"corosync ring address(es) %s sit on %s, whose address comes from a DHCP lease: if the lease changes the ring no longer reaches this node, and on a two-node cluster without a qdevice the peer loses quorum; pveforge never edits corosync",
			strings.Join(op.Report.RingOnIface, ", "), op.Iface))
	}
	return nil
}

// Preflight is every refusal, raised before the first write.
func (op *DHCPEnsure) Preflight(ctx context.Context) error {
	f := op.pre
	if err := CheckDHCPIface(op.Iface); err != nil {
		return err
	}
	if err := CheckRevertAfter(op.RevertAfter); err != nil {
		return err
	}
	if op.wantErr != nil {
		return op.wantErr
	}
	if m := f.MissingTools(); len(m) > 0 {
		return fmt.Errorf("the node lacks %s", strings.Join(m, ", "))
	}
	if !f.ISCClient() {
		return errors.New("isc-dhcp-client is not installed on the node (the verb installs no packages)")
	}
	if !f.SendHostName() {
		return fmt.Errorf("%s has no active 'send host-name' (the verb edits no dhclient.conf)", op.paths().DhclientConf)
	}
	if err := CheckInterfacesShape(f.Interfaces(), op.Iface); err != nil {
		return err
	}
	if argv, ok := f.ClientArgv(); ok && !ClientArgvOK(argv, op.Iface, op.paths()) {
		return fmt.Errorf("a dhclient is running for %s with an argv that is not ifupdown2's (%q): the config the verb checks may not be the one it reads", op.Iface, strings.Join(argv, " "))
	}
	hook, hookExists := f.Hook()
	if err := CheckHookOwnership(hook, hookExists, op.paths().HookFile()); err != nil {
		return err
	}
	if err := CheckPrivateDirs(f.BadPrivateDirs()); err != nil {
		return err
	}
	if u := f.Units(); len(u) > 0 {
		return fmt.Errorf("a pveforge revert is still pending or retrying on the node (%s): it would undo this run; re-run after it has finished (it fires within its --revert-after of being armed, then retries a failing ifreload -a for about an hour)", strings.Join(u, ", "))
	}
	st, stPresent, stErr := f.State()
	op.preState = ""
	if stPresent {
		op.preState = strings.TrimSpace(f.sec("state").Text())
	}
	revertScript := ""
	if stPresent && stErr == nil {
		revertScript = op.paths().RevertScript(st.Run)
	}
	if err := CheckSecondIface(st, stPresent, stErr, op.Iface, op.paths().State(), revertScript, len(f.Units())); err != nil {
		return err
	}
	if err := CheckRing(op.Report.RingOnIface, op.AllowRing, op.Iface); err != nil {
		return err
	}
	if err := CheckNetworkingUnit(f, op.Iface); err != nil {
		return err
	}
	if op.ReserveInPreflight {
		return op.reserve(ctx)
	}
	return nil
}

func (op *DHCPEnsure) newRunID() string {
	if op.RunID != nil {
		return op.RunID()
	}
	var rnd [3]byte
	for i := range rnd {
		rnd[i] = byte(time.Now().UnixNano() >> (8 * i))
	}
	return NewRunID(op.now(), rnd)
}

// ensureRun fixes the run id and refuses a malformed one (a caller-supplied
// RunID seam) BEFORE anything is written: the id becomes a path, a state value
// and a unit name on the node.
func (op *DHCPEnsure) ensureRun() error {
	if op.run == "" {
		op.run = op.newRunID()
	}
	if !ValidRunID(op.run) {
		return fmt.Errorf("refused: the run id %q is not a valid run id; nothing was written", op.run)
	}
	return nil
}

// reserve is the run's first node-side write: the atomic check-and-reserve
// under node.lock (RenderReserve). A refusal ("held by <state>") means nothing
// of ours was written: it is returned as a plain error from Preflight, which
// Run states as exit 4 while the gate is still closed. A reply that was not
// seen is outcome-unknown (the reservation may or may not have been made).
func (op *DHCPEnsure) reserve(ctx context.Context) error {
	if err := op.ensureRun(); err != nil {
		return err
	}
	rctx, cancel := context.WithTimeout(sshexec.WithCommandTimeout(ctx, DHCPPhaseApply), DHCPPhaseApply)
	defer cancel()
	tail := "nothing was written"
	res, err := op.Shell.Read(rctx, NodeCommand(RenderReserve(op.paths(), op.run, op.Iface, op.preState)))
	if err == nil && (res.ExitCode == 11 || res.ExitCode == 20) {
		if made := op.createdByReserve(res.Stdout); len(made) > 0 {
			// This refusal came AFTER this invocation created part of the node's
			// lock machinery (a fresh node, another run racing): a write happened,
			// so the gate is told (the exit is then not 4) and the report names
			// exactly what was created.
			sshexec.NoteWrite(sshexec.WithWrite(ctx))
			for _, m := range made {
				op.Report.Leftovers = append(op.Report.Leftovers, "created:"+m)
			}
			tail = "the only thing written was " + strings.Join(madeWords(made), " and ") + " (created on a fresh node and left in place: it may be the other run's lock)"
		}
	}
	if err != nil {
		return unknownErr("the reservation of the node-wide state could not be confirmed (%v): another run may or may not hold it", err)
	}
	switch res.ExitCode {
	case 0:
		op.reserved = true
		op.Report.RunID, op.Report.State = op.run, "applying:"+op.run+":"+op.Iface
		return nil
	case 20:
		held := "an unreadable state"
		if st, ok := StateFromCommitOutput(res.Stdout); ok {
			held = st.String()
		} else if v := strings.TrimSpace(strings.TrimPrefix(res.Stdout, "state=")); v != "" {
			held = v
		}
		return fmt.Errorf("refused: held by %s: another run reserved the node's one managed interface after this run read it; %s", held, tail)
	case 11:
		return fmt.Errorf("refused: the node-wide lock %s was not obtained in time (another run, or a revert still retrying, holds it); %s", op.paths().Lock(), tail)
	}
	return unknownErr("the reservation exited %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr))
}

// CheckHookOwnership refuses a file at the hook's path that is not a
// pveforge-managed hook: it is never overwritten.
func CheckHookOwnership(hook string, exists bool, path string) error {
	if exists && firstLine(hook) != HookHeader {
		return fmt.Errorf("%s exists and is not a pveforge-managed hook (its first line is not %q): it is never overwritten", path, HookHeader)
	}
	return nil
}

// CheckPrivateDirs refuses a pveforge directory that exists but is not a
// root-owned 0700 directory (bad is what BadPrivateDirs found).
func CheckPrivateDirs(bad []string) error {
	if len(bad) > 0 {
		return fmt.Errorf("not a private root-owned 0700 directory, so never trusted: %s", strings.Join(bad, "; "))
	}
	return nil
}

// CheckSecondIface is the operator's one-managed-interface ruling: the
// node-wide state names the interface that is managed; converting a different
// one is refused unless the state is reverted. An unreadable state is refused,
// never read as no state.
func CheckSecondIface(st DHCPState, present bool, parseErr error, iface, statePath, revertScript string, revertUnits int) error {
	if !present {
		return nil
	}
	if parseErr != nil {
		return fmt.Errorf("%s does not hold <phase>:<run>:<iface>: not read as 'no state'", statePath)
	}
	if st.Iface != iface && st.Phase != DHCPReverted {
		return fmt.Errorf("one managed interface per node: %s is already managed (state %s); it must be reverted before %s can be converted", st.Iface, st.String(), iface)
	}
	// A revert that started and did not finish, with no revert unit left to
	// finish it: the interfaces and hosts files may be half restored.
	if st.Phase == DHCPReverting && revertUnits == 0 {
		return fmt.Errorf("state %s: a revert of %s started and did not finish, and no revert unit remains; resume it on the node as root with: %s --force", st.String(), st.Iface, revertScript)
	}
	return nil
}

// CheckRing refuses a conversion while a corosync ring address sits on the
// interface, unless it was allowed.
func CheckRing(ringOnIface []string, allow bool, iface string) error {
	if len(ringOnIface) > 0 && !allow {
		return fmt.Errorf("this node's corosync ring address(es) %s sit on %s: a DHCP lease that changes would break the ring (a two-node cluster without a qdevice then loses quorum); pass --allow-ring-on-dhcp to convert anyway", strings.Join(ringOnIface, ", "), iface)
	}
	return nil
}

// FinalOK is the only condition under which a run reports success: every
// check of the post-commit final read passes AND the fence is proven.
func FinalOK(ck DHCPChecks, fenceProven bool) bool { return ck.AllPass() && fenceProven }

// SameMoment is F1: two reads describe one moment only if the address, the
// lease's fixed-address and the own-name hosts line agree.
func SameMoment(a, b *DHCPFacts, iface, fqdn, short string) bool {
	return a.Stable(iface, fqdn, short) == b.Stable(iface, fqdn, short)
}

// PruneSet is which backup directories a success removes: of the
// pveforge-owned ones (OwnedBackup), all but the newest `keep`, never the
// current run's. A directory that is not owned is never in the set.
func PruneSet(backups []Backup, keep int, current string) []string {
	var owned []string
	for _, b := range backups {
		if OwnedBackup(b.Name, b.Manifest) {
			owned = append(owned, b.Name)
		}
	}
	sort.Strings(owned)
	if len(owned) <= keep {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(owned[:len(owned)-keep]), func(n string) bool { return n == current })
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(s, "\n")
	return l
}

// PlanLines is what Apply would do, for --dry-run and the confirmation.
func (op *DHCPEnsure) PlanLines() []string {
	p := op.paths()
	return []string{
		fmt.Sprintf("reserve %s as applying:<run>:%s under %s (refused if another run holds it)", p.State(), op.Iface, p.Lock()),
		fmt.Sprintf("back up %s and %s into %s/<run>/ and write its revert.sh and manifest", p.Interfaces, p.Hosts, p.BackupRoot),
		fmt.Sprintf("arm a dead-man revert in %s", op.RevertAfter),
		fmt.Sprintf("install the hosts hook %s", p.HookFile()),
		fmt.Sprintf("rewrite %s: iface %s becomes 'inet dhcp' (address, netmask and gateway removed; nothing else changes)", p.Interfaces, op.Iface),
		fmt.Sprintf("reload the interfaces with `%s` (networking.service runs ifreload -a, so the DHCP client lands in its cgroup, not the SSH session's; its output goes to the journal: journalctl -u networking), then wait for that reload to complete", ReloadCommand),
		"read the node back (e1-e9), a stability pass, commit under the node lock, fence the revert, read it back again",
	}
}

// Apply does the whole change and its proof; see the type's doc.
func (op *DHCPEnsure) Apply(ctx context.Context) error {
	p, f := op.paths(), op.pre
	if err := op.ensureRun(); err != nil {
		return err
	}
	run := op.run
	r := &op.Report
	r.RunID, r.BackupDir = run, p.RunDir(run)
	op.hookPrev = "absent"
	if h, ok := f.Hook(); ok {
		op.hookPrev = Sha256Hex([]byte(h))
	}
	newIfaces, err := ConvertInterfaces(f.Interfaces(), op.Iface)
	if err != nil {
		return failErr("convert the interfaces file: %w", err)
	}
	hook := RenderHook(p, run, op.Iface, op.want.FQDN, op.want.Short)
	revert := RenderRevert(p, run, op.Iface)
	manifest := Manifest(run, op.Iface, op.want.FQDN, Sha256Hex([]byte(f.Interfaces())), Sha256Hex([]byte(f.Hosts())),
		Sha256Hex([]byte(revert)), op.hookPrev, Sha256Hex([]byte(hook)))
	r.HookSHA256 = Sha256Hex([]byte(hook))
	r.Outcome = "failed"

	actx, cancel := context.WithTimeout(ctx, DHCPPhaseApply)
	defer cancel()
	write := func(what, script string) (NodeResult, error) {
		res, err := op.Shell.Write(actx, NodeCommand(script))
		if err != nil {
			return res, fmt.Errorf("%s: %w", what, err)
		}
		if res.ExitCode != 0 {
			return res, fmt.Errorf("%s: exited %d: %s", what, res.ExitCode, strings.TrimSpace(res.Stderr))
		}
		return res, nil
	}

	// 0. the node-wide state is reserved for this run (normally already done by
	// Preflight; here for a caller that did not, with the gate then open).
	if !op.reserved {
		if err := op.reserve(actx); err != nil {
			return err
		}
	}
	// Until the dead-man revert is armed, a definite failure gives the
	// reservation back.
	release := func(err error) error {
		_, _ = op.Shell.Write(actx, NodeCommand(RenderRelease(p, run, op.Iface)))
		return err
	}

	// 1. backups: the private directories and the byte copies, proven equal to
	// what this run read.
	res, err := write("back up the interfaces and hosts files", RenderPrep(p, run))
	if err != nil {
		return release(err)
	}
	shas := map[string]string{}
	for _, l := range strings.Split(res.Stdout, "\n") {
		if fs := strings.Fields(l); len(fs) == 2 {
			shas[fs[1]] = fs[0]
		}
	}
	if shas[p.RunDir(run)+"/interfaces"] != Sha256Hex([]byte(f.Interfaces())) || shas[p.RunDir(run)+"/hosts"] != Sha256Hex([]byte(f.Hosts())) {
		return release(failErr("the backups do not match what was read (a file changed between the read and the backup): nothing live was touched, and the revert is not armed"))
	}
	if err := op.Shell.WriteFile(actx, p.RevertScript(run), []byte(revert), "0700"); err != nil {
		return release(fmt.Errorf("write revert.sh: %w", err))
	}
	if err := op.Shell.WriteFile(actx, p.Manifest(run), []byte(manifest), "0600"); err != nil {
		return release(fmt.Errorf("write the manifest: %w", err))
	}

	// 2. the dead-man revert, armed BEFORE any live file changes.
	if ares, err := write("arm the dead-man revert", RenderArm(p, run, int(op.RevertAfter/time.Second))); err != nil {
		if ares.ExitCode != 0 { // a definite refusal by systemd-run: nothing is armed
			return release(err)
		}
		return err
	}
	op.armedAt = op.now()
	r.RevertArmed = true
	r.RevertDeadline = op.armedAt.Add(op.RevertAfter).UTC().Format(time.RFC3339)
	armed := op.armedErr
	// The ExecReload record is read BEFORE anything live changes: the reload's
	// completion is judged against it (netunit.Judge), and a unit that is no longer
	// fit (not active, a job queued since the plan pass) is a definite failure
	// with nothing live touched.
	if err := op.recordBaseline(actx); err != nil {
		return armed(err)
	}

	// 3. the hook (the state was reserved first, so a hook of this run exists only
	// after its state does), then the interfaces file, then the reload.
	if err := op.Shell.WriteFile(actx, p.HookFile(), []byte(hook), "0644"); err != nil {
		return armed(fmt.Errorf("install the hook: %w", err))
	}
	if err := op.Shell.WriteFile(actx, p.Interfaces, []byte(newIfaces), "0644"); err != nil {
		return armed(fmt.Errorf("write the interfaces file: %w", err))
	}
	if res, err := op.Shell.Write(actx, NodeCommand(RenderReload(p, run))); err != nil {
		// The session may drop here when the address changes. Only a command
		// that was never sent is a definite failure; anything else is read
		// back below. A rc 0 only means the job was queued (--no-block): the
		// completion is waited for in verify.
		if errors.Is(err, sshexec.ErrNoCommandSent) {
			r.Recover = op.recoverLines(run)
			return armed(fmt.Errorf("reload the interfaces: %w", err))
		}
	} else if res.ExitCode != 0 {
		r.Recover = op.recoverLines(run)
		return armed(fmt.Errorf("reload the interfaces: exited %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr)))
	}
	r.Changed = true
	return op.verify(ctx, run)
}

// armedErr names the armed dead-man revert in a failure: from the arm on, a
// definite failure leaves the node to the timer, which starts restoring the
// pre-apply state at the deadline.
func (op *DHCPEnsure) armedErr(err error) error {
	return fmt.Errorf("%w; the dead-man revert is armed: it starts restoring the pre-apply state at %s, retrying a failing ifreload -a every 5s for about an hour", err, op.Report.RevertDeadline)
}

// recordBaseline reads the node once more, immediately before the reload is
// sent, and records networking.service's ExecReload start_time (the completion
// predicate accepts only a reload that started after it). It refuses a unit
// that is not fit now: the plan pass's judgement may be minutes old.
func (op *DHCPEnsure) recordBaseline(ctx context.Context) error {
	f, err := op.factsRead(ctx)
	if err != nil {
		return fmt.Errorf("read networking.service before the reload: %w (the reload was not sent)", err)
	}
	if err := CheckNetworkingUnit(f, op.Iface); err != nil {
		return fmt.Errorf("%w (re-read just before the reload; the reload was not sent)", err)
	}
	u, _ := f.NetUnit()
	op.baseline = netunit.BaselineOf(u)
	return nil
}

// awaitReload is the completion wait of the apply's reload (AC-A11), run in the
// verify window (DHCPPhaseReconnect), not the apply budget: --no-block returned
// when the job was queued. It reads the node until a reload that started after
// the baseline has ended (netunit.Judge) or `until` passes.
//   - done (exit 0, unit active): nil; the status is reported as reload_status;
//   - failed: a failure with the revert armed;
//   - still pending when the window ends: outcome unknown (exit 3) with the
//     dead-man timer STILL ARMED, and no abort: reverting now would run
//     revert.sh (ifreload -a) while a networking reload may still be in flight.
func (op *DHCPEnsure) awaitReload(ctx context.Context, run string, until time.Time) error {
	r := &op.Report
	last := "no read of networking.service succeeded"
	for {
		if f, err := op.factsRead(ctx); err != nil {
			_ = op.Shell.Redial(ctx)
			last = fmt.Sprintf("the node could not be read (%v)", err)
		} else if u, ok := f.NetUnit(); !ok {
			last = "networking.service could not be read"
		} else {
			if jobs := f.sec("netjobs"); jobs.OK() && strings.Count(jobs.Text(), NetworkingUnit) > 1 {
				op.manyReloads = true
			}
			v, status, why := netunit.Judge(u, op.baseline)
			last = why
			switch v {
			case netunit.Done:
				r.ReloadStatus, r.ReloadStatusSet = status, true
				if op.manyReloads {
					r.Warnings = append(r.Warnings, "more than one reload of networking.service was queued while this run waited: reload_status is the unit's record of the LAST reload and cannot be attributed to the reload this run sent; this notice is not exhaustive (reloads that both finish between two reads leave no trace); the e1-e9 read-back is the independent proof of the outcome")
				}
				return nil
			case netunit.Failed:
				rec := u.Reload()
				r.ReloadStatus, r.ReloadStatusSet = status, rec.StopSet && rec.StatusOK
				r.Recover = op.recoverLines(run)
				return op.armedErr(failErr("the reload of networking did not complete successfully: %s", why))
			}
		}
		if !op.now().Before(until) || ctx.Err() != nil {
			r.Outcome = "unknown"
			r.Recover = op.recoverLines(run)
			return unknownErr("the networking reload was not seen to complete within %s (%s): it may still be running, so nothing is reverted now; the dead-man timer stays armed and starts restoring the pre-apply state at %s unless you confirm the node is converted and stop it; while the reload holds ifupdown2 that revert retries every 5s for about an hour, so the node is restored only once the reload ends", DHCPPhaseReconnect, last, r.RevertDeadline)
		}
		op.sleep(ctx, 3*time.Second)
	}
}

// settleReads reads the node until every check passes or the window closes.
// It reports the last facts it read (nil when no read ever succeeded) and
// whether the checks passed.
func (op *DHCPEnsure) settleReads(ctx context.Context, run, phase string, window time.Duration) (*DHCPFacts, DHCPChecks, bool) {
	until := op.now().Add(window)
	var last *DHCPFacts
	var ck DHCPChecks
	for {
		f, err := op.factsRead(ctx)
		if err != nil {
			_ = op.Shell.Redial(ctx)
		} else {
			w := op.want
			w.Phase, w.Unit = phase, true
			last, ck = f, EvaluateDHCP(f, op.pre, w, op.paths())
			if ck.AllPass() {
				return last, ck, true
			}
		}
		if !op.now().Before(until) || ctx.Err() != nil {
			return last, ck, false
		}
		op.sleep(ctx, 3*time.Second)
	}
}

// readState reads the node until one read succeeds or the window closes, and
// returns it (nil when none did). It judges nothing.
func (op *DHCPEnsure) readState(ctx context.Context, window time.Duration) *DHCPFacts {
	until := op.now().Add(window)
	for {
		if f, err := op.factsRead(ctx); err == nil {
			return f
		}
		_ = op.Shell.Redial(ctx)
		if !op.now().Before(until) || ctx.Err() != nil {
			return nil
		}
		op.sleep(ctx, 3*time.Second)
	}
}

func (op *DHCPEnsure) record(f *DHCPFacts, ck DHCPChecks) {
	r := &op.Report
	r.Checks, r.CheckDetail = ck.E, ck.Detail
	if f != nil {
		r.Address, r.MAC, r.ClientPID, r.LeaseDomain = f.Addr(), f.MAC(), f.ClientPID(), f.LeaseDomain()
		r.ClientUnit, _ = f.ClientUnit()
		if l, ok := f.Lease(op.Iface); ok && !l.Expire.IsZero() {
			r.LeaseExpires = l.Expire.Format(time.RFC3339)
		}
		if st, ok, err := f.State(); ok && err == nil {
			r.State = st.String()
		}
	}
}

func (op *DHCPEnsure) recoverLines(run string) []string {
	p := op.paths()
	return []string{
		fmt.Sprintf("on the node, as root: %s --force (it also resumes a revert that stopped part-way; it waits while another revert is still retrying)", p.RevertScript(run)),
		fmt.Sprintf("or by hand, in this order: printf 'reverting:%s:%s\\n' > %s; rm -f %s; cp -p %s/hosts %s; cp -p %s/interfaces %s; ifreload -a; printf 'reverted:%s:%s\\n' > %s (under flock %s)",
			run, op.Iface, p.State(), p.HookFile(), p.RunDir(run), p.Hosts, p.RunDir(run), p.Interfaces, run, op.Iface, p.State(), p.Lock()),
		fmt.Sprintf("what the reload did: on the node, `journalctl -u networking --since %s` (its output is in the journal, not in a file), and `systemctl show networking -p ExecReload` for its status and times", op.journalSince()),
		fmt.Sprintf("find the node: its old address, then its name (best effort: DNS may be stale), then by MAC %s (ping first, then ip neigh show <address>)", op.Report.MAC),
	}
}

// journalSince is the --since of the journal pointer: when this run armed its
// revert (just before the reload), on the operator's clock, in UTC.
func (op *DHCPEnsure) journalSince() string {
	if op.armedAt.IsZero() {
		return "'1 hour ago'"
	}
	return "'" + op.armedAt.UTC().Format("2006-01-02 15:04:05") + " UTC'"
}

// verify is the post-apply phase: read back, stability, commit, fence, final.
func (op *DHCPEnsure) verify(ctx context.Context, run string) error {
	r := &op.Report
	vctx, cancel := context.WithTimeout(ctx, DHCPPhaseReconnect+DHCPPhaseRead+DHCPPhaseStable+DHCPPhaseCommit+DHCPPhaseRead)
	defer cancel()

	// The reload was only QUEUED (--no-block): wait for it, inside this window,
	// before the node is judged; what is left of the window is the settle's.
	until := op.now().Add(DHCPPhaseReconnect)
	if err := op.awaitReload(vctx, run, until); err != nil {
		return err
	}
	f1, ck, ok := op.settleReads(vctx, run, DHCPApplying, until.Sub(op.now()))
	op.record(f1, ck)
	if f1 == nil {
		r.Outcome = "unknown"
		r.Recover = op.recoverLines(run)
		return unknownErr("no read-back of %s was obtained within %s of the reload (the session did not return): the node may be on its new lease or reverted; the dead-man revert fires at %s", op.Iface, DHCPPhaseReconnect, r.RevertDeadline)
	}
	if !ok {
		return op.abort(vctx, run, fmt.Sprintf("the read-back does not show the node converted (%s)", ck.FailingWhy()))
	}

	// F1: one more read; the address, the lease and the hosts line must agree.
	f2, err := op.factsRead(vctx)
	r.Stable = CheckFail
	if err != nil {
		return op.abort(vctx, run, fmt.Sprintf("the stability re-read failed: %v", err))
	}
	if !SameMoment(f1, f2, op.Iface, op.want.FQDN, op.want.Short) {
		return op.abort(vctx, run, "the address, lease or hosts line changed between two reads (stability pass)")
	}
	r.Stable = CheckPass

	// F3: no commit once the margin is gone.
	if !CommitAllowed(op.now().Sub(op.armedAt), op.RevertAfter) {
		return op.abort(vctx, run, fmt.Sprintf("the deadline margin is spent (%s elapsed of %s): not committing", op.now().Sub(op.armedAt).Round(time.Second), op.RevertAfter))
	}

	// B1: commit and fence, under the node lock.
	cres, err := op.Shell.Write(vctx, NodeCommand(RenderCommit(op.paths(), run, op.Iface, int(DHCPPhaseCommit/time.Second))))
	if err != nil {
		r.Outcome = "unknown"
		r.Recover = op.recoverLines(run)
		return unknownErr("the commit could not be completed (%v): whether it took effect is unknown", err)
	}
	switch cres.ExitCode {
	case 0:
	case 10, 11:
		return op.afterLostRace(vctx, run, cres)
	default:
		r.Outcome = "unknown"
		r.Recover = op.recoverLines(run)
		return unknownErr("the commit exited %d: %s", cres.ExitCode, strings.TrimSpace(cres.Stderr))
	}
	committed, left := ParseCommitOutput(cres.Stdout, run, op.Iface)
	r.UnitsLeft = left
	if !committed || left != 0 {
		r.Fence, r.Outcome, r.Rollback = CheckFail, "converted_unverified", "none"
		r.Recover = op.recoverLines(run)
		return failErr("the commit ran but the fence is not proven (state committed=%t, %d revert unit(s) left): no automatic rollback happens", committed, left)
	}
	r.Fence = "committed"

	// The FINAL read, on a fresh connection, after the revert is fenced.
	_ = op.Shell.Redial(vctx)
	ff, err := op.factsRead(vctx)
	if err != nil {
		r.Outcome, r.Rollback = "converted_unverified", "none"
		r.Recover = op.recoverLines(run)
		return unknownErr("the final read-back could not be made (%v): the change is committed and the revert is fenced, so no automatic rollback happens", err)
	}
	w := op.want
	w.Phase, w.Unit = DHCPCommitted, true
	fck := EvaluateDHCP(ff, op.pre, w, op.paths())
	op.final = ff
	op.record(ff, fck)
	if !FencePass(ff, run, op.Iface) {
		r.Fence = CheckFail
	}
	r.UnitsLeft = len(ff.Units())
	if !FinalOK(fck, r.Fence == "committed") {
		r.Outcome, r.Rollback = "converted_unverified", "none"
		r.Recover = op.recoverLines(run)
		return failErr("the final read-back does not show the node converted (%s; fence %s): no automatic rollback happens", fck.FailingWhy(), r.Fence)
	}
	r.Outcome = "converted"
	op.dns(ctx)
	op.prune(ctx, ff)
	return nil
}

// afterLostRace: the commit found the revert already running or done.
func (op *DHCPEnsure) afterLostRace(ctx context.Context, run string, cres NodeResult) error {
	r := &op.Report
	f := op.readState(ctx, 20*time.Second)
	if f != nil {
		if st, ok, err := f.State(); ok && err == nil && st.Phase == DHCPReverted && st.Run == run {
			r.Outcome, r.State, r.HookRemovedByRevert = "reverted", st.String(), op.hookPrev != "absent"
			return failErr("the dead-man revert won: the node is back on its pre-apply configuration")
		}
	}
	r.Outcome = "unknown"
	r.Recover = op.recoverLines(run)
	return unknownErr("the commit was refused (exit %d): the revert is running or has run, and its end was not observed", cres.ExitCode)
}

// abort reverts now: the run's own revert.sh, the same script the timer runs,
// under the same lock; then the units are stopped. It reports reverted only on
// a read that shows the state reverted.
func (op *DHCPEnsure) abort(ctx context.Context, run, why string) error {
	r := &op.Report
	res, err := op.Shell.Write(ctx, NodeCommand(RenderRevertNow(op.paths(), run)))
	if err != nil || res.ExitCode != 0 {
		r.Outcome = "unknown"
		r.Recover = op.recoverLines(run)
		return unknownErr("%s; reverting now was not seen to complete (%v): it may still be running on the node, retrying a failing ifreload -a every 5s for about an hour with the state left reverting; the dead-man timer (deadline %s) is stopped only by a revert that succeeded, and resumes one that was cut off", why, errOrExit(err, res), r.RevertDeadline)
	}
	f := op.readState(ctx, 30*time.Second)
	if f != nil {
		if st, ok, e := f.State(); ok && e == nil && st.Phase == DHCPReverted && st.Run == run {
			r.Outcome, r.State, r.HookRemovedByRevert = "reverted", st.String(), op.hookPrev != "absent"
			r.Recover = nil
			return failErr("%s: the node was reverted to its pre-apply interfaces and hosts files, and the pveforge hook removed", why)
		}
	}
	r.Outcome = "unknown"
	r.Recover = op.recoverLines(run)
	return unknownErr("%s; the revert was run but its result was not read back", why)
}

func errOrExit(err error, res NodeResult) string {
	if err != nil {
		return err.Error()
	}
	return "exit " + strconv.Itoa(res.ExitCode) + ": " + strings.TrimSpace(res.Stderr)
}

// dns reports whether the operator's resolver knows the FQDN, and at the
// address. Reported, never gating: DNS registration is the DHCP server's.
func (op *DHCPEnsure) dns(ctx context.Context) {
	resolve := op.Resolve
	if resolve == nil {
		resolve = func(ctx context.Context, h string) ([]string, error) {
			return net.DefaultResolver.LookupHost(ctx, h)
		}
	}
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := resolve(dctx, op.want.FQDN)
	var de *net.DNSError
	switch {
	case err == nil && slices.Contains(addrs, op.Report.Address):
		op.Report.DNS = "registered"
	case err == nil:
		op.Report.DNS = "mismatch"
	case errors.As(err, &de) && de.IsNotFound:
		op.Report.DNS = "absent"
	default:
		op.Report.DNS = "unavailable"
	}
}

// prune keeps the newest KeepBackups pveforge-owned run directories and
// removes the older ones. Only a directory whose manifest names this command
// and its own run id is ever removed; a foreign one is reported, never touched.
func (op *DHCPEnsure) prune(ctx context.Context, f *DHCPFacts) {
	old := PruneSet(f.Backups(), KeepBackups, op.Report.RunID)
	if len(old) == 0 {
		op.Report.Prune = "ok:0"
		return
	}
	res, err := op.Shell.Write(ctx, NodeCommand(RenderPrune(op.paths(), old)))
	if err != nil || res.ExitCode != 0 {
		op.Report.Prune = "skipped"
		op.Report.Warnings = append(op.Report.Warnings, "pruning old backup directories failed; they are kept")
		return
	}
	op.Report.Prune = "ok:" + strconv.Itoa(len(old))
}

// createdByReserve reads the "created=" line of a reserve answer: which of the
// state directory and the lock file THIS invocation created, as paths.
func (op *DHCPEnsure) createdByReserve(out string) []string {
	var paths []string
	for _, l := range strings.Split(out, "\n") {
		v, ok := strings.CutPrefix(l, "created=")
		if !ok {
			continue
		}
		for _, w := range strings.Split(strings.TrimSpace(v), ",") {
			switch w {
			case "dir":
				paths = append(paths, op.paths().StateDir)
			case "lock":
				paths = append(paths, op.paths().Lock())
			}
		}
	}
	return paths
}

func madeWords(paths []string) []string {
	var w []string
	for _, p := range paths {
		if strings.HasSuffix(p, "/node.lock") {
			w = append(w, "the lock file "+p)
		} else {
			w = append(w, "the directory "+p)
		}
	}
	return w
}
