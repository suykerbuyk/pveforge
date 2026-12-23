package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/suykerbuyk/pveforge/internal/bootstrap"
	"github.com/suykerbuyk/pveforge/internal/dispatch"
	"github.com/suykerbuyk/pveforge/internal/idempotent"
	"github.com/suykerbuyk/pveforge/internal/kvjson"
	"github.com/suykerbuyk/pveforge/internal/lock"
	"github.com/suykerbuyk/pveforge/internal/roster"
)

func newNetworkDHCPCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "dhcp",
		Short: "Bring a node's interface to DHCP (written as root over SSH)",
	}
	cmd.AddCommand(newNetworkDHCPEnsureCmd())
	return cmd
}

// dhcpOpSeams is a test seam: it lets a test replace the Op's clock and
// sleep (the post-reload settle loops wait up to 90s in real time). Nil in
// production.
var dhcpOpSeams func(*idempotent.DHCPEnsure)

// rootNodeShell adapts the root session to idempotent.NodeShell.
type rootNodeShell struct{ a *bootstrap.RootAccess }

func nodeResult(r bootstrap.RunResult) idempotent.NodeResult {
	return idempotent.NodeResult{Stdout: r.Stdout, Stderr: r.Stderr, ExitCode: r.ExitCode}
}

func (s rootNodeShell) Read(ctx context.Context, cmd string) (idempotent.NodeResult, error) {
	r, err := s.a.NodeRead(ctx, cmd)
	return nodeResult(r), err
}

func (s rootNodeShell) Write(ctx context.Context, cmd string) (idempotent.NodeResult, error) {
	r, err := s.a.NodeWrite(ctx, cmd)
	return nodeResult(r), err
}

func (s rootNodeShell) WriteFile(ctx context.Context, path string, content []byte, mode string) error {
	return s.a.NodeWriteFile(ctx, path, content, mode)
}

func (s rootNodeShell) Redial(ctx context.Context) error { return s.a.Redial(ctx) }

// dhcpReport is what `network dhcp ensure` renders: through ONE kvjson.Render.
type dhcpReport struct {
	Target       string `json:"target"`
	Iface        string `json:"iface"`
	Outcome      string `json:"outcome"`
	Changed      bool   `json:"changed"`
	DryRun       bool   `json:"dry_run,omitempty"`
	Address      string `json:"address,omitempty"`
	MAC          string `json:"mac,omitempty"`
	FQDN         string `json:"fqdn,omitempty"`
	LeaseExpires string `json:"lease_expires,omitempty"`
	LeaseDomain  string `json:"lease_domain,omitempty"`
	ClientPID    string `json:"client_pid,omitempty"`
	ClientUnit   string `json:"client_unit,omitempty"`
	ReloadStatus *int   `json:"reload_status,omitempty"`
	HookSHA256   string `json:"hook_sha256,omitempty"`
	// RevertArmed means the revert was armed during the run, not that it is
	// still armed: a successful run stops the timer.
	RevertArmed         bool     `json:"revert_armed"`
	E1                  string   `json:"e1"`
	E2                  string   `json:"e2"`
	E3                  string   `json:"e3"`
	E4                  string   `json:"e4"`
	E5                  string   `json:"e5"`
	E6                  string   `json:"e6"`
	E7                  string   `json:"e7"`
	E8                  string   `json:"e8"`
	Stable              string   `json:"stable,omitempty"`
	Fence               string   `json:"fence,omitempty"`
	DNS                 string   `json:"dns,omitempty"`
	RingOnIface         []string `json:"ring_on_iface,omitempty"`
	Strategy            string   `json:"strategy,omitempty"`
	UnitsLeft           int      `json:"units_left"`
	Leftovers           []string `json:"leftovers,omitempty"`
	BackupDir           string   `json:"backup_dir,omitempty"`
	RunID               string   `json:"run_id,omitempty"`
	RevertDeadline      string   `json:"revert_deadline,omitempty"`
	Prune               string   `json:"prune,omitempty"`
	Rollback            string   `json:"rollback,omitempty"`
	Recover             []string `json:"recover,omitempty"`
	HookRemovedByRevert bool     `json:"hook_removed_by_revert,omitempty"`
	State               string   `json:"state,omitempty"`
	Plan                []string `json:"plan,omitempty"`
}

func dhcpReportOf(target string, op *idempotent.DHCPEnsure) dhcpReport {
	r := op.Report
	rep := dhcpReport{
		Target: target, Iface: r.Iface, Outcome: r.Outcome, Changed: r.Changed,
		Address: r.Address, MAC: r.MAC, FQDN: r.FQDN, LeaseExpires: r.LeaseExpires, LeaseDomain: r.LeaseDomain,
		ClientPID: r.ClientPID, ClientUnit: r.ClientUnit, HookSHA256: r.HookSHA256, RevertArmed: r.RevertArmed,
		E1: r.Checks[0], E2: r.Checks[1], E3: r.Checks[2], E4: r.Checks[3], E5: r.Checks[4], E6: r.Checks[5], E7: r.Checks[6], E8: r.Checks[7],
		Stable: r.Stable, Fence: r.Fence, DNS: r.DNS, RingOnIface: r.RingOnIface, Strategy: r.Strategy, UnitsLeft: r.UnitsLeft,
		Leftovers: r.Leftovers, BackupDir: r.BackupDir, RunID: r.RunID, RevertDeadline: r.RevertDeadline,
		Prune: r.Prune, Rollback: r.Rollback, Recover: r.Recover, HookRemovedByRevert: r.HookRemovedByRevert,
		State: r.State, Plan: r.Plan,
	}
	if r.ReloadStatusSet {
		st := r.ReloadStatus
		rep.ReloadStatus = &st
	}
	for _, p := range []*string{&rep.E1, &rep.E2, &rep.E3, &rep.E4, &rep.E5, &rep.E6, &rep.E7, &rep.E8} {
		if *p == "" {
			*p = idempotent.CheckUnread
		}
	}
	rep.bound()
	return rep
}

func (r *dhcpReport) bound() {
	for _, list := range []*[]string{&r.RingOnIface, &r.Leftovers, &r.Recover, &r.Plan} {
		for i := range *list {
			(*list)[i] = boundErrText((*list)[i])
		}
	}
	for _, p := range []*string{&r.Target, &r.Iface, &r.Outcome, &r.Address, &r.MAC, &r.FQDN, &r.LeaseExpires, &r.LeaseDomain, &r.ClientPID, &r.ClientUnit,
		&r.HookSHA256, &r.Stable, &r.Fence, &r.DNS, &r.Strategy, &r.BackupDir, &r.RunID, &r.RevertDeadline, &r.Prune, &r.Rollback, &r.State} {
		*p = boundErrText(*p)
	}
}

func newNetworkDHCPEnsureCmd() *cobra.Command {
	var noSSHKey, dryRun, yes, allowRing bool
	var revertAfter time.Duration
	var fqdn string
	var resolveFormat func() (kvjson.Format, error)
	cmd := &cobra.Command{
		Use:   "ensure <target-id> <iface> [--dry-run] [--yes] [--revert-after DUR] [--allow-ring-on-dhcp] [--fqdn NAME]",
		Short: "Bring a node's interface to DHCP, sending its hostname, and prove it",
		Long: `Bring one interface of a PVE node (as root over SSH) to DHCP, with the
node's hostname sent, and read the node back to prove it. Idempotent: a node
that already reads back as converted is left alone and nothing is written.

The interface is a required argument, with no default. One interface per node
is managed: converting another while one is managed and not reverted is
refused. Supported: an 'iface <iface> inet static|dhcp' stanza with one IPv4
address and at most bridge-ports, bridge-stp, bridge-fd and mtu; anything else
(a VLAN-aware bridge, a bond or VLAN sub-interface, IPv6, up/down lines) is
refused. The node must run ISC dhclient with an active 'send host-name'; the
verb installs no package and edits no dhclient.conf.

What it does: first reserves the node-wide state under the node lock (a run that
got there first makes this one a refusal, exit 4, nothing
written), then backs up /etc/network/interfaces and /etc/hosts under
/root/pveforge-dhcp/<run>/, arms a dead-man revert (--revert-after, default
` + idempotent.DHCPDefaultRevertAfter.String() + `, at least ` + idempotent.DHCPMinRevertAfter().String() + `), installs a pveforge-owned dhclient exit hook that
keeps the node's own-name /etc/hosts line on its lease address, rewrites the
stanza, reloads with ` + "`" + idempotent.ReloadCommand + "`" + ` (networking.service runs
ifreload -a, so the DHCP client lands in that unit's cgroup and not the SSH
session's; the reload's output is in the journal on the node: journalctl -u
networking), waits for that reload to complete, then reads the node back (e1-e9:
the stanza, the real dhclient with exactly ifupdown2's argv, an unexpired lease
for the interface's address, the hostname sent, the name resolving to that
address, the hook, PVE healthy, corosync unchanged, and e9: the client inside
networking.service's own cgroup, judged on a run that converts), reads it again (stability),
commits under a node-side lock so the revert and the commit cannot both
happen, proves the revert is fenced, and reads the node back once more.
Success is reported only after that last read passes. The FQDN is the node's
own (hostname -f), never the lease's domain-name.

A node whose networking.service cannot do that (not active, a queued job on it,
no ExecReload, cgroup v1, a delegated or non-oneshot unit, the interface in
EXCLUDE_INTERFACES, extra ifreload arguments) is refused before anything is
written, exit 4. A reload not seen to complete within the verify window is exit
3 with the dead-man revert still armed.

A cluster member whose corosync ring address sits on the interface is refused
unless --allow-ring-on-dhcp is given, and is warned about on every run, a
no-op included: a lease that changes breaks the ring. pveforge never edits
corosync.

--dry-run reads and judges everything and prints the plan: it writes nothing,
and a refusal it finds is exit 4. Without --yes a run that would write asks
"Proceed? [y/N]" on a terminal; with no terminal it is refused (exit 4).

--revert-after is when the revert STARTS. The files and the hook are restored at
once; the running configuration follows only when ifreload -a succeeds. While
another ifupdown2 run holds its lock (a reload still in flight), revert.sh
retries every 5s, 720 attempts (about an hour), with node.lock held and the state
reverting, then gives up and leaves it reverting. A commit or a new run in that
time is refused, and revert.sh --force by hand waits for the lock.

The report's revert_armed=true means the dead-man revert WAS ARMED during the
run, not that it is still armed: a run that exits 0 has stopped the timer.

Proven live on PVE 9.3.1, on a single standalone node, by hack/liveproof (every
check passed in two runs): the client lands in networking.service's cgroup;
termination of a separate root SSH control session: its process died while the
DHCP client kept the same PID and start time (this did not terminate the
ensuring session); a run whose connection is destroyed while the reload is
pending still exits 0; no other interface goes down; a second run changes
nothing; and the dead-man revert restores the node after the CLI is killed,
while the reload is still queued, and while the reload holds ifupdown2 (it
retries until released), firing within 5s of its deadline. Each observed L7d
outage also left one observer root SSH session orphaned on the node; the
liveproof script does not end that session.
NOT proven: a changed lease address, lease renewal, a cluster member, a reboot
during a revert, KillUserProcesses=yes, a DHCP server that does not answer, a
hung ifreload, and real hardware attached to another bridge. Resuming a revert
cut off part-way and giving up after 720 attempts are tested offline only.

Not proven by this verb: that the lease address survives a change, what a
cluster does when it does not, DNS registration (the dns key reports the
operator's resolver, and gates nothing), and survival of a reboot. A reboot
during a revert leaves it half-finished: the timer does not survive a reboot
and nothing resumes it; the next run reports it.

Exit status: 0 when the node already was, or now is, converted AND proven by
the final read-back; 4 when refused before anything was written (a shape or
node the verb will not touch, a revert still pending, another managed
interface, a ring on the interface, --revert-after too small, no terminal
without --yes, a lock-wait timeout, a --host-key-fingerprint that is malformed
or is not the target's pin, a target holding no SSH key without --no-ssh-key);
3 when a change was sent and its outcome was not observed (a write timed out,
or the node could not be read back); 1 for every other failure, including a
node that was changed and does not read back as converted (the outcome says
reverted or converted_unverified; after a commit NO automatic rollback
happens and the output prints the manual recovery).`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			targetID, iface := args[0], args[1]
			format, err := resolveFormat()
			if err != nil {
				return refuseBeforeWrite(cmd, err)
			}
			if err := idempotent.CheckDHCPIface(iface); err != nil {
				return refuseBeforeWrite(cmd, err)
			}
			if err := idempotent.CheckRevertAfter(revertAfter); err != nil {
				return refuseBeforeWrite(cmd, err)
			}
			if kvjson.LineUnsafe(fqdn) {
				return refuseBeforeWrite(cmd, errors.New("--fqdn must not hold a control character or line break, or begin or end with whitespace"))
			}
			rosterPath, err := resolveRosterPathFromFlagOrEnv(cmd)
			if err != nil {
				return err
			}
			access, t, closeAll, err := openRootAccessForWrite(cmd, targetID, noSSHKey, false)
			if err != nil {
				return err
			}
			defer closeAll()
			newOp := func(reserve bool) *idempotent.DHCPEnsure {
				op := &idempotent.DHCPEnsure{Shell: rootNodeShell{a: access}, Iface: iface, FQDNFlag: fqdn,
					AllowRing: allowRing, RevertAfter: revertAfter, Paths: idempotent.DefaultDHCPPaths(), ReserveInPreflight: reserve}
				if dhcpOpSeams != nil {
					dhcpOpSeams(op)
				}
				return op
			}
			// The password, when keyless, is asked for before any lock is taken.
			if err := access.ResolveCredentials(cmd.Context()); err != nil {
				return err
			}

			// The plan pass: reads only, no lock, the gate closed. Every refusal
			// of the verb is raised here, before anything is asked or written.
			planOp := newOp(false) // the plan pass writes nothing: it never reserves
			dry, err := judgeDHCP(cmd.Context(), planOp)
			if err != nil {
				return finishDHCP(cmd, targetID, planOp, format, err, false)
			}
			if dryRun {
				planOp.Report.Outcome = "plan"
				if dry {
					planOp.Report.Outcome = "unchanged"
				} else {
					planOp.Report.Plan = planOp.PlanLines()
				}
				rep := dhcpReportOf(targetID, planOp)
				rep.DryRun = true
				warnDHCP(cmd, targetID, planOp)
				return kvjson.Render(cmd.OutOrStdout(), format, rep)
			}
			if !dry && !yes {
				planOp.Report.Plan = planOp.PlanLines()
				if err := confirmDHCP(cmd, targetID, planOp, format); err != nil {
					return err
				}
			}

			op := newOp(true)
			key := lock.ObjectKey{TargetID: targetID, Kind: "network", ID: t.Node}
			res, runErr := idempotent.Run(cmd.Context(), rosterPath, key, op, false)
			if runErr != nil {
				return finishDHCP(cmd, targetID, op, format, runErr, true)
			}
			if !res.Changed && op.Report.Outcome == "" {
				op.Report.Outcome = "unchanged"
			}
			warnDHCP(cmd, targetID, op)
			return kvjson.Render(cmd.OutOrStdout(), format, dhcpReportOf(targetID, op))
		},
	}
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "read and judge everything, print the plan, write nothing")
	cmd.Flags().BoolVar(&yes, "yes", false, "confirm the write without asking (required when there is no terminal to ask on); has no effect with --dry-run")
	cmd.Flags().DurationVar(&revertAfter, "revert-after", idempotent.DHCPDefaultRevertAfter, "the dead-man revert: the node restores its pre-apply interfaces and hosts files by itself this long after it was armed unless the run committed (at least "+idempotent.DHCPMinRevertAfter().String()+", the post-apply budget)")
	cmd.Flags().BoolVar(&allowRing, "allow-ring-on-dhcp", false, "convert even though this node's corosync ring address sits on the interface (a lease that changes then breaks the ring)")
	cmd.Flags().StringVar(&fqdn, "fqdn", "", "the node's FQDN, only to supply one the node lacks; it must agree with hostname -f when that has a domain")
	cmd.Flags().BoolVar(&noSSHKey, "no-ssh-key", false, noSSHKeyAccessUsage)
	cmd.Flags().String("host-key-fingerprint", "", hostKeyFingerprintAccessUsage)
	resolveFormat = addOutputFlag(cmd)
	addRosterFlag(cmd)
	addLockWaitFlag(cmd)
	markMutating(cmd)
	return cmd
}

// judgeDHCP is the read-only pass: Read, then (when something would change)
// Preflight. It reports whether the node is already converted. A refusal is
// marked exit 4 (the gate is closed: nothing here writes).
func judgeDHCP(ctx context.Context, op *idempotent.DHCPEnsure) (satisfied bool, err error) {
	cur, err := op.Read(ctx)
	if err != nil {
		return false, err
	}
	if op.Satisfied(cur) {
		return true, nil
	}
	if err := op.Preflight(ctx); err != nil {
		return false, dispatch.Refuse(ctx, err)
	}
	return false, nil
}

// finishDHCP renders what the run learned (when it read the node at all), then
// returns err classified: outcome-unknown is exit 3, a gate-closed refusal 4.
func finishDHCP(cmd *cobra.Command, target string, op *idempotent.DHCPEnsure, format kvjson.Format, err error, ran bool) error {
	warnDHCP(cmd, target, op)
	if op.Report.Iface != "" {
		rep := dhcpReportOf(target, op)
		if rep.Outcome == "" {
			rep.Outcome = "refused"
			if ran {
				rep.Outcome = "failed"
			}
		}
		if rerr := kvjson.Render(cmd.OutOrStdout(), format, rep); rerr != nil {
			err = errors.Join(err, rerr)
		}
	}
	if idempotent.IsDHCPUnknown(err) {
		return newOutcomeUnknownError(err)
	}
	return err
}

// warnDHCP prints the standing warnings (a corosync ring on a DHCP interface
// is warned about on EVERY run, a no-op included) and leftovers.
func warnDHCP(cmd *cobra.Command, target string, op *idempotent.DHCPEnsure) {
	for _, w := range op.Report.Warnings {
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s: %s\n", target, boundErrText(w))
	}
	if len(op.Report.Leftovers) > 0 {
		fmt.Fprintf(cmd.ErrOrStderr(), "notice: %s: leftovers from an earlier run: %s\n", target, boundErrText(strings.Join(op.Report.Leftovers, ", ")))
	}
}

// confirmDHCP asks "Proceed? [y/N]" on a terminal, and refuses (exit 4) for
// want of one. Nothing has been written when it refuses.
func confirmDHCP(cmd *cobra.Command, target string, op *idempotent.DHCPEnsure, format kvjson.Format) error {
	out, errOut := cmd.OutOrStdout(), cmd.ErrOrStderr()
	op.Report.Outcome = "plan"
	rep := dhcpReportOf(target, op)
	refuse := func(outcome string, why error) error {
		rep.Outcome = outcome
		rerr := kvjson.Render(out, format, rep)
		return errors.Join(dispatch.Refuse(cmd.Context(), why), rerr)
	}
	if !confirmTerminal() {
		return refuse("refused", errors.New("network dhcp ensure: the plan needs a confirmation and there is no terminal to ask on; nothing was written: re-run with --yes to confirm"))
	}
	if err := kvjson.Render(errOut, format, rep); err != nil {
		return err
	}
	ok, err := confirmAsk(cmd.Context(), confirmInput(), errOut)
	if err != nil {
		if errors.Is(err, roster.ErrPromptInterrupted) {
			return err
		}
		return refuse("declined", fmt.Errorf("network dhcp ensure: no answer (%w); nothing was written", err))
	}
	if !ok {
		return refuse("declined", errors.New("network dhcp ensure: not confirmed; nothing was written"))
	}
	return nil
}
