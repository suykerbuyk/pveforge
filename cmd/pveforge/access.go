package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/spf13/cobra"

	"github.com/suykerbuyk/pveforge/internal/bootstrap"
	"github.com/suykerbuyk/pveforge/internal/dispatch"
	"github.com/suykerbuyk/pveforge/internal/idempotent"
	"github.com/suykerbuyk/pveforge/internal/kvjson"
	"github.com/suykerbuyk/pveforge/internal/lock"
	"github.com/suykerbuyk/pveforge/internal/pve"
	"github.com/suykerbuyk/pveforge/internal/roster"
	"github.com/suykerbuyk/pveforge/internal/sshexec"
)

// `pveforge user ensure`, `group ensure` and `acl grant` (task
// pveforge-pveum-user-group-acl-ops, 6a): principals and ACLs, written as
// root over SSH with pveum so the roster's token never needs User.Modify or
// Permissions.Modify. See bootstrap.RootAccess for the transport. And
// `access inventory` (task pveforge-pveum-inventory-read, 6b): the same
// lists, read as root, joined with the node's accounts.

// newAccessTransport is the SSH transport the access commands dial root
// with; a test replaces it.
var newAccessTransport = bootstrap.NewSSHTransport

// accessSSHPort is the port root is dialed on, as RoutedClient's standing
// SSH vector uses: the roster has no per-target SSH port.
const accessSSHPort = "22"

// escalatingList names bootstrap.EscalatingPrivileges for help text, so the
// text can never drift from the list the checks use.
var escalatingList = strings.Join(bootstrap.EscalatingPrivileges, ", ")

const hostKeyFingerprintAccessUsage = "the target's SSH host key fingerprint as you verified it, SHA256:<base64> exactly as ssh-keygen -l -E sha256 prints it: for a target holding no pin, the --no-ssh-key password connection must present that key, checked before the password is sent, instead of trusting the host key on first use; for a target holding a pin it must equal that pin, or nothing is dialed. It must be the fingerprint of the key type pveforge's SSH client negotiates: ECDSA when the host serves one (PVE does by default), so pinning the host's ED25519 key is refused there (fail-closed); ssh-keyscan and ssh-keygen -lf list every type the host serves."

const noSSHKeyAccessUsage = "connect as root with the PVE password (" + pvePasswordEnvVar + ", else a prompt) for this run only, as bootstrap --no-ssh-key does; the connection is checked against the target's stored host key pin, else --host-key-fingerprint, else the host key is trusted on first use; required for a target that holds no SSH key"

// openRootAccess loads targetID and returns its RootAccess, dialing nothing
// yet, and a func that closes whatever it opened. tokenView gives it the
// roster token's REST view and identity, for the Ensures' reads and the
// self checks; without it the token's secret is never decrypted.
func openRootAccess(cmd *cobra.Command, targetID string, noSSHKey, tokenView bool) (*bootstrap.RootAccess, *roster.Target, func(), error) {
	a, t, _, closeAll, err := openRootAccessAndREST(cmd, targetID, noSSHKey, tokenView)
	return a, t, closeAll, err
}

// openRootAccessForWrite is openRootAccess for a verb that WRITES (user ensure,
// group ensure, acl grant): the refusals openRootAccess makes about what the
// operator asked (a target holding no SSH key without --no-ssh-key, a
// malformed or mismatched --host-key-fingerprint) are exit 4 there, because
// nothing has been dialed and the run's write gate is closed. A read-only verb
// (access keys, access inventory) never uses it: it can never exit 4.
func openRootAccessForWrite(cmd *cobra.Command, targetID string, noSSHKey, tokenView bool) (*bootstrap.RootAccess, *roster.Target, func(), error) {
	a, t, _, closeAll, err := openRootAccessAndRESTRefusing(cmd, targetID, noSSHKey, tokenView, func(err error) error {
		return dispatch.Refuse(cmd.Context(), err)
	})
	return a, t, closeAll, err
}

// openRootAccessAndREST is openRootAccess that also returns the token's
// RoutedClient it built (nil when the target holds no token, or tokenView
// is false), so a command that needs both root and the REST client loads
// the roster and resolves its passphrase once. A target that holds no SSH
// key is refused, unless noSSHKey, before the passphrase is asked for.
func openRootAccessAndREST(cmd *cobra.Command, targetID string, noSSHKey, tokenView bool) (*bootstrap.RootAccess, *roster.Target, *pve.RoutedClient, func(), error) {
	return openRootAccessAndRESTRefusing(cmd, targetID, noSSHKey, tokenView, func(err error) error { return err })
}

// openRootAccessAndRESTRefusing is openRootAccessAndREST with refuse applied
// to the refusals it makes about the operator's own request (no SSH key,
// fingerprint flag, pin mismatch). Failures of the environment (the roster, a
// missing target, a REST client that will not build) are returned as they are.
// A passphrase that cannot be obtained, and one that does not open the
// roster's secrets, are marked by refuseIfWrite instead, not by refuse: they
// are not about the operator's request, they are about the verb's tier (a
// write verb exits 4, a read verb 1), and the tier is the running command's.
func openRootAccessAndRESTRefusing(cmd *cobra.Command, targetID string, noSSHKey, tokenView bool, refuse func(error) error) (*bootstrap.RootAccess, *roster.Target, *pve.RoutedClient, func(), error) {
	rosterPath, err := resolveRosterPathFromFlagOrEnv(cmd)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	r, err := roster.Load(rosterPath)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("load roster %s: %w", rosterPath, err)
	}
	t := r.Find(targetID)
	if t == nil {
		return nil, nil, nil, nil, fmt.Errorf("target %q not found in roster %s", targetID, rosterPath)
	}
	if !noSSHKey && t.SSH == nil {
		return nil, nil, nil, nil, refuse(fmt.Errorf("target %q holds no SSH key: pass --no-ssh-key to connect as root with the PVE password for this run", targetID))
	}
	// The pin every connection is checked against, settled before the
	// passphrase is asked for and before anything is dialed. A target that
	// holds a pinned host key is pinned to it for every connection, the
	// password ones (--no-ssh-key) included: the flag may repeat that pin,
	// never replace it. Only a target that holds none takes the flag's pin,
	// or else trusts the host key on first use.
	pin, err := cmd.Flags().GetString("host-key-fingerprint")
	if err != nil {
		return nil, nil, nil, nil, err
	}
	// Given means checked, an empty value included: "" would otherwise read
	// as no pin, trusting the host key on first use.
	if cmd.Flags().Changed("host-key-fingerprint") {
		if err := sshexec.CheckFingerprint(pin); err != nil {
			return nil, nil, nil, nil, refuse(fmt.Errorf("--host-key-fingerprint: %w", err))
		}
	}
	if t.SSH != nil && t.SSH.HostKeyFingerprint != "" {
		if pin != "" && pin != t.SSH.HostKeyFingerprint {
			return nil, nil, nil, nil, refuse(fmt.Errorf("--host-key-fingerprint %s is not the host key target %q is pinned to (%s); nothing was dialed", pin, targetID, t.SSH.HostKeyFingerprint))
		}
		pin = t.SSH.HostKeyFingerprint
	}
	pass, err := roster.ResolvePassphraseContext(cmd.Context(), rosterPath)
	if err != nil {
		return nil, nil, nil, nil, refuseIfWrite(cmd, err)
	}
	opts := bootstrap.AccessOptions{Addr: net.JoinHostPort(t.Host, accessSSHPort)}
	closeREST := func() {}
	var rest *pve.RoutedClient
	if tokenView && t.Token != nil {
		rc, err := withRosterHint(pve.NewRoutedClient(t, pass))(rosterPath)
		if err != nil {
			if errors.Is(err, roster.ErrWrongPassphrase) {
				err = refuseIfWrite(cmd, err)
			}
			return nil, nil, nil, nil, err
		}
		rest, opts.REST, opts.OwnToken, closeREST = rc, rc, t.Token.ID, func() { _ = rc.Close() }
	}
	if noSSHKey {
		opts.Password, opts.HostKeyFingerprint = resolvePVEPassword, pin
	} else {
		key, err := roster.DecryptString(t.SSH.PrivateKeyEnc, pass)
		if err != nil {
			closeREST()
			err = fmt.Errorf("decrypt ssh key for %q: %w", targetID, err)
			if errors.Is(err, roster.ErrWrongPassphrase) {
				err = refuseIfWrite(cmd, fmt.Errorf("%w; check the roster passphrase source", err))
			}
			return nil, nil, nil, nil, err
		}
		opts.SSHUser, opts.PrivateKeyPEM, opts.HostKeyFingerprint = t.SSH.User, key, t.SSH.HostKeyFingerprint
	}
	a := bootstrap.NewRootAccess(opts, newAccessTransport())
	return a, t, rest, func() { _ = a.Close(); closeREST() }, nil
}

// refuseBeforeWrite marks err as a refusal made before anything was sent: exit
// 4 while the run's write gate is still closed (dispatch.Refuse). The access
// verbs call it for what they reject about the operator's request, at a point
// in the verb that precedes every pveum write; it cannot claim 4 after a write,
// because Refuse returns the plain error once a write funnel has opened the gate.
func refuseBeforeWrite(cmd *cobra.Command, err error) error {
	return dispatch.Refuse(cmd.Context(), err)
}

// optionalText returns a flag's value when it was given, refusing a value
// that could not be printed on one line.
func optionalText(cmd *cobra.Command, name string) (*string, error) {
	if !cmd.Flags().Changed(name) {
		return nil, nil
	}
	v, err := cmd.Flags().GetString(name)
	if err != nil {
		return nil, err
	}
	if kvjson.LineUnsafe(v) {
		return nil, fmt.Errorf("--%s must not hold a control character or line break, or begin or end with whitespace", name)
	}
	return &v, nil
}

// ensureVerb is the word a Result earns: created, updated or unchanged.
func ensureVerb(res idempotent.Result) string {
	switch {
	case !res.Changed:
		return "unchanged"
	case res.Before == "absent":
		return "created"
	}
	return "updated"
}

func newUserCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "user", Short: "Ensure PVE users (written as root over SSH)"}
	cmd.AddCommand(newUserEnsureCmd())
	return cmd
}

func newUserEnsureCmd() *cobra.Command {
	var enable, disable, noSSHKey, allowEscalating bool
	var groups []string
	cmd := &cobra.Command{
		Use:   "ensure <target-id> <userid>",
		Short: "Create a PVE user, or bring it to the state asked for",
		Long: `Create a PVE user, or bring it to the state asked for. Idempotent: a user
already as asked is left alone, and root is never connected to.

The write runs as root over SSH with pveum, never with the roster's API token,
which must never hold User.Modify. The read that decides whether to write uses
the token, and root's pveum when the token may not read users.

--enable and --disable set the user's state; with neither, a new user is
enabled and an existing one keeps its state. --comment and --email are set
when given. --group adds the user to a group (repeatable); membership is only
ever added, never removed. A @pve user is created with no password: it cannot
log in until one is set with pveum passwd. A @pam user also needs an account on
the node, which PVE does not create.

Joining a group grants the group's ACLs, so --group is guarded like acl grant:
  - the user that owns the roster's own token may join no group (always; there
    is no override);
  - no user may join a group that holds, on any path, a role conferring
    an escalating privilege (` + escalatingList + `), unless
    --allow-escalating-role is given (read as root before the write).
Allowed, each escalating holding of each group joined is warned about.

These checks hold only for the groups, ACLs and roles as read just before the
write. A group granted an escalating role, or a role widened (pveum role
modify), after the join is not caught: the user then holds it unwarned.
Nothing serialises user ensure against acl grant, or either against changes
made outside pveforge.

Disabling the user that owns the roster's own token is refused: it would lock
pveforge out of the target.

If the change is made but its result cannot be re-read afterwards, or is
re-read without every requested value, a one-line warning is printed on
stderr; stdout is unchanged and the exit status is still 0.

Exit status: 0 when done; 4 when the run is refused before anything was sent to
the target (an invalid value, a refusal above, a group refused for the escalating role it holds, the roster token's own user, a lock-wait timeout, a
--host-key-fingerprint that is malformed or is not the target's pin, a target
holding no SSH key without --no-ssh-key): nothing on the PVE host and nothing
in the roster file was changed; 3 when the pveum write was sent and ran out of
time, so its outcome is unknown (re-running is safe); 1 for every other
failure, a failed read included, and for anything that goes wrong after the
write was sent.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			targetID, userID := args[0], args[1]
			if err := pve.CheckUserID(userID); err != nil {
				return refuseBeforeWrite(cmd, err)
			}
			if enable && disable {
				return refuseBeforeWrite(cmd, errors.New("--enable and --disable are mutually exclusive"))
			}
			comment, err := optionalText(cmd, "comment")
			if err != nil {
				return refuseBeforeWrite(cmd, err)
			}
			email, err := optionalText(cmd, "email")
			if err != nil {
				return refuseBeforeWrite(cmd, err)
			}
			for _, g := range groups {
				if err := pve.CheckGroupID(g); err != nil {
					return refuseBeforeWrite(cmd, fmt.Errorf("--group: %w", err))
				}
			}
			var want *bool
			if enable || disable {
				want = &enable
			}
			rosterPath, err := resolveRosterPathFromFlagOrEnv(cmd)
			if err != nil {
				return err
			}
			access, t, closeAll, err := openRootAccessForWrite(cmd, targetID, noSSHKey, true)
			if err != nil {
				return err
			}
			defer closeAll()
			if t.Token != nil {
				if own, _, _ := strings.Cut(t.Token.ID, "!"); strings.EqualFold(own, userID) {
					if disable {
						return refuseBeforeWrite(cmd, fmt.Errorf("refusing to disable %s: it owns the roster's own token %s, so pveforge would lock itself out of %s", userID, t.Token.ID, targetID))
					}
					if len(groups) > 0 {
						return refuseBeforeWrite(cmd, fmt.Errorf("refusing --group for %s: it owns the roster's own token %s, and joining a group grants it that group's ACLs", userID, t.Token.ID))
					}
				}
			}
			var joins []bootstrap.EscalatingJoin
			op := &idempotent.UserEnsure{Client: access, UserID: userID, Enable: want, Comment: comment, Email: email, Groups: groups,
				BeforeJoin: func(ctx context.Context, add []string) error {
					var err error
					joins, err = access.CheckGroupJoin(ctx, userID, add, allowEscalating)
					return err
				}}
			// The password, when keyless, is asked for before the user's
			// lock is taken; the dial stays lazy, so a run with nothing to
			// change still never connects as root.
			if err := access.ResolveCredentials(cmd.Context()); err != nil {
				return err
			}
			key := lock.ObjectKey{TargetID: targetID, Kind: "user", ID: userID}
			res, err := idempotent.Run(cmd.Context(), rosterPath, key, op, false)
			if err != nil {
				return err
			}
			verb := ensureVerb(res)
			fmt.Fprintf(cmd.OutOrStdout(), "%s: user %s %s\n", targetID, userID, verb)
			warnNotReread(cmd.ErrOrStderr(), targetID, "user", userID, res.AfterErr)
			warnPostCheck(cmd.ErrOrStderr(), targetID, "user", userID, res.Changed, "it does not read back as requested", res.PostApplyErr)
			if verb == "created" && strings.HasSuffix(userID, "@pve") {
				fmt.Fprintf(cmd.ErrOrStderr(), "notice: %s: user %s has no password: it cannot log in until one is set with pveum passwd\n", targetID, userID)
			}
			if res.Changed && disable {
				fmt.Fprintf(cmd.ErrOrStderr(), "notice: %s: user %s is disabled: it cannot log in, and its API tokens stop working\n", targetID, userID)
			}
			for _, j := range joins {
				fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s: user %s joined group %s, which holds %s on %s conferring %s: the user can widen its own or anyone's access\n",
					targetID, userID, j.Group, j.Entry.Role, j.Entry.Path, strings.Join(j.Privs, ","))
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&enable, "enable", false, "enable the user")
	cmd.Flags().BoolVar(&disable, "disable", false, "disable the user: it can no longer log in or use its API tokens")
	cmd.Flags().String("comment", "", "set the user's comment")
	cmd.Flags().String("email", "", "set the user's email")
	cmd.Flags().StringArrayVar(&groups, "group", nil, "add the user to this group (repeatable; membership is only added)")
	cmd.Flags().BoolVar(&allowEscalating, "allow-escalating-role", false, "allow joining a group that holds a role conferring an escalating privilege: "+escalatingList)
	cmd.Flags().BoolVar(&noSSHKey, "no-ssh-key", false, noSSHKeyAccessUsage)
	cmd.Flags().String("host-key-fingerprint", "", hostKeyFingerprintAccessUsage)
	addRosterFlag(cmd)
	addLockWaitFlag(cmd)
	markMutating(cmd)
	return cmd
}

func newGroupCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "group", Short: "Ensure PVE groups (written as root over SSH)"}
	cmd.AddCommand(newGroupEnsureCmd())
	return cmd
}

func newGroupEnsureCmd() *cobra.Command {
	var noSSHKey bool
	cmd := &cobra.Command{
		Use:   "ensure <target-id> <groupid>",
		Short: "Create a PVE group, or set its comment",
		Long: `Create a PVE group, or set its comment when --comment is given. Idempotent:
a group already as asked is left alone, and root is never connected to. The
write runs as root over SSH with pveum, as for user ensure. A group's members
are set on its users (user ensure --group).

If the change is made but its result cannot be re-read afterwards, or is
re-read without every requested value, a one-line warning is printed on
stderr; stdout is unchanged and the exit status is still 0.

Exit status: 0 when done; 4 when the run is refused before anything was sent to
the target (an invalid value, a refusal above, a lock-wait timeout, a
--host-key-fingerprint that is malformed or is not the target's pin, a target
holding no SSH key without --no-ssh-key): nothing on the PVE host and nothing
in the roster file was changed; 3 when the pveum write was sent and ran out of
time, so its outcome is unknown (re-running is safe); 1 for every other
failure, a failed read included, and for anything that goes wrong after the
write was sent.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			targetID, groupID := args[0], args[1]
			if err := pve.CheckGroupID(groupID); err != nil {
				return refuseBeforeWrite(cmd, err)
			}
			comment, err := optionalText(cmd, "comment")
			if err != nil {
				return refuseBeforeWrite(cmd, err)
			}
			rosterPath, err := resolveRosterPathFromFlagOrEnv(cmd)
			if err != nil {
				return err
			}
			access, _, closeAll, err := openRootAccessForWrite(cmd, targetID, noSSHKey, true)
			if err != nil {
				return err
			}
			defer closeAll()
			op := &idempotent.GroupEnsure{Client: access, GroupID: groupID, Comment: comment}
			// As for user ensure: the password before the lock, the dial lazy.
			if err := access.ResolveCredentials(cmd.Context()); err != nil {
				return err
			}
			key := lock.ObjectKey{TargetID: targetID, Kind: "group", ID: groupID}
			res, err := idempotent.Run(cmd.Context(), rosterPath, key, op, false)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%s: group %s %s\n", targetID, groupID, ensureVerb(res))
			warnNotReread(cmd.ErrOrStderr(), targetID, "group", groupID, res.AfterErr)
			warnPostCheck(cmd.ErrOrStderr(), targetID, "group", groupID, res.Changed, "it does not read back as requested", res.PostApplyErr)
			return nil
		},
	}
	cmd.Flags().String("comment", "", "set the group's comment")
	cmd.Flags().BoolVar(&noSSHKey, "no-ssh-key", false, noSSHKeyAccessUsage)
	cmd.Flags().String("host-key-fingerprint", "", hostKeyFingerprintAccessUsage)
	addRosterFlag(cmd)
	addLockWaitFlag(cmd)
	markMutating(cmd)
	return cmd
}

func newACLCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "acl", Short: "Grant PVE ACL entries (written as root over SSH)"}
	cmd.AddCommand(newACLGrantCmd())
	cmd.AddCommand(newACLEnableVMDestroyCmd())
	return cmd
}

func newACLGrantCmd() *cobra.Command {
	var user, group, token string
	var grants []string
	var allowEscalating, noSSHKey bool
	cmd := &cobra.Command{
		Use:   "grant <target-id> (--user <userid> | --group <groupid> | --token <tokenid>) --grant PATH:ROLE[:PRIVS[:PROPAGATE]]...",
		Short: "Grant a role on a path to a user, group or token",
		Long: `Grant a role on a path to a user, group or token, as root over SSH with pveum
acl modify. The roster's API token never holds Permissions.Modify.

--grant PATH:ROLE[:PRIVS[:PROPAGATE]] is repeatable, as for bootstrap:
PROPAGATE is 0 unless given as 1, and PRIVS, when given, must be exactly the
role's privileges on PVE.

Refused before anything is granted:
  - a grant to the roster's own token, to the user that owns it, or to a
    group that user is in (always; there is no override);
  - a role conferring an escalating privilege (` + escalatingList + `),
    unless --allow-escalating-role is given;
  - an unknown role, a role with no privileges, or PRIVS that differ from
    the role's.

The ACL list is read back afterwards as root, and each grant's exact entry
(path, role, principal, propagate) must be in it. PVE merges a repeated
grant, so repeating one changes nothing there. A grant cannot be undone by
pveforge: revoke it with pveum acl delete.

The checks hold only for the roles, groups and users as read just before the
grant. A grant to a group reaches every member, including one who joins
later; a role widened (pveum role modify) after the grant widens it. Nothing
serialises acl grant against user ensure, or either against changes made
outside pveforge.

Exit status: 0 when done; 4 when the run is refused before anything was sent to
the target (an invalid value, a refusal above, every role, group and principal refusal above, a lock-wait timeout, a
--host-key-fingerprint that is malformed or is not the target's pin, a target
holding no SSH key without --no-ssh-key): nothing on the PVE host and nothing
in the roster file was changed; 3 when the pveum write was sent and ran out of
time, so its outcome is unknown (re-running is safe); 1 for every other
failure, a failed read included, and for anything that goes wrong after the
write was sent.

A grant whose read-back does not hold its entry, or that fails after the first
pveum acl modify was sent, is exit 1, never 4: something may already be granted.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var principals []bootstrap.Principal
			for kind, id := range map[string]string{"user": user, "group": group, "token": token} {
				if id != "" {
					principals = append(principals, bootstrap.Principal{Kind: kind, ID: id})
				}
			}
			if len(principals) != 1 {
				return refuseBeforeWrite(cmd, errors.New("give exactly one of --user, --group or --token"))
			}
			if len(grants) == 0 {
				return refuseBeforeWrite(cmd, errors.New("acl grant requires at least one --grant PATH:ROLE[:PRIVS[:PROPAGATE]]"))
			}
			parsed, err := bootstrap.ParseGrants(grants)
			if err != nil {
				return refuseBeforeWrite(cmd, err)
			}
			access, _, closeAll, err := openRootAccessForWrite(cmd, args[0], noSSHKey, true)
			if err != nil {
				return err
			}
			defer closeAll()
			out, err := access.GrantACL(cmd.Context(), bootstrap.GrantRequest{Principal: principals[0], Grants: parsed, AllowEscalatingRole: allowEscalating})
			if err != nil {
				return err
			}
			for _, e := range out.Entries {
				propagate := 0
				if e.Propagate {
					propagate = 1
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%s: granted %s on %s to %s %s (propagate %d)\n", args[0], e.Role, e.Path, e.Type, e.UGID, propagate)
			}
			for _, g := range out.Escalating {
				fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s: %s on %s, granted to %s, confers %s: its holder can widen its own or anyone's access\n",
					args[0], g.Grant.Role, g.Grant.Path, principals[0], strings.Join(g.Privs, ","))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&user, "user", "", "grant to this user (<name>@<realm>)")
	cmd.Flags().StringVar(&group, "group", "", "grant to this group")
	cmd.Flags().StringVar(&token, "token", "", "grant to this API token (<name>@<realm>!<tokenname>)")
	cmd.Flags().StringArrayVar(&grants, "grant", nil, "a grant PATH:ROLE[:PRIVS[:PROPAGATE]] (repeatable; PROPAGATE defaults to 0)")
	cmd.Flags().BoolVar(&allowEscalating, "allow-escalating-role", false, "allow a role conferring an escalating privilege: "+escalatingList)
	cmd.Flags().BoolVar(&noSSHKey, "no-ssh-key", false, noSSHKeyAccessUsage)
	cmd.Flags().String("host-key-fingerprint", "", hostKeyFingerprintAccessUsage)
	addRosterFlag(cmd)
	// destructive: a widened grant may be used before it is revoked, and
	// what is done with it cannot be undone; an escalating role hands out
	// root-equivalence.
	markDestructive(cmd)
	return cmd
}

func newAccessCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "access", Short: "Read PVE's users, groups and ACLs (as root over SSH)"}
	cmd.AddCommand(newAccessInventoryCmd())
	cmd.AddCommand(newAccessKeysCmd())
	return cmd
}

// accessKeysResult is access keys' output.
type accessKeysResult struct {
	Target string `json:"target"`
	// RostersChecked are the rosters whose keys count as held: a key held
	// only by a roster not listed here reads as a stray.
	RostersChecked []string `json:"rosters_checked"`
	// Unverifiable names each "<roster>:<target>" whose public_key does not
	// parse: while any is listed, no stray gets a remove_command, since a
	// line may be that target's live key.
	Unverifiable []string            `json:"unverifiable"`
	Strays       int                 `json:"strays"`
	Keys         []bootstrap.KeyLine `json:"keys"`
}

func newAccessKeysCmd() *cobra.Command {
	var noSSHKey bool
	var also []string
	cmd := &cobra.Command{
		Use:   "keys <target-id>",
		Short: "List pveforge's SSH keys in root's authorized_keys, and which roster holds each (read-only)",
		Long: `List every key in root's authorized_keys on a target whose comment begins
pveforge@, read as root over SSH, and say which roster target holds each: a
target whose [targets.ssh] public_key is exactly that line. Nothing is
written, and nothing is removed.

On PVE, root's authorized_keys is /etc/pve/priv/authorized_keys, shared by
every node of the cluster: the list is the cluster's, whichever node is read.

A key no roster checked holds is a "stray", listed with remove_command: the
exact command that removes that one line when run as root on the node. It
removes the line only if it appears exactly once, writes nothing if the
file changes while it runs, and writes the new file beside the resolved
target (on PVE in /etc/pve/priv) and renames it onto it, so the symlink
~/.ssh/authorized_keys is never replaced and the cluster's file never
unshared. A stray whose line holds a carriage return (a CRLF file) gets no
command (remove_command_withheld says why): remove it by hand. A stray is
typically left by a first bootstrap that failed after installing its key,
on a pveforge older than the one that removes its own key again. pveforge
never removes a stray itself.

A key is held when a target's public_key is the same key, whatever options
(from="...", no-pty) or comment the line in the file carries. A target whose
public_key does not parse is listed in unverifiable, and while any is, no
stray gets a remove_command (remove_command_withheld says why): its live key
could otherwise read as a stray. Only root's authorized_keys is read.

The rosters checked are --roster (the one the target is read from) and each
--also-roster. A key that another roster uses, one not checked (a
colleague's, one on another machine, a test roster), ALSO reads as a stray:
check every roster that can reach this cluster before removing anything.
Lines without a pveforge@ comment are never listed.`,
		Args: cobra.ExactArgs(1),
	}
	resolveFormat := addOutputFlag(cmd)
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		format, err := resolveFormat()
		if err != nil {
			return err
		}
		rosterPath, err := resolveRosterPathFromFlagOrEnv(cmd)
		if err != nil {
			return err
		}
		var checked []bootstrap.RosterKeys
		for _, p := range append([]string{rosterPath}, also...) {
			r, err := roster.Load(p)
			if err != nil {
				return fmt.Errorf("load roster %s: %w", p, err)
			}
			checked = append(checked, bootstrap.RosterKeysOf(p, r))
		}
		access, _, closeAll, err := openRootAccess(cmd, args[0], noSSHKey, false)
		if err != nil {
			return err
		}
		defer closeAll()
		lines, err := access.AuthorizedKeys(cmd.Context())
		if err != nil {
			return err
		}
		res := accessKeysResult{Target: args[0], Keys: bootstrap.KeyReport(lines, checked), Unverifiable: bootstrap.Unverifiable(checked)}
		for _, rk := range checked {
			res.RostersChecked = append(res.RostersChecked, rk.Path)
		}
		for _, k := range res.Keys {
			if k.Stray {
				res.Strays++
			}
		}
		return kvjson.Render(cmd.OutOrStdout(), format, res)
	}
	cmd.Flags().BoolVar(&noSSHKey, "no-ssh-key", false, noSSHKeyAccessUsage)
	cmd.Flags().String("host-key-fingerprint", "", hostKeyFingerprintAccessUsage)
	cmd.Flags().StringArrayVar(&also, "also-roster", nil, "another roster whose SSH keys count as held (repeatable): every roster that can reach this cluster, so a key one of them uses is not reported as a stray")
	addRosterFlag(cmd)
	markSafe(cmd)
	return cmd
}

// accessInventoryResult is access inventory's output: the target, then the
// inventory's own fields.
type accessInventoryResult struct {
	Target string `json:"target"`
	*bootstrap.AccessInventory
}

func newAccessInventoryCmd() *cobra.Command {
	var noSSHKey bool
	cmd := &cobra.Command{
		Use:   "inventory <target-id>",
		Short: "List every user, group and ACL entry, and each @pam user's account on the node",
		Long: `List every PVE user, group and ACL entry on a target, read as root over SSH
with pveum, never with the roster's API token: a token's view is filtered by
its privileges, and a shorter list would look complete. Nothing is written.

  - users: each user's realm, state, groups, and the ACL entries it holds,
    both those naming it and, marked "via", those of each group it is in.
    A @pam user is looked up on the node (getent passwd): os_account_status
    is "found", with the account, or "absent"; any other realm is "not-pam".
  - groups: each group's members (null when PVE's answer did not list them:
    unknown, not none) and the ACL entries naming it.
  - acls: every ACL entry, API tokens' included; a token appears only here.

Every ACL entry whose role confers an escalating privilege (` + escalatingList + `)
lists those privileges under "escalating". Effective permissions (paths,
propagation and roles combined) are not computed: see pveum user permissions.

A user's groups, and so the entries marked "via", come from the user list's
groups field, which every user must carry, cross-checked against each
group's members both ways: if the two lists disagree, or a field is
missing, the inventory fails rather than show a user holding less than it
does. The node's accounts are looked up with getent passwd, for @pam users
only; an account no PVE user names is not listed. A name getent would read
as a UID (digits, optionally after '+') cannot be looked up by name: it is
"unchecked". The roster's API token is not used or decrypted.

The lists are read one after another with no lock held: a change made while
they are read, by pveforge or anyone else, can show half-applied.`,
		Args: cobra.ExactArgs(1),
	}
	resolveFormat := addOutputFlag(cmd)
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		format, err := resolveFormat()
		if err != nil {
			return err
		}
		access, _, closeAll, err := openRootAccess(cmd, args[0], noSSHKey, false)
		if err != nil {
			return err
		}
		defer closeAll()
		inv, err := access.Inventory(cmd.Context())
		if err != nil {
			return err
		}
		return kvjson.Render(cmd.OutOrStdout(), format, accessInventoryResult{Target: args[0], AccessInventory: inv})
	}
	cmd.Flags().BoolVar(&noSSHKey, "no-ssh-key", false, noSSHKeyAccessUsage)
	cmd.Flags().String("host-key-fingerprint", "", hostKeyFingerprintAccessUsage)
	addRosterFlag(cmd)
	markSafe(cmd)
	return cmd
}
