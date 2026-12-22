package main

import (
	"github.com/spf13/cobra"

	"github.com/suykerbuyk/pveforge/internal/dispatch"
)

// mutationAnnotationKey is the cobra Command.Annotations key pveforge's
// own mutation tier is recorded under (see markSafe/markMutating/
// markDestructive below and schema.go, which reads it back to build
// `pveforge schema`'s output). A plain string key, not a typed constant
// from some shared enum package: cobra's Annotations field is itself
// just map[string]string, matching the convention cobra's own ecosystem
// already uses for this kind of out-of-band per-command metadata (e.g.
// cobra.Command's BashCompOneRequiredFlag annotation key).
const mutationAnnotationKey = "pveforge/mutation"

// The three mutation tiers a runnable command can carry — see
// docs/prd.md §3.5 Layer 3 and the pveforge-cli-self-schema task this
// implements for the full definitions, surfaced by reviewing
// davegallant/pvectl (GPL-3.0, idea only — this project's own tiers and
// their assignment below are independently reasoned from pveforge's
// actual command list, not copied):
//   - mutationSafe: read-only, never changes state (PVE-side or local).
//   - mutationMutating: changes state, but reversibly and routinely — a
//     normal, expected part of operating pveforge (setting a VM field).
//   - mutationDestructive: a point of no return (irreversible) or an
//     unbounded blast radius (pvectl's own example: a command that hands
//     off to arbitrary execution) — not "changes more state than
//     mutating," but state a caller cannot get back once it's gone.
const (
	mutationSafe        = "safe"
	mutationMutating    = "mutating"
	mutationDestructive = "destructive"
)

// markSafe, markMutating, and markDestructive annotate cmd with its
// mutation tier. Shaped to match addRosterFlag/addOutputFlag in
// target.go: a small, named function a command's own constructor calls
// once, rather than every constructor poking cmd.Annotations directly.
func markSafe(cmd *cobra.Command)        { setMutation(cmd, mutationSafe) }
func markMutating(cmd *cobra.Command)    { setMutation(cmd, mutationMutating) }
func markDestructive(cmd *cobra.Command) { setMutation(cmd, mutationDestructive) }

func setMutation(cmd *cobra.Command, level string) {
	if cmd.Annotations == nil {
		cmd.Annotations = map[string]string{}
	}
	cmd.Annotations[mutationAnnotationKey] = level
}

// refuseIfWrite marks err a refusal when the command running is not a safe
// (read-only) one: the roster passphrase could not be obtained, or does not
// open the roster, and that is settled before anything is written, so a write
// verb exits 4. The tier is the one `schema` reports; a command with no tier
// counts as a write verb (the rule commandTree() uses), so a verb that forgets
// its annotation fails closed. dispatch.Refuse marks only while the run's
// write gate is closed, so this can never claim "nothing was written" after a
// write; a nil err stays nil, and a safe verb's error is returned as it is.
// It is the one marking idiom for the passphrase: the two shared constructors
// (resolveRoutedClient, openRootAccessAndRESTRefusing) call it.
func refuseIfWrite(cmd *cobra.Command, err error) error {
	if err == nil || cmd.Annotations[mutationAnnotationKey] == mutationSafe {
		return err
	}
	return dispatch.Refuse(cmd.Context(), err)
}
