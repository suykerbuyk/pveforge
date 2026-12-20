package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/suykerbuyk/pveforge/internal/dispatch"
	"github.com/suykerbuyk/pveforge/internal/roster"
)

// The per-roster passphrase source, through the whole CLI (runRoot): the
// cmd layer is its own site (instrument #12), so every verb that resolves a
// passphrase is driven to its resolution with a REAL helper script.

const cmdCanary = "S3CR3T-cmd-91c2e47b"

func cmdHelper(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "helper.sh")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

// noLegacy clears the legacy variable (an empty value is "unset") and any
// helper the operator's own shell exported.
func noLegacy(t *testing.T) {
	t.Helper()
	t.Setenv(roster.PassphraseEnvVar, "")
	t.Setenv(roster.PassphraseCommandEnvVar, "")
}

func readMarkerLines(t *testing.T, p string) []string {
	t.Helper()
	b, err := os.ReadFile(p)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(string(b), "\n"), "\n")
}

type wiringRow struct {
	site string
	args func(rp string) []string
}

func wiringRows() []wiringRow {
	return []wiringRow{
		{"resolveRoutedClient (vm get)", func(rp string) []string { return []string{"vm", "get", "--roster", rp, "keyed", "100"} }},
		{"openRootAccess (access keys)", func(rp string) []string { return []string{"access", "keys", "--roster", rp, "keyed"} }},
		{"roster rekey (old)", func(rp string) []string { return []string{"roster", "rekey", "--roster", rp} }},
		{"roster import-token", func(rp string) []string {
			return append([]string{"roster", "import-token", "ins-pinned", "--roster", rp}, importArgs...)
		}},
		{"roster pin-tls", func(rp string) []string { return []string{"roster", "pin-tls", "keyed", "--roster", rp} }},
		{"bootstrap", func(rp string) []string {
			return []string{"bootstrap", "keyed", "--roster", rp, "--grant", "/:PVEVMAdmin::1"}
		}},
	}
}

// AC-13 + AC-14: at every site the helper is called exactly once with the
// roster's canonical path, and a failing helper leaves the verb's exit
// status EXACTLY what no source gives it (differential), with the roster
// bytes unchanged. M16 (one site unwired) and M21 turn a row red.
func TestPassphraseCommand_EverySiteIsWiredAndKeepsItsStatus(t *testing.T) {
	for _, row := range wiringRows() {
		t.Run(row.site, func(t *testing.T) {
			rp := earlyRoster(t)
			canon, err := roster.CanonicalPath(rp)
			if err != nil {
				t.Fatal(err)
			}
			before, _ := os.ReadFile(rp)
			importStdinIsTerminal = func() bool { return false }

			// The verb's status with NO source (stdin is not a terminal).
			noLegacy(t)
			wantCode, _, _ := runRootArgs(row.args(rp)...)

			marker := filepath.Join(t.TempDir(), "calls")
			h := cmdHelper(t, fmt.Sprintf(`echo "$1" >> %s; echo %s >&2; echo %s; exit 3`, marker, cmdCanary, cmdCanary))
			t.Setenv(roster.PassphraseCommandEnvVar, h)
			var gateOpen []bool // the write gate's state each time a helper is about to run
			t.Cleanup(roster.SetPassphraseCommandObserverForTests(func(ctx context.Context) {
				gateOpen = append(gateOpen, dispatch.Opened(ctx))
			}))
			code, stdout, stderr := runRootArgs(row.args(rp)...)
			if len(gateOpen) != 1 || gateOpen[0] {
				t.Errorf("write gate open at helper resolution = %v, want one observation, closed (M21: dispatch.Open before the passphrase)", gateOpen)
			}
			if got := readMarkerLines(t, marker); !slices.Equal(got, []string{canon}) {
				t.Fatalf("helper calls %q, want exactly one with %q (exit %d, stderr %q)", got, canon, code, stderr)
			}
			if code != wantCode || code == 0 {
				t.Errorf("helper failure exit %d, no-source exit %d: the status must be unchanged and nonzero", code, wantCode)
			}
			if strings.Contains(stdout+stderr, cmdCanary) {
				t.Errorf("helper output reached the CLI's output: %q %q", stdout, stderr)
			}
			if after, _ := os.ReadFile(rp); string(after) != string(before) {
				t.Error("the roster changed")
			}
		})
	}
}

// AC-1 through the CLI: the helper's answer is what opens the roster, for
// two rosters sealed under different passphrases, with the legacy variable
// unset; a helper that fails on the third refuses it.
func TestPassphraseCommand_TwoRostersTwoPassphrasesThroughTheCLI(t *testing.T) {
	noLegacy(t)
	t.Cleanup(roster.SetScryptWorkFactorForTests(10))
	mk := func(pass string) string {
		rp := filepath.Join(t.TempDir(), "roster.toml")
		os.WriteFile(rp, nil, 0o600)
		if err := roster.AppendTarget(rp, roster.Target{ID: "t", Host: "h", Node: "n", InsecureTLS: true}); err != nil {
			t.Fatal(err)
		}
		if err := roster.WriteTokenAuth(rp, "t", roster.TokenWrite{TokenID: "root@pam!x", SecretPlaintext: []byte("s")}, roster.NewPassphrase(pass)); err != nil {
			t.Fatal(err)
		}
		return rp
	}
	a, b := mk("pass-A"), mk("pass-B")
	ca, _ := roster.CanonicalPath(a)
	cb, _ := roster.CanonicalPath(b)
	h := cmdHelper(t, fmt.Sprintf(`case "$1" in %s) echo pass-A;; %s) echo pass-B;; *) exit 3;; esac`, ca, cb))
	t.Setenv(roster.PassphraseCommandEnvVar, h)
	// roster rekey's old-passphrase check: a CORRECT helper answer proceeds to
	// the new-passphrase prompt (not a terminal), a wrong one is refused as a
	// wrong passphrase. Both mean the helper's value was used.
	for _, rp := range []string{a, b} {
		_, _, stderr := runRootArgs("roster", "rekey", "--roster", rp)
		if strings.Contains(stderr, "wrong roster passphrase") || !strings.Contains(stderr, "terminal") {
			t.Errorf("%s: stderr %q: want the run to reach the new-passphrase prompt, i.e. the right passphrase", rp, stderr)
		}
	}
	// Swapping the answers must be refused as wrong: the helper decides per roster.
	h2 := cmdHelper(t, `echo pass-B`)
	t.Setenv(roster.PassphraseCommandEnvVar, h2)
	if _, _, stderr := runRootArgs("roster", "rekey", "--roster", a); !strings.Contains(stderr, "wrong roster passphrase") {
		t.Errorf("stderr %q: want a wrong-passphrase refusal for roster A under B's passphrase", stderr)
	}
}

// AC-6 (M7): through the real exec handoff the child has neither source
// variable NAME, still has the authorization header, and never the resolved
// passphrase; for helper-only and legacy-only, and with both set.
func TestExec_PassphraseCommandNameIsStripped(t *testing.T) {
	for _, mode := range []string{"helper-only", "legacy-only", "both"} {
		t.Run(mode, func(t *testing.T) {
			f := newExecFixture(t)
			marker := filepath.Join(t.TempDir(), "calls")
			h := cmdHelper(t, fmt.Sprintf(`echo "$1" >> %s; echo %s`, marker, execPassphrase))
			var extra []string
			switch mode {
			case "helper-only":
				extra = []string{roster.PassphraseEnvVar + "=", roster.PassphraseCommandEnvVar + "=" + h}
			case "legacy-only":
				extra = []string{roster.PassphraseEnvVar + "=" + execPassphrase, roster.PassphraseCommandEnvVar + "="}
			case "both":
				extra = []string{roster.PassphraseEnvVar + "=" + execPassphrase, roster.PassphraseCommandEnvVar + "=" + h}
			}
			r := f.runExec(t, "/nonexistent", extra, f.probeArgs("qa-exp", "exit:0")...)
			if r.record == nil {
				t.Fatalf("the command never ran: exit %d, stderr %q", r.state.ExitCode(), r.stderr)
			}
			seenAuth := false
			for _, kv := range r.record.Env {
				k, v, _ := strings.Cut(kv, "=")
				if k == roster.PassphraseEnvVar || k == roster.PassphraseCommandEnvVar {
					t.Errorf("the child inherited %s", k)
				}
				if k == authorizationEnvVar {
					seenAuth = true
				} else if strings.Contains(v, execPassphrase) {
					t.Errorf("the resolved passphrase is in the child's %s", k)
				}
			}
			if !seenAuth {
				t.Error("the child has no " + authorizationEnvVar + ": an empty environment makes 'absent' trivially true")
			}
			calls := readMarkerLines(t, marker)
			wantCalls := 0
			if mode == "helper-only" {
				wantCalls = 1
			}
			if len(calls) != wantCalls {
				t.Errorf("helper ran %d times, want %d (%s)", len(calls), wantCalls, mode)
			}
		})
	}
}

// execStrippedEnv is the list the helper's environment also excludes, and it
// holds the PAM password name this package owns.
func TestExecStrippedEnv_IsTheSharedList(t *testing.T) {
	if !slices.Contains(execStrippedEnv, pvePasswordEnvVar) || !slices.Contains(execStrippedEnv, roster.PassphraseCommandEnvVar) || !slices.Contains(execStrippedEnv, roster.PassphraseEnvVar) {
		t.Errorf("execStrippedEnv = %v", execStrippedEnv)
	}
	if pvePasswordEnvVar != "PVEFORGE_PVE_PASSWORD" || !slices.Equal(execStrippedEnv, roster.NeverInheritedEnv) {
		t.Errorf("execStrippedEnv must be roster.NeverInheritedEnv (%v)", roster.NeverInheritedEnv)
	}
}

// The schema row (F4) and the strip list agree.
func TestSchemaEnvRow_PassphraseCommand(t *testing.T) {
	for _, e := range envTable() {
		if e.Name == roster.PassphraseCommandEnvVar {
			if e.Secret || e.ExecChild != "removed" || e.Direction != "in" {
				t.Errorf("row = %+v, want Secret false, ExecChild removed", e)
			}
			return
		}
	}
	t.Error("no env row for " + roster.PassphraseCommandEnvVar)
	_ = context.Background
}

// AC-9 (M13): `access keys --also-roster` reads only the other roster's
// public keys, so the helper is called ONCE, for the primary roster, and
// never for the other. The command succeeds with the helper as its ONLY
// source (the legacy variable is cleared after the fixture sets it).
func TestAccessKeys_AlsoRosterNeverAsksTheHelperForTheOtherRoster(t *testing.T) {
	path, _, _ := accessSetupExec(t, nil, func(cmd string) (string, string, int) { return "# empty\n", "", 0 })
	colleague := filepath.Join(t.TempDir(), "colleague.toml")
	if err := os.WriteFile(colleague, []byte(sshTargetBlock(t, "qa-pve-02", genKey(t, "pveforge@qa-pve-02"))), 0o600); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(t.TempDir(), "calls")
	h := cmdHelper(t, fmt.Sprintf(`echo "$1" >> %s; echo %s`, marker, rosterPassphrase))
	t.Setenv(roster.PassphraseEnvVar, "")
	t.Setenv(roster.PassphraseCommandEnvVar, h)
	code, _, stderr := runRootArgs("access", "keys", "--roster", path, "qa-pve-01", "--also-roster", colleague)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	canon, _ := roster.CanonicalPath(path)
	if got := readMarkerLines(t, marker); !slices.Equal(got, []string{canon}) {
		t.Errorf("helper calls %q, want exactly [%q]: never the --also-roster path", got, canon)
	}
}

// AC-7 (M14): rekey asks the helper ONCE, for the OLD passphrase; the new
// one is terminal-only, so with stdin not a terminal the run ends there.
func TestRekey_HelperIsAskedOnceAndNeverForTheNewPassphrase(t *testing.T) {
	noLegacy(t)
	rp := earlyRoster(t)
	canon, _ := roster.CanonicalPath(rp)
	marker := filepath.Join(t.TempDir(), "calls")
	t.Setenv(roster.PassphraseCommandEnvVar, cmdHelper(t, fmt.Sprintf(`echo "$1" >> %s; echo %s`, marker, rosterPassphrase)))
	before, _ := os.ReadFile(rp)
	code, _, stderr := runRootArgs("roster", "rekey", "--roster", rp)
	if code == 0 || !strings.Contains(stderr, "terminal") || strings.Contains(stderr, "wrong roster passphrase") {
		t.Errorf("exit %d, stderr %q: want the new-passphrase terminal refusal after the old one was accepted", code, stderr)
	}
	if got := readMarkerLines(t, marker); !slices.Equal(got, []string{canon}) {
		t.Errorf("helper calls %q, want exactly one, for the roster: it is never asked for the new passphrase", got)
	}
	if after, _ := os.ReadFile(rp); string(after) != string(before) {
		t.Error("the roster changed")
	}
}

// AC-14 for `exec` (its fixture is a real subprocess, so it sits beside the
// matrix): a failing helper leaves exec's status exactly what a missing
// passphrase gives it (4, refused before the handover), the helper ran once
// with the roster's path, the command never started, and nothing it printed
// reached pveforge's output.
func TestExec_HelperFailureKeepsTheMissingPassphraseStatus(t *testing.T) {
	f := newExecFixture(t)
	none := f.runExec(t, "/nonexistent", []string{roster.PassphraseEnvVar + "=", roster.PassphraseCommandEnvVar + "="}, f.probeArgs("qa-exp", "exit:0")...)
	if none.state.ExitCode() != 4 || none.record != nil {
		t.Fatalf("no source: exit %d, command ran %v; want 4 and no run", none.state.ExitCode(), none.record != nil)
	}
	marker := filepath.Join(t.TempDir(), "calls")
	h := cmdHelper(t, fmt.Sprintf(`echo "$1" >> %s; echo %s >&2; echo %s; exit 3`, marker, cmdCanary, cmdCanary))
	r := f.runExec(t, "/nonexistent", []string{roster.PassphraseEnvVar + "=", roster.PassphraseCommandEnvVar + "=" + h}, f.probeArgs("qa-exp", "exit:0")...)
	canon, _ := roster.CanonicalPath(f.roster)
	if got := readMarkerLines(t, marker); !slices.Equal(got, []string{canon}) {
		t.Errorf("helper calls %q, want exactly one with %q", got, canon)
	}
	if r.state.ExitCode() != none.state.ExitCode() || r.record != nil {
		t.Errorf("helper failure: exit %d, command ran %v; want exit %d and no run", r.state.ExitCode(), r.record != nil, none.state.ExitCode())
	}
	if strings.Contains(r.stdout+r.stderr, cmdCanary) {
		t.Errorf("helper output reached pveforge's output: %q %q", r.stdout, r.stderr)
	}
}
