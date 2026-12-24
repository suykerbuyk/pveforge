package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/suykerbuyk/pveforge/internal/dispatch"
	"github.com/suykerbuyk/pveforge/internal/roster"
)

// THE EXIT-4 UNIT. On every write verb, failing to obtain the roster
// passphrase (no source, a helper that fails, times out, prints nothing or
// prints a second line) AND a wrong roster passphrase are refused before
// anything is written: exit 4. Every read verb keeps exit 1.
//
// One matrix, generated from the real command tree (commandTree) plus the
// argument table (exit4_rows_test.go), driven through runRoot with a real
// age-sealed roster and the real resolver. Every cell proves it REACHED the
// site it claims, with an observer that is independent of the exit status
// and of the text: a refusal that exits 4 for an unrelated reason, or that
// prints the resolver's words from somewhere else, fails the cell.

type exit4Scenario struct {
	name  string
	setup func(t *testing.T, row exit4Row) (marker string)
	// diag is the EXACT diagnostic text the cell must print.
	diag func(row exit4Row) string
	// helper: the helper runs exactly once (marker has one line).
	helper bool
	// wrong: the failure is a decrypt rejection, not a source failure.
	wrong bool
}

const exit4Timeout = 300 * time.Millisecond

func exit4NoSourceText() string {
	return fmt.Sprintf("no roster passphrase available: set %s or %s, or run interactively", roster.PassphraseEnvVar, roster.PassphraseCommandEnvVar)
}

func exit4Scenarios() []exit4Scenario {
	helperEnv := func(body string) func(t *testing.T, row exit4Row) string {
		return func(t *testing.T, row exit4Row) string {
			noLegacy(t)
			marker := filepath.Join(t.TempDir(), "calls")
			// The marker line comes first, so a helper that then fails or
			// hangs is still counted; the canary must never reach the CLI.
			h := cmdHelper(t, fmt.Sprintf(`echo "$1" >> %s; echo %s >&2; %s`, marker, cmdCanary, body))
			t.Setenv(roster.PassphraseCommandEnvVar, h)
			return marker
		}
	}
	return []exit4Scenario{
		{name: "nosource", setup: func(t *testing.T, _ exit4Row) string { noLegacy(t); return "" },
			diag: func(exit4Row) string { return exit4NoSourceText() }},
		{name: "exit3", helper: true, setup: helperEnv(fmt.Sprintf("echo %s; exit 3", cmdCanary)),
			diag: func(exit4Row) string { return roster.ErrPassphraseCommandFailed.Error() + ": exit status 3" }},
		{name: "timeout", helper: true, setup: func(t *testing.T, row exit4Row) string {
			t.Cleanup(roster.SetPassphraseCommandTimeoutForTests(exit4Timeout))
			return helperEnv("sleep 5")(t, row)
		}, diag: func(exit4Row) string {
			return roster.ErrPassphraseCommandTimedOut.Error() + " after " + exit4Timeout.String()
		}},
		{name: "empty", helper: true, setup: helperEnv("exit 0"),
			diag: func(exit4Row) string { return roster.ErrPassphraseCommandEmpty.Error() }},
		{name: "twolines", helper: true, setup: helperEnv("echo first; echo second"),
			diag: func(exit4Row) string { return roster.ErrPassphraseCommandBadOutput.Error() }},
		{name: "wrong", wrong: true, setup: func(t *testing.T, _ exit4Row) string {
			noLegacy(t)
			t.Setenv(roster.PassphraseEnvVar, "definitely-wrong")
			return ""
		}, diag: func(row exit4Row) string { return "wrong roster passphrase" }},
	}
}

// exit4Cell is everything one run observed.
type exit4Cell struct {
	code            int
	stdout, stderr  string
	gateOpenAfter   bool
	rosterBefore    []byte
	rosterAfter     []byte
	sourceStarts    int      // passphrase resolutions started
	helperGateOpen  []bool   // the gate's state each time a helper was about to run
	decrypts        []string // outcome per DecryptString, "outcome:armored"
	marker          []string
	rejectedArmored []string
}

// runExit4Cell runs one row under one scenario with every observer installed.
func runExit4Cell(t *testing.T, row exit4Row, sc exit4Scenario) exit4Cell {
	t.Helper()
	rp := exit4Roster(t, row)
	importStdinIsTerminal = func() bool { return false }
	marker := sc.setup(t, row)
	var c exit4Cell
	t.Cleanup(roster.SetPassphraseSourceObserverForTests(func() { c.sourceStarts++ }))
	t.Cleanup(roster.SetPassphraseCommandObserverForTests(func(ctx context.Context) {
		c.helperGateOpen = append(c.helperGateOpen, dispatch.Opened(ctx))
	}))
	t.Cleanup(roster.SetDecryptObserverForTests(func(armored string, o roster.DecryptOutcome) {
		c.decrypts = append(c.decrypts, string(o))
		if o == roster.DecryptRejected {
			c.rejectedArmored = append(c.rejectedArmored, armored)
		}
	}))
	c.rosterBefore, _ = os.ReadFile(rp)
	root := newRootCmd()
	root.SetArgs(row.args(rp))
	var out, errOut strings.Builder
	root.SetOut(&out)
	ctx, _ := dispatch.With(context.Background())
	root.SetContext(ctx)
	c.code = runRoot(root, &errOut)
	c.stdout, c.stderr = out.String(), errOut.String()
	c.gateOpenAfter = dispatch.Opened(ctx)
	c.rosterAfter, _ = os.ReadFile(rp)
	if marker != "" {
		c.marker = readMarkerLines(t, marker)
	}
	// stash the roster for the caller's own-target check
	exit4LastRoster = rp
	return c
}

var exit4LastRoster string

// targetSecrets are the ciphertexts of the row's own target: the only ones a
// wrong-passphrase cell may be rejected on.
func targetSecrets(t *testing.T, rp, target string) []string {
	t.Helper()
	r, err := roster.Load(rp)
	if err != nil {
		t.Fatal(err)
	}
	tg := r.Find(target)
	if tg == nil {
		t.Fatalf("target %q not in %s", target, rp)
	}
	var out []string
	if tg.Token != nil {
		out = append(out, tg.Token.SecretEnc)
	}
	if tg.SSH != nil {
		out = append(out, tg.SSH.PrivateKeyEnc)
	}
	return out
}

// checkExit4Cell asserts one cell: the status, and the proof it got there by
// the route it claims. wantCode is 4 on a write verb and 1 on a read verb.
func checkExit4Cell(t *testing.T, row exit4Row, sc exit4Scenario, c exit4Cell, wantCode int) {
	t.Helper()
	if c.code != wantCode {
		t.Errorf("exit %d, want %d (stderr %q)", c.code, wantCode, c.stderr)
	}
	// The diagnostic: the cell's own text, exactly once, as the only line the
	// run printed (measured over all 318 write and read cells: every one prints
	// exactly one line). A source failure's line IS the diagnostic; a wrong
	// passphrase's line carries it inside the verb's own decrypt context, so
	// that scenario is held to once-in-one-line.
	want := sc.diag(row)
	if n := strings.Count(c.stderr, want); n != 1 {
		t.Errorf("stderr %q carries the diagnostic %q %d times, want exactly 1", c.stderr, want, n)
	}
	if !strings.HasSuffix(c.stderr, "\n") || strings.Count(c.stderr, "\n") != 1 {
		t.Errorf("stderr %q is not exactly one line", c.stderr)
	}
	if !sc.wrong && c.stderr != want+"\n" {
		t.Errorf("stderr %q is not exactly the diagnostic %q", c.stderr, want)
	}
	if strings.Contains(c.stdout+c.stderr, cmdCanary) {
		t.Errorf("the helper's output reached the CLI: %q %q", c.stdout, c.stderr)
	}
	if string(c.rosterBefore) != string(c.rosterAfter) {
		t.Error("the roster changed")
	}
	if c.gateOpenAfter {
		t.Error("the write gate opened: something was sent")
	}
	// Reach: the resolver started exactly once, whatever answered.
	if c.sourceStarts != 1 {
		t.Errorf("passphrase resolutions started = %d, want exactly 1 (a refusal that printed these words from elsewhere starts none)", c.sourceStarts)
	}
	switch {
	case sc.helper:
		if len(c.marker) != 1 {
			t.Errorf("helper marker lines = %q, want exactly one", c.marker)
		}
		if len(c.helperGateOpen) != 1 || c.helperGateOpen[0] {
			t.Errorf("write gate at helper resolution = %v, want one observation, closed", c.helperGateOpen)
		}
		if len(c.decrypts) != 0 {
			t.Errorf("a secret was decrypted (%v) after the source failed", c.decrypts)
		}
	case sc.wrong:
		if len(c.helperGateOpen) != 0 || len(c.marker) != 0 {
			t.Errorf("the helper ran in the wrong-passphrase cell")
		}
		own := targetSecrets(t, exit4LastRoster, row.target)
		if len(c.rejectedArmored) == 0 {
			t.Fatalf("no decrypt was rejected (decrypts %v): the verb never reached its decrypt site", c.decrypts)
		}
		for _, a := range c.rejectedArmored {
			if !slices.Contains(own, a) {
				t.Errorf("a decrypt was rejected on a secret that is not the verb's own target %q", row.target)
			}
		}
		if !row.early && len(c.decrypts) != 1 {
			t.Errorf("decrypt observations = %v, want exactly one rejection (the first decrypt stops the verb)", c.decrypts)
		}
		for _, hint := range []string{"check the roster passphrase source", row.target} {
			if !strings.Contains(c.stderr, hint) {
				t.Errorf("stderr %q lacks %q", c.stderr, hint)
			}
		}
	default: // nosource
		if len(c.helperGateOpen) != 0 || len(c.marker) != 0 {
			t.Errorf("a helper ran with none configured")
		}
		if len(c.decrypts) != 0 {
			t.Errorf("a secret was decrypted (%v) with no passphrase", c.decrypts)
		}
	}
}

// ---- the golden (OLD column, recorded at 4f89c80) ---------------------------
//
// The OLD column is DATA, measured on 2026-12-21 at commit 4f89c80, not
// something this test executes. To reproduce it: `git archive 4f89c80` into a
// scratch directory, copy exit4_rows_test.go into its cmd/pveforge, add a
// ~20-line probe test that, for each row of exit4AllWriteRows()+exit4ReadRows()
// and each scenario in exit4GoldenCols, applies the scenario and prints
// "<row> <scenario> <status>" from runRootArgs, and run it there (the full
// recipe is the header of testdata/exit4_old.golden). The Chair reproduced it
// independently with its own probe: 64 flips 1->4, 8 stay 4, 32 stay 1, 0 other
// over 104 cells.

var exit4GoldenCols = []string{"nosource", "exit3", "timeout", "empty", "twolines", "wrong", "corrupt", "truncated", "unreadable", "missing"}

func loadExit4Golden(t *testing.T) map[string]map[string]int {
	t.Helper()
	f, err := os.Open("testdata/exit4_old.golden")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out, err := parseExit4Golden(f)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// parseExit4Golden reads the OLD-column golden STRICTLY: `#` header lines and
// blank lines are skipped; every other line is `<row name>\t<n> <n> ...` with
// exactly one unsigned decimal field per scenario, separated by single spaces
// (strconv.Atoi per field, so "1junk", an empty field from a doubled or trailing
// space, a sign, or a tab inside the fields is rejected), no duplicate row, and
// the scanner's own error is checked. Every error names the line.
func parseExit4Golden(r io.Reader) (map[string]map[string]int, error) {
	out := map[string]map[string]int{}
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, rest, ok := strings.Cut(line, "\t")
		if !ok || name == "" {
			return nil, fmt.Errorf("golden line %d %q: no `<row>\\t<fields>` shape", n, line)
		}
		fields := strings.Split(rest, " ")
		if len(fields) != len(exit4GoldenCols) {
			return nil, fmt.Errorf("golden line %d %q: %d fields, want %d", n, line, len(fields), len(exit4GoldenCols))
		}
		m := map[string]int{}
		for i, f := range fields {
			v, err := strconv.Atoi(f)
			if err != nil || f[0] < '0' || f[0] > '9' {
				return nil, fmt.Errorf("golden line %d %q: field %d (%s) = %q is not an unsigned decimal number", n, line, i+1, exit4GoldenCols[i], f)
			}
			m[exit4GoldenCols[i]] = v
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("golden line %d: row %q twice", n, name)
		}
		out[name] = m
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("golden: reading: %w", err)
	}
	return out, nil
}

// The golden holds exactly the matrix's rows, and its shape is the claim:
// 31 verbs exited 1 on every source failure and a wrong passphrase before
// this unit, five (bootstrap, exec, roster import-token, roster pin-tls,
// roster rekey) already exited 4, the reads exited 1. It is an INPUT to the
// differential below, so it is pinned here, not trusted.
func TestExit4_TheOldColumnIsWhatWasMeasuredAt4f89c80(t *testing.T) {
	g := loadExit4Golden(t)
	rows := append(exit4AllWriteRows(), exit4ReadRows()...)
	if len(g) != len(rows) {
		t.Errorf("golden has %d rows, the matrix %d", len(g), len(rows))
	}
	flipped, stayed := map[string]bool{}, map[string]bool{}
	for _, row := range exit4AllWriteRows() {
		old, ok := g[row.name]
		if !ok {
			t.Errorf("no golden row for %q", row.name)
			continue
		}
		want := 1
		if row.early {
			want = 4
		}
		for _, col := range exit4GoldenCols {
			if old[col] != want {
				t.Errorf("golden %s/%s = %d, want %d", row.name, col, old[col], want)
			}
		}
		if row.early {
			stayed[row.path] = true
		} else {
			flipped[row.path] = true
		}
	}
	if len(flipped) != 31 || len(stayed) != 5 {
		t.Errorf("flipped verbs = %d (%v), already-4 verbs = %d (%v); want 31 and 5", len(flipped), len(flipped), len(stayed), stayed)
	}
	for _, row := range exit4ReadRows() {
		for _, col := range exit4GoldenCols {
			if g[row.name][col] != 1 {
				t.Errorf("golden read %s/%s = %d, want 1", row.name, col, g[row.name][col])
			}
		}
	}
}

// ---- the write matrix (AC-1, AC-3, AC-F1.1, AC-F1.7) -------------------------

// Every write verb, every source failure and a wrong passphrase: exit 4 (the
// OLD column says what it was), each cell having reached its own site.
func TestExit4_EveryWriteVerbRefusesEverySourceFailureAndAWrongPassphrase(t *testing.T) {
	golden := loadExit4Golden(t)
	for _, row := range exit4AllWriteRows() {
		for _, sc := range exit4Scenarios() {
			t.Run(row.name+"/"+sc.name, func(t *testing.T) {
				old := golden[row.name][sc.name]
				c := runExit4Cell(t, row, sc)
				checkExit4Cell(t, row, sc, c, 4)
				// The differential: a verb that was 1 is now 4; a verb that was
				// already 4 is still 4 (asserting only NEW could not tell them apart).
				if wantOld := map[bool]int{true: 4, false: 1}[row.early]; old != wantOld {
					t.Errorf("OLD column = %d, want %d", old, wantOld)
				}
			})
		}
	}
}

// ---- the read matrix (AC-2, AC-F1.2) ----------------------------------------

func TestExit4_EveryReadVerbStillExits1(t *testing.T) {
	golden := loadExit4Golden(t)
	for _, row := range exit4ReadRows() {
		for _, sc := range exit4Scenarios() {
			t.Run(row.name+"/"+sc.name, func(t *testing.T) {
				c := runExit4Cell(t, row, sc)
				checkExit4Cell(t, row, sc, c, 1)
				if old := golden[row.name][sc.name]; old != 1 {
					t.Errorf("OLD column = %d, want 1", old)
				}
			})
		}
	}
}

// ---- failures that are not about the passphrase (AC-F1.4) --------------------

// A corrupt roster, a truncated ciphertext, an unreadable file and a target
// that is not in the roster keep exactly the status they had at 4f89c80, on
// every write verb: the classifier did not widen to them.
func TestExit4_FailuresThatAreNotThePassphraseKeepTheirStatus(t *testing.T) {
	golden := loadExit4Golden(t)
	for _, row := range exit4AllWriteRows() {
		for _, kind := range exit4NonSourceKinds {
			t.Run(row.name+"/"+kind, func(t *testing.T) {
				rp := exit4Roster(t, row)
				importStdinIsTerminal = func() bool { return false }
				noLegacy(t)
				t.Setenv(roster.PassphraseEnvVar, row.rowPass())
				if !exit4Mangle(t, rp, kind, row.rowPass()) {
					t.Skip("running as root: a file cannot be made unreadable")
				}
				var decrypts []roster.DecryptOutcome
				t.Cleanup(roster.SetDecryptObserverForTests(func(_ string, o roster.DecryptOutcome) { decrypts = append(decrypts, o) }))
				code, _, stderr := runRootArgs(row.args(rp)...)
				want := golden[row.name][kind]
				wantShape := 1
				if row.early {
					wantShape = 4
				}
				if want != wantShape {
					t.Fatalf("golden %d, want %d", want, wantShape)
				}
				if code != want {
					t.Errorf("exit %d, want %d, the status at 4f89c80 (stderr %q)", code, want, stderr)
				}
				// A truncated ciphertext reaches the decrypt and is NOT a wrong passphrase.
				if kind == "truncated" && slices.Contains(decrypts, roster.DecryptRejected) {
					t.Errorf("a truncated ciphertext was classified as a wrong passphrase: %v", decrypts)
				}
				if strings.Contains(stderr, "wrong roster passphrase") && kind != "missing" {
					t.Errorf("stderr %q calls a %s failure a wrong passphrase", stderr, kind)
				}
			})
		}
	}
}

// ---- the matrix covers the tree, and only the whitelist is exempt (AC-9a) ----

func TestExit4_TheMatrixCoversTheWholeTree(t *testing.T) {
	mutating, safe := commandTree()
	have := map[string]bool{}
	for _, r := range exit4AllWriteRows() {
		have[r.path] = true
	}
	var missing, extra []string
	for _, p := range mutating {
		if !have[p] && !slices.Contains(exit4NoPassphrase, p) {
			missing = append(missing, p)
		}
	}
	for p := range have {
		if !slices.Contains(mutating, p) {
			extra = append(extra, p)
		}
	}
	slices.Sort(extra)
	if len(missing) > 0 {
		t.Errorf("non-safe verbs with no matrix row and not on the NoPassphrase whitelist: %v (a new write verb must prove it exits 4)", missing)
	}
	if len(extra) > 0 {
		t.Errorf("matrix rows for paths that are not non-safe verbs: %v", extra)
	}
	// The count assertion: deleting a row cannot make the suite greener.
	if got, want := len(have)+len(exit4NoPassphrase), len(mutating); got != want {
		t.Errorf("rows %d + whitelist %d != %d non-safe verbs", len(have), len(exit4NoPassphrase), len(mutating))
	}
	if len(mutating) < 37 {
		t.Errorf("the tree has %d non-safe verbs, want at least 37: the walk is not seeing the tree", len(mutating))
	}
	// Safe verbs: each one resolves a passphrase (a read row) or is on the
	// literal list of those that resolve none; a new safe verb must be placed.
	readHave := map[string]bool{}
	for _, r := range exit4ReadRows() {
		readHave[r.path] = true
		if !slices.Contains(safe, r.path) {
			t.Errorf("read row %q is not a safe verb", r.path)
		}
	}
	for _, p := range safe {
		if !readHave[p] && !slices.Contains(exit4SafeNoPassphrase, p) {
			t.Errorf("safe verb %q is neither a read row nor on exit4SafeNoPassphrase", p)
		}
	}
}

// Verbs that resolve no roster passphrase: the whitelist is a LITERAL.
var exit4SafeNoPassphrase = []string{"roster validate", "schema diff", "version", "discover device"}

// The whitelist is exact (a literal, both ways) and its witness does not depend
// on the passphrase source: roster init under the variable, under a helper and
// under no source never starts a resolution and never runs the helper; the
// prompt source has its own PTY case (exit4_prompt_linux_test.go).
func TestExit4_TheNoPassphraseWhitelistIsExact(t *testing.T) {
	if !slices.Equal(exit4NoPassphrase, []string{"roster init"}) {
		t.Fatalf("the NoPassphrase whitelist is %v: adding a path is a reviewed change, and this literal must change with it", exit4NoPassphrase)
	}
	for _, src := range []string{"env", "helper", "none"} {
		t.Run("roster init/"+src, func(t *testing.T) {
			noLegacy(t)
			var marker string
			switch src {
			case "env":
				t.Setenv(roster.PassphraseEnvVar, rosterPassphrase)
			case "helper":
				marker = filepath.Join(t.TempDir(), "calls")
				t.Setenv(roster.PassphraseCommandEnvVar, cmdHelper(t, fmt.Sprintf(`echo "$1" >> %s; echo %s`, marker, rosterPassphrase)))
			}
			starts := 0
			t.Cleanup(roster.SetPassphraseSourceObserverForTests(func() { starts++ }))
			t.Cleanup(roster.SetDecryptObserverForTests(func(string, roster.DecryptOutcome) { starts += 100 }))
			rp := filepath.Join(t.TempDir(), "new.toml")
			if code, _, stderr := runRootArgs("roster", "init", rp); code != 0 {
				t.Fatalf("roster init exit %d: %s", code, stderr)
			}
			if starts != 0 {
				t.Errorf("roster init started a resolution or a decrypt (%d) under the %s source: it is on the NoPassphrase whitelist", starts, src)
			}
			if marker != "" && len(readMarkerLines(t, marker)) != 0 {
				t.Error("roster init ran the helper")
			}
		})
	}
	// Safe verbs that resolve none: same witness, any exit status.
	rp := earlyRoster(t)
	for _, args := range [][]string{
		{"roster", "validate", rp},
		{"version"},
		{"discover", "device"},
		{"schema", "diff", rp, rp},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			noLegacy(t)
			t.Setenv(roster.PassphraseEnvVar, rosterPassphrase)
			starts := 0
			t.Cleanup(roster.SetPassphraseSourceObserverForTests(func() { starts++ }))
			runRootArgs(args...)
			if starts != 0 {
				t.Errorf("%v started a passphrase resolution", args)
			}
		})
	}
}

// ---- refuseIfWrite (AC-6, AC-F1.9) ------------------------------------------

func TestRefuseIfWrite_TierAndGate(t *testing.T) {
	plain := errors.New("a passphrase failure")
	wrapped := fmt.Errorf("decrypt: %w: %w", roster.ErrWrongPassphrase, errors.New("incorrect passphrase"))
	tiers := []struct {
		name       string
		annotation map[string]string
		marks      bool
	}{
		{"safe", map[string]string{mutationAnnotationKey: mutationSafe}, false},
		{"mutating", map[string]string{mutationAnnotationKey: mutationMutating}, true},
		{"destructive", map[string]string{mutationAnnotationKey: mutationDestructive}, true},
		{"unannotated", nil, true}, // no tier counts as a write verb: fail closed
	}
	for _, tier := range tiers {
		for _, e := range []struct {
			name string
			err  error
		}{{"plain", plain}, {"wrong-passphrase", wrapped}} {
			for _, open := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/gateOpen=%v", tier.name, e.name, open), func(t *testing.T) {
					ctx, _ := dispatch.With(context.Background())
					if open {
						dispatch.Open(ctx)
					}
					cmd := &cobra.Command{Use: "x", Annotations: tier.annotation}
					cmd.SetContext(ctx)
					got := refuseIfWrite(cmd, e.err)
					wantMarked := tier.marks && !open
					if dispatch.IsRefused(got) != wantMarked {
						t.Errorf("refused = %v, want %v", dispatch.IsRefused(got), wantMarked)
					}
					if !errors.Is(got, e.err) || got.Error() != e.err.Error() {
						t.Errorf("the error changed: %v", got)
					}
					if !wantMarked && got != e.err {
						t.Error("an unmarked result must be the SAME error value")
					}
				})
			}
		}
	}
	if refuseIfWrite(&cobra.Command{}, nil) != nil {
		t.Error("a nil error must stay nil")
	}
}

// ---- interrupt precedence (AC-5, AC-F1.8) ------------------------------------

func gonePID(pid int) bool {
	for i := 0; i < 100; i++ {
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

// A signal during the helper is 130/143 on every write verb, never 4, and the
// helper's whole process group is gone: the interrupt block of runRoot runs
// after the refused marking.
func TestExit4_AnInterruptDuringTheHelperIs130Or143Not4(t *testing.T) {
	for _, row := range exit4AllWriteRows() {
		sig := syscall.SIGINT
		if row.path == "vm set" || row.path == "acl grant" || row.path == "roster rekey" {
			sig = syscall.SIGTERM // a spread of both statuses
		}
		t.Run(row.name, func(t *testing.T) {
			rp := exit4Roster(t, row)
			importStdinIsTerminal = func() bool { return false }
			noLegacy(t)
			dir := t.TempDir()
			pidf := filepath.Join(dir, "pid")
			kidf := filepath.Join(dir, "kid")
			h := cmdHelper(t, fmt.Sprintf(`echo $$ > %s; sleep 30 & echo $! > %s; wait`, pidf, kidf))
			t.Setenv(roster.PassphraseCommandEnvVar, h)
			ctx, cancel := context.WithCancelCause(context.Background())
			ctx, _ = dispatch.With(ctx)
			go func() {
				for i := 0; i < 500; i++ {
					if b, err := os.ReadFile(kidf); err == nil && strings.TrimSpace(string(b)) != "" {
						cancel(interruptError{sig: sig})
						return
					}
					time.Sleep(10 * time.Millisecond)
				}
				cancel(interruptError{sig: sig}) // never started: the cell fails below
			}()
			root := newRootCmd()
			root.SetArgs(row.args(rp))
			root.SetContext(ctx)
			var errOut strings.Builder
			start := time.Now()
			code := runRoot(root, &errOut)
			want := 128 + int(sig)
			if code != want {
				t.Errorf("exit %d, want %d (stderr %q)", code, want, errOut.String())
			}
			if time.Since(start) > 10*time.Second {
				t.Errorf("took %s: the helper was not interrupted", time.Since(start))
			}
			pid, kid := mustPID(t, pidf), mustPID(t, kidf)
			if !gonePID(pid) || !gonePID(kid) {
				t.Errorf("the helper (%d) or its child (%d) survived", pid, kid)
			}
		})
	}
}

func mustPID(t *testing.T, p string) int {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("the helper never started (%v): the cell is vacuous", err)
	}
	var n int
	if _, err := fmt.Sscanf(strings.TrimSpace(string(b)), "%d", &n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A wrong passphrase under a cancelled interrupt context: the refused marking
// is applied and then overridden, 130, on every write verb.
func TestExit4_AnInterruptedWrongPassphraseIs130Not4(t *testing.T) {
	for _, row := range exit4AllWriteRows() {
		t.Run(row.name, func(t *testing.T) {
			rp := exit4Roster(t, row)
			importStdinIsTerminal = func() bool { return false }
			noLegacy(t)
			t.Setenv(roster.PassphraseEnvVar, "definitely-wrong")
			rejected := 0
			t.Cleanup(roster.SetDecryptObserverForTests(func(_ string, o roster.DecryptOutcome) {
				if o == roster.DecryptRejected {
					rejected++
				}
			}))
			ctx, cancel := context.WithCancelCause(context.Background())
			ctx, _ = dispatch.With(ctx)
			cancel(interruptError{sig: syscall.SIGINT})
			root := newRootCmd()
			root.SetArgs(row.args(rp))
			root.SetContext(ctx)
			var errOut strings.Builder
			if code := runRoot(root, &errOut); code != 130 {
				t.Errorf("exit %d, want 130 (stderr %q)", code, errOut.String())
			}
			if rejected == 0 {
				t.Errorf("the verb never reached its decrypt: the cell proves nothing about precedence")
			}
		})
	}
}

// ---- the contract surfaces do not move (AC-7, AC-F1.10) ----------------------

// schemaStable is `pveforge schema` with the build-stamp fields removed: the
// whole of contract.pveforge but schema_version. The shipped binary's version,
// dirty, commit and release fields come from the VCS stamp, and the test
// binary's go, static and trimpath are the TEST build's, not the shipped
// binary's; none of them is a property of the command tree.
func schemaStable(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var d map[string]any
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatalf("schema JSON: %v", err)
	}
	c, _ := d["contract"].(map[string]any)
	p, _ := c["pveforge"].(map[string]any)
	if p == nil {
		t.Fatal("schema has no contract.pveforge")
	}
	c["pveforge"] = map[string]any{"schema_version": p["schema_version"]}
	return d
}

// firstDiff names the first path at which two decoded JSON values differ.
func firstDiff(path string, a, b any) string {
	switch x := a.(type) {
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok {
			return path + ": object vs " + fmt.Sprintf("%T", b)
		}
		keys := map[string]bool{}
		for k := range x {
			keys[k] = true
		}
		for k := range y {
			keys[k] = true
		}
		var ks []string
		for k := range keys {
			ks = append(ks, k)
		}
		slices.Sort(ks)
		for _, k := range ks {
			if d := firstDiff(path+"/"+k, x[k], y[k]); d != "" {
				return d
			}
		}
		return ""
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return path + ": array length or type differs"
		}
		for i := range x {
			if d := firstDiff(fmt.Sprintf("%s[%d]", path, i), x[i], y[i]); d != "" {
				return d
			}
		}
		return ""
	}
	if !reflect.DeepEqual(a, b) {
		return fmt.Sprintf("%s: %v vs %v", path, a, b)
	}
	return ""
}

// insertDHCPUnitRows inserts the two rows this unit adds into the
// `network dhcp ensure` outputs of a decoded 4f89c80 schema, at the places the
// current table has them (the keys are sorted by name). It fails if the verb is
// absent or a row is already there: an amendment that matched nothing, or
// something else, would be a silent pass.
func insertDHCPUnitRows(t *testing.T, d map[string]any) {
	t.Helper()
	var keys []any
	var holder map[string]any
	var walk func(n map[string]any, path string)
	walk = func(n map[string]any, path string) {
		name, _ := n["name"].(string)
		if strings.TrimSpace(path) == "pveforge network dhcp" && name == "ensure" {
			holder = n["output"].(map[string]any)
			keys, _ = holder["keys"].([]any)
		}
		subs, _ := n["subcommands"].([]any)
		for _, c := range subs {
			if cm, ok := c.(map[string]any); ok {
				walk(cm, path+" "+name)
			}
		}
	}
	walk(d, "")
	if holder == nil {
		t.Fatal("insertDHCPUnitRows: `network dhcp ensure` is not in the golden")
	}
	add := func(after, name, kind string) {
		for _, k := range keys {
			if k.(map[string]any)["name"] == name {
				t.Fatalf("insertDHCPUnitRows: %s is already in the golden", name)
			}
		}
		for i, k := range keys {
			if k.(map[string]any)["name"] == after {
				row := map[string]any{"name": name, "kind": kind, "optional": true}
				keys = append(keys[:i+1], append([]any{row}, keys[i+1:]...)...)
				return
			}
		}
		t.Fatalf("insertDHCPUnitRows: no row %s to insert %s after", after, name)
	}
	add("client_pid", "client_unit", "string")
	add("recover", "reload_status", "number")
	holder["keys"] = keys
}

// insertHarnessDestroyUPIDRow inserts the one row api-delete-refuse adds: the
// `upid` output of `harness vm destroy`, at its sorted place (before vmid). It
// fails as insertDHCPUnitRows does.
func insertHarnessDestroyUPIDRow(t *testing.T, d map[string]any) {
	t.Helper()
	var holder map[string]any
	var walk func(n map[string]any, path string)
	walk = func(n map[string]any, path string) {
		name, _ := n["name"].(string)
		if strings.TrimSpace(path) == "pveforge harness vm" && name == "destroy" {
			holder = n["output"].(map[string]any)
		}
		subs, _ := n["subcommands"].([]any)
		for _, c := range subs {
			if cm, ok := c.(map[string]any); ok {
				walk(cm, path+" "+name)
			}
		}
	}
	walk(d, "")
	if holder == nil {
		t.Fatal("insertHarnessDestroyUPIDRow: `harness vm destroy` is not in the golden")
	}
	keys, _ := holder["keys"].([]any)
	for i, k := range keys {
		switch k.(map[string]any)["name"] {
		case "upid":
			t.Fatal("insertHarnessDestroyUPIDRow: upid is already in the golden")
		case "vmid":
			row := map[string]any{"name": "upid", "kind": "string"}
			holder["keys"] = append(keys[:i:i], append([]any{row}, keys[i:]...)...)
			return
		}
	}
	t.Fatal("insertHarnessDestroyUPIDRow: no vmid row to insert upid before")
}

// Every stable section of `pveforge schema` (name, use, the whole subcommands
// tree with each verb's mutation tier, flags, args, exits, globalFlags,
// schemaVersion, exitStatuses, env, roster) equals what 4f89c80 printed, and
// `schema diff` of the two reports none. Mutant: edit one verb's tier.
func TestExit4_TheSchemaIsUnchangedFrom4f89c80(t *testing.T) {
	code, out, stderr := runRootArgs("schema")
	if code != 0 {
		t.Fatalf("schema exit %d: %s", code, stderr)
	}
	goldenRaw, err := os.ReadFile("testdata/schema_4f89c80.golden.json")
	if err != nil {
		t.Fatal(err)
	}
	got, want := schemaStable(t, []byte(out)), schemaStable(t, goldenRaw)
	// The TWO amendments since 4f89c80: the dhcp-ensure-client-in-session-scope
	// unit adds exactly two optional output keys to `network dhcp ensure`, and
	// api-delete-refuse adds one key, upid, to `harness vm destroy`. The golden
	// file itself is untouched; the amendments are applied to its decoded form,
	// name those three rows and two verbs, and nothing else, so every other
	// row, flag, exit and tier is still compared equal.
	insertDHCPUnitRows(t, want)
	insertHarnessDestroyUPIDRow(t, want)
	if len(got["subcommands"].([]any)) < 10 || got["exitStatuses"] == nil {
		t.Fatal("the schema looks empty: the comparison would be vacuous")
	}
	if d := firstDiff("", got, want); d != "" {
		t.Errorf("a stable section of the schema moved: %s", d)
	}
	// schema diff: the golden with this build's own contract.pveforge versus this build.
	var cur map[string]any
	if err := json.Unmarshal([]byte(out), &cur); err != nil {
		t.Fatal(err)
	}
	var old map[string]any
	if err := json.Unmarshal(goldenRaw, &old); err != nil {
		t.Fatal(err)
	}
	old["contract"].(map[string]any)["pveforge"] = cur["contract"].(map[string]any)["pveforge"]
	// the RAW golden against this build is additive by exactly those three keys
	// and nothing else (the unamended comparison, so the amendment cannot hide
	// a third change)
	rawB, _ := json.Marshal(old)
	rawDir := t.TempDir()
	rop, rnp := filepath.Join(rawDir, "old.json"), filepath.Join(rawDir, "new.json")
	if err := os.WriteFile(rop, rawB, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rnp, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	rcode, rout, rerr := runRootArgs("schema", "diff", rop, rnp)
	if rcode != 0 || !strings.Contains(rout, "verdict=additive") || !strings.Contains(rout, "additive=3") ||
		!strings.Contains(rout, "breaking=0") || !strings.Contains(rout, "incomparable=0") || !strings.Contains(rout, "informational=0") ||
		!strings.Contains(rout, "network dhcp ensure .client_unit") || !strings.Contains(rout, "network dhcp ensure .reload_status") ||
		!strings.Contains(rout, "harness vm destroy .upid") {
		t.Errorf("raw golden vs this build: exit %d, out %q, err %q; want verdict=additive, exactly the three keys client_unit, reload_status and upid", rcode, rout, rerr)
	}
	insertDHCPUnitRows(t, old)
	insertHarnessDestroyUPIDRow(t, old)
	oldB, _ := json.Marshal(old)
	dir := t.TempDir()
	op, np := filepath.Join(dir, "old.json"), filepath.Join(dir, "new.json")
	if err := os.WriteFile(op, oldB, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(np, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	dcode, dout, derr := runRootArgs("schema", "diff", op, np)
	if dcode != 0 || !strings.Contains(dout, "verdict=none") {
		t.Errorf("schema diff exit %d, out %q, err %q; want verdict=none", dcode, dout, derr)
	}
	for _, k := range []string{"additive", "breaking", "incomparable", "informational"} {
		if !strings.Contains(dout, k+"=0") {
			t.Errorf("schema diff counter %s is not 0: %q", k, dout)
		}
	}
}

// ---- the registry names the refusal (AC-8, AC-F1.10) --------------------------

func TestExit4_TheRegistryNamesThePassphraseRefusalOnExactlyTheFlippedRows(t *testing.T) {
	flipped := map[string]bool{}
	for _, r := range exit4AllWriteRows() {
		if !r.early {
			flipped[r.path] = true
		}
	}
	if len(flipped) != 31 {
		t.Fatalf("%d flipped verbs, want 31", len(flipped))
	}
	for _, need := range []string{"roster passphrase source failing", "none set and no terminal", "the helper failing", "a wrong roster passphrase"} {
		if !strings.Contains(passphraseRefusal, need) {
			t.Errorf("passphraseRefusal %q lacks %q", passphraseRefusal, need)
		}
	}
	for path, v := range verbExits {
		has := slices.Contains(v.Refusals, passphraseRefusal)
		if flipped[path] != has {
			t.Errorf("%q: names the passphrase refusal = %v, want %v", path, has, flipped[path])
		}
	}
}

// ---- the passphrase SOURCE does not change a wrong passphrase's status (AC-F1.5) ----

// The same wrong passphrase from the HELPER gives the same status and text as
// from the variable (the matrix's "wrong" column) on the sampled set, with the
// helper run exactly once for the roster's canonical path and the rejection
// observed on the verb's own target. The prompt source has its own PTY test
// (exit4_prompt_linux_test.go).
func TestExit4_AWrongPassphraseFromTheHelperIsExit4(t *testing.T) {
	sample := map[string]bool{"vm set": true, "user ensure": true, "storage free-orphans": true, "acl enable-vm-destroy": true, "harness vm destroy": true}
	n := 0
	for _, row := range exit4WriteRows() {
		if !sample[row.name] {
			continue
		}
		n++
		t.Run(row.name, func(t *testing.T) {
			rp := earlyRoster(t)
			importStdinIsTerminal = func() bool { return false }
			noLegacy(t)
			marker := filepath.Join(t.TempDir(), "calls")
			t.Setenv(roster.PassphraseCommandEnvVar, cmdHelper(t, fmt.Sprintf(`echo "$1" >> %s; echo definitely-wrong`, marker)))
			var rejected []string
			starts := 0
			t.Cleanup(roster.SetPassphraseSourceObserverForTests(func() { starts++ }))
			t.Cleanup(roster.SetDecryptObserverForTests(func(a string, o roster.DecryptOutcome) {
				if o == roster.DecryptRejected {
					rejected = append(rejected, a)
				}
			}))
			code, _, stderr := runRootArgs(row.args(rp)...)
			canon, _ := roster.CanonicalPath(rp)
			if got := readMarkerLines(t, marker); !slices.Equal(got, []string{canon}) {
				t.Fatalf("helper calls %q, want exactly [%q]: the cell never reached the helper", got, canon)
			}
			if code != 4 || !strings.Contains(stderr, "wrong roster passphrase") || !strings.Contains(stderr, "check the roster passphrase source") || !strings.Contains(stderr, row.target) {
				t.Errorf("exit %d, stderr %q: want 4 and the wrong-passphrase text naming %s", code, stderr, row.target)
			}
			if starts != 1 || len(rejected) != 1 || !slices.Contains(targetSecrets(t, rp, row.target), rejected[0]) {
				t.Errorf("resolutions %d, rejections %d: want one each, on the verb's own target", starts, len(rejected))
			}
		})
	}
	if n != len(sample) {
		t.Fatalf("sampled %d rows, want %d: the sample names a row that does not exist", n, len(sample))
	}
}
