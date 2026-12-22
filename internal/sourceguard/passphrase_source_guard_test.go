package sourceguard

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The per-roster passphrase source has two central invariants that no
// behaviour test can pin from the outside, because both are about WHERE code
// lives:
//
//   - the helper is started in exactly ONE place (internal/roster's
//     runPassphraseCommand), so the stdin, stderr, environment, process-group
//     and cap rules cannot be bypassed by a second spawn;
//   - every command that resolves a roster passphrase passes the roster's
//     path to the one resolver funnel: the census below lists the EIGHT
//     path-bearing call sites, and a ninth, an unwired one, or a pathless
//     resolver fails it.

const rosterImport = "github.com/suykerbuyk/pveforge/internal/roster"

func passphraseTargets() []Target {
	return []Target{
		{ImportPath: rosterImport, Name: "ResolvePassphraseContext"},
		{ImportPath: rosterImport, Name: "ResolvePassphraseForWriteContext"},
		{Name: "rekeyOldPassphrase"},
		{Name: "promptRosterPassphrase"},
		{Name: "bootstrapPassphrase"},
		{Name: "execDecrypt"},                                 // exec's seam over (*roster.Target).TokenSecret: the decrypt behind its refusal
		{ImportPath: rosterImport, Name: "ResolvePassphrase"}, // removed: a pathless resolver cannot honour a per-roster source
	}
}

// passphraseSites is every non-test reference, keyed file|function|symbol,
// with its exact count. The eight COMMAND sites are marked by the comment.
var passphraseSites = map[string]int{
	"cmd/pveforge/target.go|resolveRoutedClient|ResolvePassphraseContext":           1, // 1 resolveRoutedClient
	"cmd/pveforge/exec.go|newExecCmd|ResolvePassphraseContext":                      1, // 2 exec
	"cmd/pveforge/exec.go|<package level>|execDecrypt":                              1, // the seam over TokenSecret
	"cmd/pveforge/exec.go|newExecCmd|execDecrypt":                                   1,
	"cmd/pveforge/access.go|openRootAccessAndRESTRefusing|ResolvePassphraseContext": 1, // 3 access
	"cmd/pveforge/roster_rekey.go|<package level>|ResolvePassphraseContext":         1, // seam rekeyOldPassphrase
	"cmd/pveforge/roster_rekey.go|<package level>|rekeyOldPassphrase":               1,
	"cmd/pveforge/roster_rekey.go|newRosterRekeyCmd|rekeyOldPassphrase":             1, // 4 rekey (old)
	"cmd/pveforge/roster_import.go|newRosterImportTokenCmd|promptRosterPassphrase":  1, // 5 import-token
	"cmd/pveforge/roster_pintls.go|newRosterPinTLSCmd|promptRosterPassphrase":       1, // 6 pin-tls
	"cmd/pveforge/bootstrap.go|newBootstrapCmd|bootstrapPassphrase":                 1, // 7 bootstrap
	"cmd/pveforge/bootstrap.go|<package level>|bootstrapPassphrase":                 1,
	"cmd/pveforge/bootstrap.go|<package level>|ResolvePassphraseForWriteContext":    1,
	"cmd/pveforge/bootstrap.go|<package level>|promptRosterPassphrase":              1,
	"cmd/pveforge/bootstrap.go|<package level>|ResolvePassphraseContext":            1,
	"cmd/pveforge-harness-capture/main.go|run|ResolvePassphraseContext":             1, // 8 harness-capture
}

func TestPassphraseSources_CensusIsTheEightPathBearingSites(t *testing.T) {
	res, err := NonTestReferences(Scope{Root: "../.."}, passphraseTargets())
	if err != nil {
		t.Fatalf("NonTestReferences: %v", err)
	}
	got := map[string]int{}
	for _, refs := range res.Refs {
		for _, r := range refs {
			got[fmt.Sprintf("%s|%s|%s", r.File, funcLabel(r.Func), r.Target.Name)]++
		}
	}
	var diffs []string
	for k, n := range got {
		if passphraseSites[k] != n {
			diffs = append(diffs, fmt.Sprintf("  %s: found %d, want %d (a new, unwired or pathless resolver call?)", k, n, passphraseSites[k]))
		}
	}
	for k, n := range passphraseSites {
		if got[k] != n && got[k] == 0 {
			diffs = append(diffs, fmt.Sprintf("  %s: not found, want %d (the guard is not looking at the site)", k, n))
		}
	}
	sort.Strings(diffs)
	if len(diffs) > 0 {
		t.Errorf("the passphrase call sites differ from the census:\n%s", strings.Join(diffs, "\n"))
	}
}

// The helper is started in exactly one place.
func TestPassphraseHelper_OneSpawnSite(t *testing.T) {
	res, err := NonTestReferences(Scope{Root: "../.."}, []Target{
		{ImportPath: "os/exec", Name: "Command"},
		{ImportPath: "os/exec", Name: "CommandContext"},
	})
	if err != nil {
		t.Fatalf("NonTestReferences: %v", err)
	}
	var inRoster []string
	for _, refs := range res.Refs {
		for _, r := range refs {
			if strings.HasPrefix(r.File, "internal/roster/") {
				inRoster = append(inRoster, fmt.Sprintf("%s|%s", r.File, funcLabel(r.Func)))
			}
		}
	}
	if len(inRoster) != 1 || inRoster[0] != "internal/roster/passphrase_command.go|runPassphraseCommand" {
		t.Errorf("os/exec spawns in internal/roster = %q, want exactly [internal/roster/passphrase_command.go|runPassphraseCommand]", inRoster)
	}
}

// The test-only seams of the passphrase path live in production source (a
// package var the tests lower, an exported setter), in TWO files, so nothing
// outside them may mention any: the setters have no caller, and each hook var
// is only its definition, its setter and its one use. A file-wide allowance
// cannot see a WRAPPER or an ALIAS added inside an allowed file (a production
// func that calls the setter, `var W = SetX`), which an external caller would
// then reach through a name the guard never looked for: that is the evasion
// this guard was shown to have (task pveforge-passphrase-seam-guard-alias-
// evasion). So the references INSIDE the allowed files are held to an EXACT
// inventory keyed file|function|symbol, and any reference the inventory does
// not list, in a new function or at package level, is red.
var seamFiles = []string{"internal/roster/passphrase_command.go", "internal/roster/secrets.go"}

func seamTargets() []Target {
	var ts []Target
	for _, setter := range []string{
		"SetPassphraseCommandObserverForTests",
		"SetPassphraseSourceObserverForTests",
		"SetPassphraseCommandTimeoutForTests",
		"SetDecryptObserverForTests",
	} {
		ts = append(ts, Target{ImportPath: rosterImport, Name: setter}, Target{Name: setter})
	}
	return append(ts,
		Target{ImportPath: rosterImport, Name: "passphraseBeforeSelect"},
		Target{Name: "passphraseBeforeSelect"},
		Target{Name: "passphraseCommandObserver"},
		Target{Name: "passphraseSourceObserver"},
		Target{Name: "decryptObserver"},
	)
}

// seamSites is every reference to a seam, keyed file|function|symbol with its
// exact count. All of them are in the two allowed files.
var seamSites = map[string]int{
	"internal/roster/passphrase_command.go|<package level>|passphraseBeforeSelect":                                    1,
	"internal/roster/passphrase_command.go|<package level>|passphraseCommandObserver":                                 1,
	"internal/roster/passphrase_command.go|<package level>|passphraseSourceObserver":                                  1,
	"internal/roster/passphrase_command.go|runPassphraseCommand|passphraseBeforeSelect":                               1,
	"internal/roster/passphrase_command.go|runPassphraseCommand|passphraseCommandObserver":                            1,
	"internal/roster/passphrase_command.go|resolveFromSources|passphraseSourceObserver":                               2,
	"internal/roster/passphrase_command.go|SetPassphraseCommandObserverForTests|passphraseCommandObserver":            3,
	"internal/roster/passphrase_command.go|SetPassphraseCommandObserverForTests|SetPassphraseCommandObserverForTests": 1,
	"internal/roster/passphrase_command.go|SetPassphraseCommandTimeoutForTests|SetPassphraseCommandTimeoutForTests":   1,
	"internal/roster/passphrase_command.go|SetPassphraseSourceObserverForTests|passphraseSourceObserver":              3,
	"internal/roster/passphrase_command.go|SetPassphraseSourceObserverForTests|SetPassphraseSourceObserverForTests":   1,
	"internal/roster/secrets.go|<package level>|decryptObserver":                                                      1,
	"internal/roster/secrets.go|DecryptString|decryptObserver":                                                        2,
	"internal/roster/secrets.go|SetDecryptObserverForTests|decryptObserver":                                           3,
	"internal/roster/secrets.go|SetDecryptObserverForTests|SetDecryptObserverForTests":                                1,
}

// seamDiffs compares every found reference with the inventory. A reference the
// inventory lacks (a new wrapper, an alias, a second use) and a listed one that
// is gone (the guard stopped looking) are both reported.
func seamDiffs(res Result, want map[string]int) []string {
	got := map[string]int{}
	for _, refs := range res.Refs {
		for _, r := range refs {
			got[fmt.Sprintf("%s|%s|%s", r.File, funcLabel(r.Func), r.Target.Name)]++
		}
	}
	var diffs []string
	for k, n := range got {
		if want[k] != n {
			diffs = append(diffs, fmt.Sprintf("  %s: found %d, want %d", k, n, want[k]))
		}
	}
	for k, n := range want {
		if got[k] == 0 {
			diffs = append(diffs, fmt.Sprintf("  %s: not found, want %d (the guard is not looking at the site)", k, n))
		}
	}
	sort.Strings(diffs)
	return diffs
}

func seamViolations(t *testing.T, root string) (Result, []Ref) {
	t.Helper()
	res, err := NonTestReferences(Scope{Root: root, AllowFiles: seamFiles}, seamTargets())
	if err != nil {
		t.Fatalf("NonTestReferences: %v", err)
	}
	return res, res.Violations()
}

func TestPassphraseSeams_NoNonTestReferences(t *testing.T) {
	res, bad := seamViolations(t, "../..")
	for _, r := range bad {
		t.Errorf("a test-only passphrase seam is referenced from production code: %s", r)
	}
	if diffs := seamDiffs(res, seamSites); len(diffs) > 0 {
		t.Errorf("the references to the test-only seams, inside the allowed files too, differ from the inventory (a new wrapper or alias of a seam?):\n%s", strings.Join(diffs, "\n"))
	}
	// Not vacuous: the walk reached the module's far corners and still sees
	// the allowed definition sites' references.
	if len(res.Parsed) < 100 || !res.Reached("internal/roster/passphrase_command.go") || !res.Reached("internal/roster/secrets.go") || !res.Reached("cmd/pveforge/main.go") {
		t.Errorf("the walk parsed %d files: it is not looking at the module", len(res.Parsed))
	}
}

// Live: a planted production reference, qualified or bare, outside the allowed
// files is a violation (and a call of a seam from another package).
func TestPassphraseSeams_APlantedProductionReferenceIsRed(t *testing.T) {
	for name, src := range map[string]string{
		"setter.go":  "package x\n\nimport \"github.com/suykerbuyk/pveforge/internal/roster\"\n\nfunc f() { roster.SetPassphraseCommandObserverForTests(nil) }\n",
		"source.go":  "package x\n\nimport \"github.com/suykerbuyk/pveforge/internal/roster\"\n\nfunc f() { roster.SetPassphraseSourceObserverForTests(nil) }\n",
		"decrypt.go": "package x\n\nimport r \"github.com/suykerbuyk/pveforge/internal/roster\"\n\nfunc f() { r.SetDecryptObserverForTests(nil) }\n",
		"timeout.go": "package x\n\nimport \"github.com/suykerbuyk/pveforge/internal/roster\"\n\nfunc f() { roster.SetPassphraseCommandTimeoutForTests(0) }\n",
		"bare.go":    "package roster\n\nfunc g() { passphraseBeforeSelect() }\n",
		"hook.go":    "package roster\n\nfunc g() { decryptObserver = nil }\n",
	} {
		dir := seamFixture(t, "")
		writeFile(t, filepath.Join(dir, name), src, 0o600)
		if _, bad := seamViolations(t, dir); len(bad) != 1 {
			t.Errorf("%s: %d violations, want 1", name, len(bad))
		}
	}
}

// seamFixture is a tree holding the two allowed files with ONE legitimate
// reference each (the setter's own declaration), plus extra appended to the
// first.
func seamFixture(t *testing.T, extra string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "internal/roster"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, seamFiles[0]), "package roster\n\nfunc SetPassphraseSourceObserverForTests() {}\n"+extra, 0o600)
	writeFile(t, filepath.Join(dir, seamFiles[1]), "package roster\n\nfunc SetDecryptObserverForTests() {}\n", 0o600)
	return dir
}

// The evasion the first guard had: the allowed FILE is allowed, so a wrapper or
// an alias declared INSIDE it, called from outside, was invisible. Each planted
// form must differ from the inventory (RED), with the unplanted fixture as its
// passing twin.
func TestPassphraseSeams_AWrapperOrAliasInsideTheAllowedFileIsRed(t *testing.T) {
	want := map[string]int{
		seamFiles[0] + "|SetPassphraseSourceObserverForTests|SetPassphraseSourceObserverForTests": 1,
		seamFiles[1] + "|SetDecryptObserverForTests|SetDecryptObserverForTests":                   1,
	}
	check := func(extra string) []string {
		dir := seamFixture(t, extra)
		res, bad := seamViolations(t, dir)
		if len(bad) != 0 {
			t.Fatalf("the allowed files must stay allowed, got violations %v", bad)
		}
		return seamDiffs(res, want)
	}
	if d := check(""); len(d) != 0 {
		t.Fatalf("the passing twin is red: %v", d)
	}
	for name, extra := range map[string]string{
		"exported wrapper":       "\nfunc Wrap() { SetPassphraseSourceObserverForTests() }\n",
		"package-level alias":    "\nvar Alias = SetPassphraseSourceObserverForTests\n",
		"wrapper of a hook var":  "\nfunc Poke() { passphraseSourceObserver = nil }\n",
		"wrapper of the decrypt": "\nfunc Poke2() { SetDecryptObserverForTests() }\n",
		"second hook use":        "\nfunc SetPassphraseSourceObserverForTests2() { passphraseCommandObserver = nil }\n",
	} {
		if d := check(extra); len(d) == 0 {
			t.Errorf("%s: an alias or wrapper inside the allowed file went unseen", name)
		}
	}
}
