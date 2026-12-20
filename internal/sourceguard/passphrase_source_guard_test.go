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
		{ImportPath: rosterImport, Name: "ResolvePassphrase"}, // removed: a pathless resolver cannot honour a per-roster source
	}
}

// passphraseSites is every non-test reference, keyed file|function|symbol,
// with its exact count. The eight COMMAND sites are marked by the comment.
var passphraseSites = map[string]int{
	"cmd/pveforge/target.go|resolveRoutedClient|ResolvePassphraseContext":           1, // 1 resolveRoutedClient
	"cmd/pveforge/exec.go|newExecCmd|ResolvePassphraseContext":                      1, // 2 exec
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

// The two test-only seams of the passphrase helper live in production source
// (a package var the tests lower, an exported setter), so nothing outside
// internal/roster/passphrase_command.go may mention them: the setter has no
// caller, and the hook var is only the definition plus its one call.
const seamFile = "internal/roster/passphrase_command.go"

func seamTargets() []Target {
	return []Target{
		{ImportPath: rosterImport, Name: "SetPassphraseCommandObserverForTests"},
		{Name: "SetPassphraseCommandObserverForTests"},
		{ImportPath: rosterImport, Name: "passphraseBeforeSelect"},
		{Name: "passphraseBeforeSelect"},
		{Name: "passphraseCommandObserver"},
	}
}

func seamViolations(t *testing.T, root string) (Result, []Ref) {
	t.Helper()
	res, err := NonTestReferences(Scope{Root: root, AllowFiles: []string{seamFile}}, seamTargets())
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
	// Not vacuous: the walk reached the module's far corners and still sees
	// the allowed definition site's references.
	if len(res.Parsed) < 100 || !res.Reached(seamFile) || !res.Reached("cmd/pveforge/main.go") {
		t.Errorf("the walk parsed %d files (reached %s: %v): it is not looking at the module", len(res.Parsed), seamFile, res.Reached(seamFile))
	}
	allowed := 0
	for _, refs := range res.Refs {
		for _, r := range refs {
			if r.Allowed && r.File == seamFile {
				allowed++
			}
		}
	}
	if allowed < 5 {
		t.Errorf("only %d allowed references at the definition site, want at least 5 (declarations and the runner's uses)", allowed)
	}
}

// Live: a planted production reference, qualified or bare, is a violation.
func TestPassphraseSeams_APlantedProductionReferenceIsRed(t *testing.T) {
	for name, src := range map[string]string{
		"setter.go": "package x\n\nimport \"github.com/suykerbuyk/pveforge/internal/roster\"\n\nfunc f() { roster.SetPassphraseCommandObserverForTests(nil) }\n",
		"bare.go":   "package roster\n\nfunc g() { passphraseBeforeSelect() }\n",
	} {
		dir := t.TempDir()
		// the allowed definition site must exist (the walker insists), with
		// its own legitimate reference, which must stay allowed
		allowedSrc := "package roster\n\nfunc SetPassphraseCommandObserverForTests() {}\n"
		if err := os.MkdirAll(filepath.Join(dir, "internal/roster"), 0o755); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(dir, seamFile), allowedSrc, 0o600)
		writeFile(t, filepath.Join(dir, name), src, 0o600)
		if _, bad := seamViolations(t, dir); len(bad) != 1 {
			t.Errorf("%s: %d violations, want 1", name, len(bad))
		}
	}
}
