package sourceguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Hardening of the decrypt-funnel walker (task pveforge-exit4-guard-hardening):
//   D1 a decrypting call NESTED in another call's arguments is guarded only
//      through a reviewed whitelist of error-preserving wrappers
//      (errorPreservingWrappers); any other nesting is NOT guarded.
//   D2 `if err := f(); errors.Is(err, roster.ErrWrongPassphrase) { ... }` (an
//      IfStmt.Init binding) is a typed-and-refused site, with the same
//      first-use and same-error rules.

const hImp = "package main\n\nimport (\n\t\"github.com/suykerbuyk/pveforge/internal/roster\"\n\t\"github.com/suykerbuyk/pveforge/internal/pve\"\n)\n\n"

// hardenFunnels is the passing inventory, as in TestDecryptSites_PlantedEvasionsAreRed.
func hardenFunnels() map[string]string {
	return map[string]string{
		"target.go": hImp + "func resolveRoutedClient(cmd C) error {\n\t_, err := pve.NewRoutedClient(nil, \"\")\n\tif errors.Is(err, roster.ErrWrongPassphrase) {\n\t\terr = refuseIfWrite(cmd, err)\n\t}\n\treturn err\n}\n",
		"access.go": hImp + "func openRootAccessAndRESTRefusing(cmd C) error {\n\t_, err := pve.NewRoutedClient(nil, \"\")\n\tif errors.Is(err, roster.ErrWrongPassphrase) {\n\t\terr = refuseIfWrite(cmd, err)\n\t}\n\t_, err = roster.DecryptString(\"\", \"\")\n\tif errors.Is(err, roster.ErrWrongPassphrase) {\n\t\terr = refuseIfWrite(cmd, err)\n\t}\n\treturn err\n}\n",
		"exec.go":   hImp + "var execDecrypt = (*roster.Target).TokenSecret\n",
	}
}

// hardenRun returns the FUNNEL problems of the fixture, after asserting the
// fixture's inventory SEPARATELY: every decryptSites entry exists exactly once
// (no "found N, want M" / "not found" line), so a case cannot be red merely
// because a site is missing or doubled.
func hardenRun(t *testing.T, files map[string]string) []string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "cmd/pveforge"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, src := range files {
		writeFile(t, filepath.Join(dir, "cmd/pveforge", name), src, 0o600)
	}
	res := decryptResult(t, dir)
	n := 0
	for _, refs := range res.Refs {
		n += len(refs)
	}
	if n == 0 {
		t.Fatal("the fixture reached no decrypt site: the guard looked at nothing")
	}
	inv, funnel := splitInventory(decryptProblems(res, "cmd/pveforge/"))
	if len(inv) > 0 {
		t.Fatalf("fixture inventory is wrong (%s): a case would be red for the wrong reason", strings.TrimSpace(inv[0]))
	}
	return funnel
}

// splitInventory separates the inventory lines of decryptProblems (indented
// "found N, want M" / "not found") from the funnel lines.
func splitInventory(probs []string) (inv, funnel []string) {
	for _, p := range probs {
		if strings.HasPrefix(p, "  ") {
			inv = append(inv, p)
		} else {
			funnel = append(funnel, p)
		}
	}
	return inv, funnel
}

// redOnlyAt: there is at least one problem and EVERY problem is the funnel
// problem of the expected site (file and symbol). A case that turns a different
// site red does not satisfy it.
func redOnlyAt(bad []string, file, sym string) bool {
	if len(bad) == 0 {
		return false
	}
	for _, b := range bad {
		if !strings.HasPrefix(b, file+":") || !strings.Contains(b, ": "+sym+" is in a funnel that does not apply refuseIfWrite") {
			return false
		}
	}
	return true
}

func withAccess(src string) map[string]string {
	m := hardenFunnels()
	m["access.go"] = hImp + src
	return m
}

func withTarget(src string) map[string]string {
	m := hardenFunnels()
	m["target.go"] = hImp + src
	return m
}

func TestDecryptSites_D1_NestedCallsNeedAWhitelistedWrapper(t *testing.T) {
	if bad := hardenRun(t, hardenFunnels()); len(bad) != 0 {
		t.Fatalf("the control (the passing inventory) is red: %v", bad)
	}
	const typed = "\tif errors.Is(err, roster.ErrWrongPassphrase) {\n\t\terr = refuseIfWrite(cmd, err)\n\t}\n\treturn err\n}\n"
	// GREEN twins: a direct call, the curried hint shape (also generic-instantiated).
	green := map[string]string{
		"direct call":                           "func resolveRoutedClient(cmd C) error {\n\t_, err := pve.NewRoutedClient(nil, \"\")\n" + typed,
		"curried withRosterHint":                "func resolveRoutedClient(cmd C) error {\n\t_, err := withRosterHint(pve.NewRoutedClient(nil, \"\"))(\"p\")\n" + typed,
		"curried withRosterHint, parenthesised": "func resolveRoutedClient(cmd C) error {\n\t_, err := (withRosterHint(pve.NewRoutedClient(nil, \"\")))(\"p\")\n" + typed,
		"curried generic withRosterHint[T]":     "func resolveRoutedClient(cmd C) error {\n\t_, err := withRosterHint[*pve.RoutedClient](pve.NewRoutedClient(nil, \"\"))(\"p\")\n" + typed,
	}
	for name, src := range green {
		if bad := hardenRun(t, withTarget(src)); len(bad) != 0 {
			t.Errorf("GREEN twin %q is red: %v", name, bad)
		}
	}
	// RED: any other nesting is not guarded.
	red := map[string]string{
		// codex's planted case: the wrapper discards the decrypt error and returns an
		// unrelated, typed-and-refused one.
		"discardRoutedClientError(NewRoutedClient(...))": "func resolveRoutedClient(cmd C) error {\n\t_, err := discardRoutedClientError(pve.NewRoutedClient(nil, \"\"))\n" + typed +
			"\nfunc discardRoutedClientError(rc *pve.RoutedClient, err error) (*pve.RoutedClient, error) {\n\treturn rc, roster.ErrWrongPassphrase\n}\n",
		"non-whitelisted curried wrapper":   "func resolveRoutedClient(cmd C) error {\n\t_, err := otherHint(pve.NewRoutedClient(nil, \"\"))(\"p\")\n" + typed,
		"whitelisted wrapper under another": "func resolveRoutedClient(cmd C) error {\n\t_, err := discard(withRosterHint(pve.NewRoutedClient(nil, \"\"))(\"p\"))\n" + typed,
		"nested as an ordinary argument":    "func resolveRoutedClient(cmd C) error {\n\t_, err := build(1, pve.NewRoutedClient(nil, \"\"))\n" + typed,
		"whitelist name as a selector":      "func resolveRoutedClient(cmd C) error {\n\t_, err := x.withRosterHint(pve.NewRoutedClient(nil, \"\"))(\"p\")\n" + typed,
	}
	for name, src := range red {
		if bad := hardenRun(t, withTarget(src)); !redOnlyAt(bad, "cmd/pveforge/target.go", "NewRoutedClient") {
			t.Errorf("RED case %q is not red at the target.go NewRoutedClient site: %v", name, bad)
		}
	}
}

// codex's mutant, planted in a copy of the REAL cmd/pveforge sources: the real
// resolveRoutedClient is rewritten to nest NewRoutedClient in a wrapper that
// discards its error. The unmutated copy is the control (green).
func TestDecryptSites_D1_CodexNestedDiscardAgainstTheRealTree(t *testing.T) {
	real, err := filepath.Glob("../../cmd/pveforge/*.go")
	if err != nil || len(real) == 0 {
		t.Fatalf("no real sources found: %v", err)
	}
	build := func(mutate func(name, src string) string) []string {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "cmd/pveforge"), 0o755); err != nil {
			t.Fatal(err)
		}
		for _, f := range real {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			src := string(b)
			if mutate != nil {
				src = mutate(filepath.Base(f), src)
			}
			writeFile(t, filepath.Join(dir, "cmd/pveforge", filepath.Base(f)), src, 0o600)
		}
		return decryptProblems(decryptResult(t, dir), "cmd/pveforge/")
	}
	if bad := build(nil); len(bad) != 0 {
		t.Fatalf("control (the real tree, unmutated) is red: %v", bad)
	}
	const site = "withRosterHint(pve.NewRoutedClient(t, passphrase))(rosterPath)"
	const wrapper = "\nfunc discardRoutedClientError(rc *pve.RoutedClient, err error) (*pve.RoutedClient, error) {\n\treturn rc, roster.ErrWrongPassphrase\n}\n"
	for _, file := range []string{"target.go", "access.go"} {
		file := file
		changed := false
		bad := build(func(name, src string) string {
			if name != file {
				return src
			}
			if !strings.Contains(src, "withRosterHint(pve.NewRoutedClient(") {
				return src
			}
			changed = true
			out := strings.Replace(src, "withRosterHint(pve.NewRoutedClient(t, passphrase))(rosterPath)", "discardRoutedClientError(pve.NewRoutedClient(t, passphrase))", 1)
			out = strings.Replace(out, "withRosterHint(pve.NewRoutedClient(t, pass))(rosterPath)", "discardRoutedClientError(pve.NewRoutedClient(t, pass))", 1)
			if out == src {
				t.Fatalf("%s: the mutation changed nothing (the anchor %q moved)", file, site)
			}
			return out + wrapper
		})
		if !changed {
			t.Fatalf("%s: the real site was not found", file)
		}
		if !redOnlyAt(bad, "cmd/pveforge/"+file, "NewRoutedClient") {
			t.Errorf("codex's nested-discard mutant in the real %s is not red at that file's NewRoutedClient: %v", file, bad)
		}
	}
}

func TestDecryptSites_D2_IfInitBindingIsATypedRefusal(t *testing.T) {
	// GREEN twin: the init binds the decrypt site's own error and the typed
	// condition and the refusal are on THAT variable.
	green := map[string]string{
		"init binding, refusal returned":           "func resolveRoutedClient(cmd C) error {\n\tif _, err := pve.NewRoutedClient(nil, \"\"); errors.Is(err, roster.ErrWrongPassphrase) {\n\t\treturn refuseIfWrite(cmd, err)\n\t}\n\treturn nil\n}\n",
		"init binding, refusal assigned":           "func resolveRoutedClient(cmd C) error {\n\tif _, err := pve.NewRoutedClient(nil, \"\"); errors.Is(err, roster.ErrWrongPassphrase) {\n\t\terr = refuseIfWrite(cmd, err)\n\t\treturn err\n\t}\n\treturn nil\n}\n",
		"init binding on a variable not named err": "func resolveRoutedClient(cmd C) error {\n\tif _, e2 := pve.NewRoutedClient(nil, \"\"); errors.Is(e2, roster.ErrWrongPassphrase) {\n\t\treturn refuseIfWrite(cmd, e2)\n\t}\n\treturn nil\n}\n",
		"init binding via the curried hint":        "func resolveRoutedClient(cmd C) error {\n\tif _, err := withRosterHint(pve.NewRoutedClient(nil, \"\"))(\"p\"); errors.Is(err, roster.ErrWrongPassphrase) {\n\t\treturn refuseIfWrite(cmd, err)\n\t}\n\treturn nil\n}\n",
	}
	for name, src := range green {
		if bad := hardenRun(t, withTarget(src)); len(bad) != 0 {
			t.Errorf("GREEN twin %q is red: %v", name, bad)
		}
	}
	red := map[string]string{
		"the init binds a DIFFERENT variable than the one refused":                 "func resolveRoutedClient(cmd C, err error) error {\n\tif _, e2 := pve.NewRoutedClient(nil, \"\"); errors.Is(e2, roster.ErrWrongPassphrase) {\n\t\treturn refuseIfWrite(cmd, err)\n\t}\n\treturn nil\n}\n",
		"the condition tests another error":                                        "func resolveRoutedClient(cmd C, other error) error {\n\tif _, err := pve.NewRoutedClient(nil, \"\"); errors.Is(other, roster.ErrWrongPassphrase) {\n\t\treturn refuseIfWrite(cmd, err)\n\t}\n\treturn nil\n}\n",
		"the condition and the refusal use an OUTER error, the init binds another": "func resolveRoutedClient(cmd C, outer error) error {\n\tif _, err := pve.NewRoutedClient(nil, \"\"); errors.Is(outer, roster.ErrWrongPassphrase) {\n\t\treturn refuseIfWrite(cmd, outer)\n\t}\n\treturn nil\n}\n",
		"the refusal is applied to a different error":                              "func resolveRoutedClient(cmd C, other error) error {\n\tif _, err := pve.NewRoutedClient(nil, \"\"); errors.Is(err, roster.ErrWrongPassphrase) {\n\t\treturn refuseIfWrite(cmd, other)\n\t}\n\treturn nil\n}\n",
		"the refusal result is discarded":                                          "func resolveRoutedClient(cmd C) error {\n\tif _, err := pve.NewRoutedClient(nil, \"\"); errors.Is(err, roster.ErrWrongPassphrase) {\n\t\t_ = refuseIfWrite(cmd, err)\n\t}\n\treturn nil\n}\n",
		"no typed condition (plain != nil, no refusal)":                            "func resolveRoutedClient(cmd C) error {\n\tif _, err := pve.NewRoutedClient(nil, \"\"); err != nil {\n\t\treturn err\n\t}\n\treturn nil\n}\n",
		"init binding with an else branch":                                         "func resolveRoutedClient(cmd C) error {\n\tif _, err := pve.NewRoutedClient(nil, \"\"); errors.Is(err, roster.ErrWrongPassphrase) {\n\t\treturn refuseIfWrite(cmd, err)\n\t} else {\n\t\treturn err\n\t}\n}\n",
		"init binding nested in a non-whitelisted wrapper":                         "func resolveRoutedClient(cmd C) error {\n\tif _, err := discard(pve.NewRoutedClient(nil, \"\")); errors.Is(err, roster.ErrWrongPassphrase) {\n\t\treturn refuseIfWrite(cmd, err)\n\t}\n\treturn nil\n}\n",
	}
	for name, src := range red {
		if bad := hardenRun(t, withTarget(src)); !redOnlyAt(bad, "cmd/pveforge/target.go", "NewRoutedClient") {
			t.Errorf("RED case %q is not red at the target.go NewRoutedClient site: %v", name, bad)
		}
	}
}

// V1: the red assertion is bound to the site. A fixture where only the OTHER file
// is unguarded must NOT satisfy the targeted-red assertion.
func TestDecryptSites_RedIsBoundToTheExpectedSite(t *testing.T) {
	bareT := "func resolveRoutedClient(cmd C) error {\n\t_, err := pve.NewRoutedClient(nil, \"\")\n\treturn err\n}\n"
	// access.go's NewRoutedClient unguarded only: red at access.go, NOT at target.go.
	onlyAccess := hardenRun(t, withAccess("func openRootAccessAndRESTRefusing(cmd C) error {\n\t_, err := pve.NewRoutedClient(nil, \"\")\n\t_, err = roster.DecryptString(\"\", \"\")\n\tif errors.Is(err, roster.ErrWrongPassphrase) {\n\t\terr = refuseIfWrite(cmd, err)\n\t}\n\treturn err\n}\n"))
	if !redOnlyAt(onlyAccess, "cmd/pveforge/access.go", "NewRoutedClient") {
		t.Fatalf("control: an unguarded access.go NewRoutedClient is not reported at access.go: %v", onlyAccess)
	}
	if redOnlyAt(onlyAccess, "cmd/pveforge/target.go", "NewRoutedClient") {
		t.Error("an unguarded access.go satisfied the target.go red assertion (the assertion cannot tell the sites apart)")
	}
	if redOnlyAt(onlyAccess, "cmd/pveforge/access.go", "DecryptString") {
		t.Error("an unguarded access.go NewRoutedClient satisfied the DecryptString assertion")
	}
	// target.go unguarded only
	onlyTarget := hardenRun(t, withTarget(bareT))
	if !redOnlyAt(onlyTarget, "cmd/pveforge/target.go", "NewRoutedClient") {
		t.Fatalf("control: an unguarded target.go is not reported at target.go: %v", onlyTarget)
	}
	if redOnlyAt(onlyTarget, "cmd/pveforge/access.go", "NewRoutedClient") {
		t.Error("an unguarded target.go satisfied the access.go red assertion")
	}
	// access.go's DecryptString unguarded only
	onlyDecrypt := hardenRun(t, withAccess("func openRootAccessAndRESTRefusing(cmd C) error {\n\t_, err := pve.NewRoutedClient(nil, \"\")\n\tif errors.Is(err, roster.ErrWrongPassphrase) {\n\t\terr = refuseIfWrite(cmd, err)\n\t}\n\t_, err = roster.DecryptString(\"\", \"\")\n\treturn err\n}\n"))
	if !redOnlyAt(onlyDecrypt, "cmd/pveforge/access.go", "DecryptString") {
		t.Errorf("an unguarded access.go DecryptString is not reported at that call: %v", onlyDecrypt)
	}
	if redOnlyAt(onlyDecrypt, "cmd/pveforge/access.go", "NewRoutedClient") {
		t.Error("the NewRoutedClient assertion is satisfied by a red DecryptString")
	}
}

func TestDecryptSites_FixtureInventoryIsAssertedSeparately(t *testing.T) {
	// A fixture that lacks a site fails the INVENTORY check (fatal in hardenRun),
	// it does not masquerade as a funnel red. Verified through decryptProblems.
	files := hardenFunnels()
	delete(files, "access.go")
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "cmd/pveforge"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, src := range files {
		writeFile(t, filepath.Join(dir, "cmd/pveforge", name), src, 0o600)
	}
	inv, _ := splitInventory(decryptProblems(decryptResult(t, dir), "cmd/pveforge/"))
	if len(inv) == 0 {
		t.Error("a fixture missing access.go produced no inventory problem: hardenRun's separate inventory assertion cannot fire")
	}
}

// V2: the D2 recogniser is exact about the sentinel and about the variable.
func TestDecryptSites_V2_SentinelAndShadowing(t *testing.T) {
	const other = "package main\n\nimport (\n\t\"github.com/suykerbuyk/pveforge/internal/roster\"\n\t\"github.com/suykerbuyk/pveforge/internal/pve\"\n\tother \"example.com/other\"\n)\n\n"
	const alias = "package main\n\nimport (\n\trost \"github.com/suykerbuyk/pveforge/internal/roster\"\n\t\"github.com/suykerbuyk/pveforge/internal/pve\"\n)\n\n"
	typedWith := func(head, qual string) string {
		return head + "func resolveRoutedClient(cmd C) error {\n\tif _, err := pve.NewRoutedClient(nil, \"\"); errors.Is(err, " + qual + ".ErrWrongPassphrase) {\n\t\treturn refuseIfWrite(cmd, err)\n\t}\n\treturn nil\n}\n"
	}
	run := func(src string) []string {
		m := hardenFunnels()
		m["target.go"] = src
		return hardenRun(t, m)
	}
	// GREEN twins: an import alias for roster; the plain name.
	for name, src := range map[string]string{
		"import alias for roster": typedWith(alias, "rost"),
		"plain roster":            typedWith(hImp, "roster"),
	} {
		if bad := run(src); len(bad) != 0 {
			t.Errorf("GREEN twin %q is red: %v", name, bad)
		}
	}
	// the alias twin's NEGATIVE: the alias hides the old name
	if bad := run(typedWith(alias, "roster")); !redOnlyAt(bad, "cmd/pveforge/target.go", "NewRoutedClient") {
		t.Errorf("roster.ErrWrongPassphrase with roster aliased away is not red at target.go: %v", bad)
	}
	red := map[string]string{
		"another package's ErrWrongPassphrase (codex probe)":   typedWith(other, "other"),
		"a local variable named roster":                        hImp + "func resolveRoutedClient(cmd C, roster fake) error {\n\tif _, err := pve.NewRoutedClient(nil, \"\"); errors.Is(err, roster.ErrWrongPassphrase) {\n\t\treturn refuseIfWrite(cmd, err)\n\t}\n\treturn nil\n}\n",
		"a roster := shadow in the function":                   hImp + "func resolveRoutedClient(cmd C) error {\n\troster := fakeRoster{}\n\tif _, err := pve.NewRoutedClient(nil, \"\"); errors.Is(err, roster.ErrWrongPassphrase) {\n\t\treturn refuseIfWrite(cmd, err)\n\t}\n\treturn nil\n}\n",
		"err := other shadow before the refusal (codex probe)": hImp + "func resolveRoutedClient(cmd C, other error) error {\n\tif _, err := pve.NewRoutedClient(nil, \"\"); errors.Is(err, roster.ErrWrongPassphrase) {\n\t\terr := other\n\t\treturn refuseIfWrite(cmd, err)\n\t}\n\treturn nil\n}\n",
		"err = other reassignment before the refusal":          hImp + "func resolveRoutedClient(cmd C, other error) error {\n\tif _, err := pve.NewRoutedClient(nil, \"\"); errors.Is(err, roster.ErrWrongPassphrase) {\n\t\terr = other\n\t\treturn refuseIfWrite(cmd, err)\n\t}\n\treturn nil\n}\n",
		"shadow in a nested scope before the refusal":          hImp + "func resolveRoutedClient(cmd C, other error, x bool) error {\n\tif _, err := pve.NewRoutedClient(nil, \"\"); errors.Is(err, roster.ErrWrongPassphrase) {\n\t\tif x {\n\t\t\terr = other\n\t\t}\n\t\treturn refuseIfWrite(cmd, err)\n\t}\n\treturn nil\n}\n",
		"the same shadow in the plain (non-init) shape":        hImp + "func resolveRoutedClient(cmd C, other error) error {\n\t_, err := pve.NewRoutedClient(nil, \"\")\n\tif errors.Is(err, roster.ErrWrongPassphrase) {\n\t\terr = other\n\t\terr = refuseIfWrite(cmd, err)\n\t}\n\treturn err\n}\n",
	}
	for name, src := range red {
		if bad := run(src); !redOnlyAt(bad, "cmd/pveforge/target.go", "NewRoutedClient") {
			t.Errorf("RED case %q is not red at the target.go NewRoutedClient site: %v", name, bad)
		}
	}
	// a correct init binding with a differently named variable still passes (shadow check is by name AND order)
	if bad := run(hImp + "func resolveRoutedClient(cmd C) error {\n\tif _, e2 := pve.NewRoutedClient(nil, \"\"); errors.Is(e2, roster.ErrWrongPassphrase) {\n\t\te2 = refuseIfWrite(cmd, e2)\n\t\treturn e2\n\t}\n\treturn nil\n}\n"); len(bad) != 0 {
		t.Errorf("GREEN twin (differently named variable, refusal assigned) is red: %v", bad)
	}
}

// Round 2: the fixture gaps the Chair's break-test found. Each RED fixture is
// red at the target.go NewRoutedClient site (redOnlyAt); each has a GREEN twin.
func TestDecryptSites_V2c_LookAlikeImportsValueShadowsAndClosureParams(t *testing.T) {
	const pveImp = "\t\"github.com/suykerbuyk/pveforge/internal/pve\"\n"
	imports := func(roster string) string {
		return "package main\n\nimport (\n\t" + roster + "\n" + pveImp + ")\n\n"
	}
	typed := func(head string) string {
		return head + "func resolveRoutedClient(cmd C) error {\n\tif _, err := pve.NewRoutedClient(nil, \"\"); errors.Is(err, roster.ErrWrongPassphrase) {\n\t\treturn refuseIfWrite(cmd, err)\n\t}\n\treturn nil\n}\n"
	}
	run := func(src string) []string {
		m := hardenFunnels()
		m["target.go"] = src
		return hardenRun(t, m)
	}
	// (a) a look-alike import path bound to the name roster is NOT the roster package.
	for name, src := range map[string]string{
		"a different package whose path ends in /roster":       typed(imports(`roster "example.com/other/roster"`)),
		"a sub-package path (internal/roster/x) named roster":  typed(imports(`roster "github.com/suykerbuyk/pveforge/internal/roster/x"`)),
		"a longer path that merely ends in the real path":      typed(imports(`roster "example.com/fork/github.com/suykerbuyk/pveforge/internal/roster"`)),
		"a path that is a prefix of the real one (no /roster)": typed(imports(`roster "github.com/suykerbuyk/pveforge/internal"`)),
	} {
		if bad := run(src); !redOnlyAt(bad, "cmd/pveforge/target.go", "NewRoutedClient") {
			t.Errorf("RED (look-alike import) %q is not red at target.go: %v", name, bad)
		}
	}
	// twin: the REAL path under the name roster and under an alias stays green
	if bad := run(typed(imports(`roster "github.com/suykerbuyk/pveforge/internal/roster"`))); len(bad) != 0 {
		t.Errorf("twin: the real roster path is red: %v", bad)
	}
	if bad := run(strings.ReplaceAll(typed(imports(`rr "github.com/suykerbuyk/pveforge/internal/roster"`)), "roster.ErrWrongPassphrase", "rr.ErrWrongPassphrase")); len(bad) != 0 {
		t.Errorf("twin: the real roster path under an alias is red: %v", bad)
	}

	// (b) a `var` redeclaration of the error variable before the refusal.
	realHead := hImp
	for name, src := range map[string]string{
		"init shape, var err = other":        realHead + "func resolveRoutedClient(cmd C, other error) error {\n\tif _, err := pve.NewRoutedClient(nil, \"\"); errors.Is(err, roster.ErrWrongPassphrase) {\n\t\tvar err = other\n\t\treturn refuseIfWrite(cmd, err)\n\t}\n\treturn nil\n}\n",
		"init shape, var err error = other":  realHead + "func resolveRoutedClient(cmd C, other error) error {\n\tif _, err := pve.NewRoutedClient(nil, \"\"); errors.Is(err, roster.ErrWrongPassphrase) {\n\t\tvar err error = other\n\t\treturn refuseIfWrite(cmd, err)\n\t}\n\treturn nil\n}\n",
		"plain shape, var err = other":       realHead + "func resolveRoutedClient(cmd C, other error) error {\n\t_, err := pve.NewRoutedClient(nil, \"\")\n\tif errors.Is(err, roster.ErrWrongPassphrase) {\n\t\tvar err = other\n\t\terr = refuseIfWrite(cmd, err)\n\t}\n\treturn err\n}\n",
		"plain shape, var err error = other": realHead + "func resolveRoutedClient(cmd C, other error) error {\n\t_, err := pve.NewRoutedClient(nil, \"\")\n\tif errors.Is(err, roster.ErrWrongPassphrase) {\n\t\tvar err error = other\n\t\terr = refuseIfWrite(cmd, err)\n\t}\n\treturn err\n}\n",
		"var err in a nested block":          realHead + "func resolveRoutedClient(cmd C, other error, x bool) error {\n\tif _, err := pve.NewRoutedClient(nil, \"\"); errors.Is(err, roster.ErrWrongPassphrase) {\n\t\tif x {\n\t\t\tvar err = other\n\t\t\t_ = err\n\t\t}\n\t\treturn refuseIfWrite(cmd, err)\n\t}\n\treturn nil\n}\n",
	} {
		if bad := run(src); !redOnlyAt(bad, "cmd/pveforge/target.go", "NewRoutedClient") {
			t.Errorf("RED (var shadow) %q is not red at target.go: %v", name, bad)
		}
	}
	// twin: an unrelated var declaration (another name) stays green, in both shapes
	for name, src := range map[string]string{
		"init shape, unrelated var other2": realHead + "func resolveRoutedClient(cmd C) error {\n\tif _, err := pve.NewRoutedClient(nil, \"\"); errors.Is(err, roster.ErrWrongPassphrase) {\n\t\tvar other2 = 1\n\t\t_ = other2\n\t\treturn refuseIfWrite(cmd, err)\n\t}\n\treturn nil\n}\n",
		"plain shape, unrelated typed var": realHead + "func resolveRoutedClient(cmd C) error {\n\t_, err := pve.NewRoutedClient(nil, \"\")\n\tif errors.Is(err, roster.ErrWrongPassphrase) {\n\t\tvar other2 int = 1\n\t\t_ = other2\n\t\terr = refuseIfWrite(cmd, err)\n\t}\n\treturn err\n}\n",
	} {
		if bad := run(src); len(bad) != 0 {
			t.Errorf("twin %q is red: %v", name, bad)
		}
	}

	// (c) a closure PARAMETER named like the package qualifier shadows the package.
	closure := func(param string) string {
		return realHead + "func resolveRoutedClient(cmd C) error {\n\tf := func(" + param + " *T) error {\n\t\tif _, err := pve.NewRoutedClient(nil, \"\"); errors.Is(err, roster.ErrWrongPassphrase) {\n\t\t\treturn refuseIfWrite(cmd, err)\n\t\t}\n\t\treturn nil\n\t}\n\t_ = f\n\treturn nil\n}\n"
	}
	if bad := run(closure("roster")); !redOnlyAt(bad, "cmd/pveforge/target.go", "NewRoutedClient") {
		t.Errorf("RED (a closure parameter named roster) is not red at target.go: %v", bad)
	}
	// a closure RESULT named like the package is the same shadow
	res := realHead + "func resolveRoutedClient(cmd C) error {\n\tf := func() (roster *T) {\n\t\tif _, err := pve.NewRoutedClient(nil, \"\"); errors.Is(err, roster.ErrWrongPassphrase) {\n\t\t\treturn refuseIfWrite(cmd, err)\n\t\t}\n\t\treturn nil\n\t}\n\t_ = f\n\treturn nil\n}\n"
	if bad := run(res); !redOnlyAt(bad, "cmd/pveforge/target.go", "NewRoutedClient") {
		t.Errorf("RED (a closure result named roster) is not red at target.go: %v", bad)
	}
	// twin: a closure result with another name stays green (the refusal is a real one,
	// so the result fixture above is red ONLY because of the shadowed qualifier)
	if bad := run(strings.Replace(res, "(roster *T)", "(rs *T)", 1)); len(bad) != 0 {
		t.Errorf("twin: a closure result named rs is red: %v", bad)
	}
	// twin: a closure parameter with another name stays green
	if bad := run(closure("rs")); len(bad) != 0 {
		t.Errorf("twin: a closure parameter named rs is red: %v", bad)
	}
}
