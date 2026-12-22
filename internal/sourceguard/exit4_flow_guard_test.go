package sourceguard

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

// THE EXIT-4 GUARDS: a write verb that obtains or decrypts the roster
// passphrase must turn a failure into a refusal (exit 4). A count of
// references cannot see what a caller does with the error (the passphrase
// census above counts them), so this guard reads the error's FLOW at every
// call site, with the same walker (NonTestReferences, Scope.Flow).

const pveImport = "github.com/suykerbuyk/pveforge/internal/pve"

// flowTargets are the resolvers: every call must be refused or marked.
func flowTargets() []Target {
	return []Target{
		{ImportPath: rosterImport, Name: "ResolvePassphraseContext"},
		{ImportPath: rosterImport, Name: "ResolvePassphraseForWriteContext"},
		{Name: "rekeyOldPassphrase"},
		{Name: "promptRosterPassphrase"},
		{Name: "bootstrapPassphrase"},
		{Name: "execDecrypt"}, // exec's seam over (*roster.Target).TokenSecret
	}
}

// flowProblems applies the predicate to every ref under prefix. A CALL must be
// the whole right-hand side of an assignment whose last result is the
// identifier e (not used in the call's own arguments), the very next statement
// must be `if e != nil { return ... }` and a direct return in it must contain a
// call of refuseIfWrite or dispatch.Refuse whose LAST argument is exactly e.
// A reference that is not a call (a function value, a package-level variable)
// is a problem here: the exact inventories (passphraseSites) are what allow the
// few seam declarations, and they are checked by the census test.
func flowProblems(res Result, prefix string, packageLevelOK func(key string) bool) []string {
	var out []string
	for _, refs := range res.Refs {
		for _, r := range refs {
			if !strings.HasPrefix(r.File, prefix) {
				continue
			}
			key := fmt.Sprintf("%s|%s|%s", r.File, funcLabel(r.Func), r.Target.Name)
			if r.Func == "" && packageLevelOK(key) {
				continue
			}
			f := r.Flow
			switch {
			case !f.Call:
				out = append(out, fmt.Sprintf("%s:%d: %s is used as a value, not called (a function value or a package variable outside the seam inventory)", r.File, r.Line, r.Target.Name))
			case !f.Assigned || f.ErrVar == "":
				out = append(out, fmt.Sprintf("%s:%d: the error of %s is not the last result of an assignment (returned bare, discarded or nested)", r.File, r.Line, r.Target.Name))
			case f.ErrInArgs:
				out = append(out, fmt.Sprintf("%s:%d: %s mentions its own error variable %q in its arguments", r.File, r.Line, r.Target.Name, f.ErrVar))
			case !f.NextIfErr:
				out = append(out, fmt.Sprintf("%s:%d: the statement after %s is not `if %s != nil { return ... }`", r.File, r.Line, r.Target.Name, f.ErrVar))
			case !slices.Contains(f.Refusers, "refuseIfWrite") && !slices.Contains(f.Refusers, "dispatch.Refuse"):
				out = append(out, fmt.Sprintf("%s:%d: the error of %s is returned without refuseIfWrite or dispatch.Refuse applied to exactly %q (refusers: %v)", r.File, r.Line, r.Target.Name, f.ErrVar, f.Refusers))
			}
		}
	}
	sort.Strings(out)
	return out
}

func seamDeclOK(key string) bool { return passphraseSites[key] > 0 }

func flowResult(t *testing.T, root string) Result {
	t.Helper()
	res, err := NonTestReferences(Scope{Root: root, Flow: true}, flowTargets())
	if err != nil {
		t.Fatalf("NonTestReferences: %v", err)
	}
	return res
}

// Every resolver call in cmd/pveforge refuses (or marks) its error.
func TestPassphraseFlow_EveryResolverCallRefusesItsError(t *testing.T) {
	res := flowResult(t, "../..")
	if bad := flowProblems(res, "cmd/pveforge/", seamDeclOK); len(bad) > 0 {
		t.Errorf("a passphrase resolver's error is not refused:\n%s", strings.Join(bad, "\n"))
	}
	// Not vacuous: the sites the flow predicate is about were found and are
	// calls (the six seam names and the four direct callers).
	calls := map[string]bool{}
	for _, refs := range res.Refs {
		for _, r := range refs {
			if strings.HasPrefix(r.File, "cmd/pveforge/") && r.Flow.Call {
				calls[r.File+"|"+funcLabel(r.Func)] = true
			}
		}
	}
	for _, want := range []string{
		"cmd/pveforge/target.go|resolveRoutedClient", "cmd/pveforge/access.go|openRootAccessAndRESTRefusing",
		"cmd/pveforge/exec.go|newExecCmd", "cmd/pveforge/roster_rekey.go|newRosterRekeyCmd",
		"cmd/pveforge/roster_import.go|newRosterImportTokenCmd", "cmd/pveforge/roster_pintls.go|newRosterPinTLSCmd",
		"cmd/pveforge/bootstrap.go|newBootstrapCmd",
	} {
		if !calls[want] {
			t.Errorf("the flow check did not see a resolver call in %s: it is not looking at the site", want)
		}
	}
}

// The planted evasions: each is a fixture that must be RED, each with the
// passing twin (the correct form) beside it.
func TestPassphraseFlow_PlantedEvasionsAreRed(t *testing.T) {
	const head = "package main\n\nimport (\n\t\"github.com/suykerbuyk/pveforge/internal/dispatch\"\n\t\"github.com/suykerbuyk/pveforge/internal/roster\"\n)\n\n"
	good := head + "func verb(cmd C) error {\n\tp, err := roster.ResolvePassphraseContext(cmd.Context(), \"\")\n\tif err != nil {\n\t\treturn refuseIfWrite(cmd, err)\n\t}\n\t_ = p\n\treturn nil\n}\n"
	goodDispatch := head + "func verb(cmd C) error {\n\tp, err := roster.ResolvePassphraseContext(cmd.Context(), \"\")\n\tif err != nil {\n\t\treturn dispatch.Refuse(cmd.Context(), err)\n\t}\n\t_ = p\n\treturn nil\n}\n"
	cases := map[string]string{
		"E1 bare return beside an unrelated Refuse": head + "func verb(cmd C) error {\n\tp, err := roster.ResolvePassphraseContext(cmd.Context(), \"\")\n\tif err != nil {\n\t\treturn err\n\t}\n\t_ = p\n\treturn dispatch.Refuse(cmd.Context(), other())\n}\n",
		"E2 refuse result discarded":                head + "func verb(cmd C) error {\n\tp, err := roster.ResolvePassphraseContext(cmd.Context(), \"\")\n\tif err != nil {\n\t\t_ = refuseIfWrite(cmd, err)\n\t\treturn err\n\t}\n\t_ = p\n\treturn nil\n}\n",
		"E3 refuse applied to another error":        head + "func verb(cmd C) error {\n\tp, err := roster.ResolvePassphraseContext(cmd.Context(), \"\")\n\tif err != nil {\n\t\treturn refuseIfWrite(cmd, otherErr)\n\t}\n\t_ = p\n\treturn nil\n}\n",
		"E4 closure returning the resolver bare":    head + "func verb(cmd C) error {\n\tf := func() (string, error) { return roster.ResolvePassphraseContext(cmd.Context(), \"\") }\n\tp, err := f()\n\tif err != nil {\n\t\treturn refuseIfWrite(cmd, err)\n\t}\n\t_ = p\n\treturn nil\n}\n",
		"E5 helper wrapping the resolver, bare":     head + "func helper(cmd C) (string, error) {\n\treturn roster.ResolvePassphraseContext(cmd.Context(), \"\")\n}\n",
		"E6 function value":                         head + "func verb(cmd C) error {\n\tg := roster.ResolvePassphraseContext\n\tp, err := g(cmd.Context(), \"\")\n\tif err != nil {\n\t\treturn refuseIfWrite(cmd, err)\n\t}\n\t_ = p\n\treturn nil\n}\n",
		"E6b resolver in a package variable":        head + "var resolve = roster.ResolvePassphraseContext\n",
		"E7a no if after the call":                  head + "func verb(cmd C) error {\n\tp, err := roster.ResolvePassphraseContext(cmd.Context(), \"\")\n\t_ = p\n\treturn refuseIfWrite(cmd, err)\n}\n",
		"E7b the call's result thrown away":         head + "func verb(cmd C) error {\n\tp, _ := roster.ResolvePassphraseContext(cmd.Context(), \"\")\n\t_ = p\n\treturn nil\n}\n",
		"E7c error var mentioned in its own args":   head + "func verb(cmd C) error {\n\tp, err := roster.ResolvePassphraseContext(cmd.Context(), err.Error())\n\tif err != nil {\n\t\treturn refuseIfWrite(cmd, err)\n\t}\n\t_ = p\n\treturn nil\n}\n",
	}
	run := func(src string) []string {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "cmd/pveforge"), 0o755); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(dir, "cmd/pveforge/f.go"), src, 0o600)
		return flowProblems(flowResult(t, dir), "cmd/pveforge/", func(string) bool { return false })
	}
	for name, src := range map[string]string{"refuseIfWrite": good, "dispatch.Refuse": goodDispatch} {
		if bad := run(src); len(bad) != 0 {
			t.Errorf("the passing twin (%s) is red: %v", name, bad)
		}
	}
	for name, src := range cases {
		if bad := run(src); len(bad) == 0 {
			t.Errorf("%s: went unseen by the flow guard", name)
		}
	}
}

// ---- G2: a decrypt site cannot skip the marking ----------------------------

func decryptTargets() []Target {
	return []Target{
		{ImportPath: pveImport, Name: "NewRoutedClient"},
		{ImportPath: pveImport, Name: "NewClientForTarget"},
		{ImportPath: rosterImport, Name: "DecryptString"},
		{AnyQualifier: true, Name: "TokenSecret"},
	}
}

// decryptSites is every reference in cmd/pveforge to a call that decrypts a
// roster secret, keyed file|function|symbol with its exact count. The two
// constructors hold the three funnel sites (their marking is checked below);
// exec holds its TokenSecret as a seam var whose CALL is flow-checked above.
var decryptSites = map[string]int{
	"cmd/pveforge/target.go|resolveRoutedClient|NewRoutedClient":           1,
	"cmd/pveforge/access.go|openRootAccessAndRESTRefusing|NewRoutedClient": 1,
	"cmd/pveforge/access.go|openRootAccessAndRESTRefusing|DecryptString":   1,
	"cmd/pveforge/exec.go|<package level>|TokenSecret":                     1,
}

// decryptProblems reports every cmd/pveforge reference that is not in the
// inventory (a new verb decrypting on its own: E7), and every funnel site whose
// function does not apply refuseIfWrite under an `if errors.Is(err,
// roster.ErrWrongPassphrase)`.
func decryptProblems(res Result, prefix string) []string {
	var out []string
	got := map[string]int{}
	for _, refs := range res.Refs {
		for _, r := range refs {
			if !strings.HasPrefix(r.File, prefix) {
				continue
			}
			key := fmt.Sprintf("%s|%s|%s", r.File, funcLabel(r.Func), r.Target.Name)
			got[key]++
			if decryptSites[key] > 0 && r.Func != "" && r.Flow.TypedRefuser != "refuseIfWrite" {
				out = append(out, fmt.Sprintf("%s:%d: %s is in a funnel that does not apply refuseIfWrite under an ErrWrongPassphrase condition", r.File, r.Line, r.Target.Name))
			}
		}
	}
	for k, n := range got {
		if decryptSites[k] != n {
			out = append(out, fmt.Sprintf("  %s: found %d, want %d (a decrypt outside the two constructors: its failure exits 1 on a write verb)", k, n, decryptSites[k]))
		}
	}
	for k := range decryptSites {
		if got[k] == 0 {
			out = append(out, fmt.Sprintf("  %s: not found (the guard is not looking at the site)", k))
		}
	}
	sort.Strings(out)
	return out
}

func decryptResult(t *testing.T, root string) Result {
	t.Helper()
	res, err := NonTestReferences(Scope{Root: root, Flow: true}, decryptTargets())
	if err != nil {
		t.Fatalf("NonTestReferences: %v", err)
	}
	return res
}

func TestDecryptSites_EveryOneIsInATypedAndMarkedFunnel(t *testing.T) {
	if bad := decryptProblems(decryptResult(t, "../.."), "cmd/pveforge/"); len(bad) > 0 {
		t.Errorf("decrypt sites in cmd/pveforge differ from the inventory:\n%s", strings.Join(bad, "\n"))
	}
}

func TestDecryptSites_PlantedEvasionsAreRed(t *testing.T) {
	const imp = "package main\n\nimport (\n\t\"github.com/suykerbuyk/pveforge/internal/roster\"\n\t\"github.com/suykerbuyk/pveforge/internal/pve\"\n)\n\n"
	run := func(files map[string]string) []string {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "cmd/pveforge"), 0o755); err != nil {
			t.Fatal(err)
		}
		for name, src := range files {
			writeFile(t, filepath.Join(dir, "cmd/pveforge", name), src, 0o600)
		}
		return decryptProblems(decryptResult(t, dir), "cmd/pveforge/")
	}
	funnels := map[string]string{
		"target.go": imp + "func resolveRoutedClient(cmd C) error {\n\t_, err := pve.NewRoutedClient(nil, \"\")\n\tif errors.Is(err, roster.ErrWrongPassphrase) {\n\t\terr = refuseIfWrite(cmd, err)\n\t}\n\treturn err\n}\n",
		"access.go": imp + "func openRootAccessAndRESTRefusing(cmd C) error {\n\t_, err := pve.NewRoutedClient(nil, \"\")\n\tif errors.Is(err, roster.ErrWrongPassphrase) {\n\t\terr = refuseIfWrite(cmd, err)\n\t}\n\t_, err = roster.DecryptString(\"\", \"\")\n\tif errors.Is(err, roster.ErrWrongPassphrase) {\n\t\terr = refuseIfWrite(cmd, err)\n\t}\n\treturn err\n}\n",
		"exec.go":   imp + "var execDecrypt = (*roster.Target).TokenSecret\n",
	}
	// the passing twin differs from the inventory only by what the fixture
	// leaves out; build it from the inventory itself
	if bad := run(funnels); len(bad) != 0 {
		t.Fatalf("the passing twin is red: %v", bad)
	}
	// V1 passing twins: the shapes the real funnels use, and their near variants
	for name, src := range map[string]string{
		"nested in a curried call":       imp + "func resolveRoutedClient(cmd C) error {\n\trc, err := withRosterHint(pve.NewRoutedClient(nil, \"\"))(\"p\")\n\t_ = rc\n\tif errors.Is(err, roster.ErrWrongPassphrase) {\n\t\terr = refuseIfWrite(cmd, err)\n\t}\n\treturn err\n}\n",
		"inside if err != nil, wrapped":  imp + "func openRootAccessAndRESTRefusing(cmd C) error {\n\t_, err := pve.NewRoutedClient(nil, \"\")\n\tif errors.Is(err, roster.ErrWrongPassphrase) {\n\t\terr = refuseIfWrite(cmd, err)\n\t}\n\tkey, err := roster.DecryptString(\"\", \"\")\n\tif err != nil {\n\t\tclose()\n\t\terr = fmt.Errorf(\"x: %w\", err)\n\t\tif errors.Is(err, roster.ErrWrongPassphrase) {\n\t\t\terr = refuseIfWrite(cmd, fmt.Errorf(\"%w; hint\", err))\n\t\t}\n\t\treturn err\n\t}\n\t_ = key\n\treturn nil\n}\n",
		"returning the refusal directly": imp + "func resolveRoutedClient(cmd C) error {\n\t_, err := pve.NewRoutedClient(nil, \"\")\n\tif errors.Is(err, roster.ErrWrongPassphrase) {\n\t\treturn refuseIfWrite(cmd, err)\n\t}\n\treturn err\n}\n",
	} {
		m := map[string]string{}
		for k, v := range funnels {
			m[k] = v
		}
		if strings.Contains(src, "func openRootAccess") {
			m["access.go"] = src
		} else {
			m["target.go"] = src
		}
		if bad := run(m); len(bad) != 0 {
			t.Errorf("V1 passing twin %q is red: %v", name, bad)
		}
	}
	for name, mutate := range map[string]func(m map[string]string){
		"E7 a bare DecryptString in a new verb": func(m map[string]string) {
			m["newverb.go"] = imp + "func newVerb() error {\n\t_, err := roster.DecryptString(\"\", \"\")\n\treturn err\n}\n"
		},
		"E7b a new NewRoutedClient in a verb": func(m map[string]string) {
			m["newverb.go"] = imp + "func newVerb() error {\n\t_, err := pve.NewRoutedClient(nil, \"\")\n\treturn err\n}\n"
		},
		"a funnel that stopped marking": func(m map[string]string) {
			m["target.go"] = imp + "func resolveRoutedClient(cmd C) error {\n\t_, err := pve.NewRoutedClient(nil, \"\")\n\treturn err\n}\n"
		},
		// V1: the typed condition and the refusal must belong to the ACTUAL decrypt result
		"V1a unrelated branch on another error, the decrypt error returned bare": func(m map[string]string) {
			m["target.go"] = imp + "func resolveRoutedClient(cmd C, other error) error {\n\t_, err := pve.NewRoutedClient(nil, \"\")\n\tif errors.Is(other, roster.ErrWrongPassphrase) {\n\t\tother = refuseIfWrite(cmd, other)\n\t}\n\treturn err\n}\n"
		},
		"V1b refusal in the typed branch applied to a different error": func(m map[string]string) {
			m["target.go"] = imp + "func resolveRoutedClient(cmd C, other error) error {\n\t_, err := pve.NewRoutedClient(nil, \"\")\n\tif errors.Is(err, roster.ErrWrongPassphrase) {\n\t\terr = refuseIfWrite(cmd, other)\n\t}\n\treturn err\n}\n"
		},
		"V1c typed branch present but the decrypt error returned before it": func(m map[string]string) {
			m["target.go"] = imp + "func resolveRoutedClient(cmd C) error {\n\t_, err := pve.NewRoutedClient(nil, \"\")\n\tif err != nil {\n\t\treturn err\n\t}\n\tif errors.Is(err, roster.ErrWrongPassphrase) {\n\t\terr = refuseIfWrite(cmd, err)\n\t}\n\treturn err\n}\n"
		},
		"V1e typed condition on another error, the refusal applied to the decrypt error": func(m map[string]string) {
			m["target.go"] = imp + "func resolveRoutedClient(cmd C, other error) error {\n\t_, err := pve.NewRoutedClient(nil, \"\")\n\tif errors.Is(other, roster.ErrWrongPassphrase) {\n\t\terr = refuseIfWrite(cmd, err)\n\t}\n\treturn err\n}\n"
		},
		"V1d refusal result discarded": func(m map[string]string) {
			m["target.go"] = imp + "func resolveRoutedClient(cmd C) error {\n\t_, err := pve.NewRoutedClient(nil, \"\")\n\tif errors.Is(err, roster.ErrWrongPassphrase) {\n\t\t_ = refuseIfWrite(cmd, err)\n\t}\n\treturn err\n}\n"
		},
		"a funnel that marks without the typed condition": func(m map[string]string) {
			m["target.go"] = imp + "func resolveRoutedClient(cmd C) error {\n\t_, err := pve.NewRoutedClient(nil, \"\")\n\tif err != nil {\n\t\terr = refuseIfWrite(cmd, err)\n\t}\n\treturn err\n}\n"
		},
	} {
		m := map[string]string{}
		for k, v := range funnels {
			m[k] = v
		}
		mutate(m)
		if bad := run(m); len(bad) == 0 {
			t.Errorf("%s: went unseen", name)
		}
	}
}

// G1: the roster's typed classification lives in ONE function. age's own
// Decrypt and NewScryptIdentity are called only in roster.DecryptString's
// funnel (and the harness secrets' own identities, which are not the roster
// passphrase); another package decrypting a roster secret directly would
// bypass the ErrWrongPassphrase typing.
func TestAgeDecrypt_OnlyTheTypedFunnelDecryptsARosterSecret(t *testing.T) {
	const ageImport = "filippo.io/age"
	res, err := NonTestReferences(Scope{
		Root:       "../..",
		AllowFiles: []string{"internal/roster/secrets.go", "internal/harnesssecrets/crypt.go"},
	}, []Target{{ImportPath: ageImport, Name: "Decrypt"}, {ImportPath: ageImport, Name: "NewScryptIdentity"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range res.Violations() {
		t.Errorf("age decryption outside the typed funnel: %s", v)
	}
	got := map[string]int{}
	for _, refs := range res.Refs {
		for _, r := range refs {
			got[fmt.Sprintf("%s|%s|%s", r.File, funcLabel(r.Func), r.Target.Name)]++
		}
	}
	want := map[string]int{
		"internal/roster/secrets.go|decryptString|Decrypt":           1,
		"internal/roster/secrets.go|decryptString|NewScryptIdentity": 1,
		"internal/harnesssecrets/crypt.go|open|Decrypt":              1,
	}
	for k, n := range got {
		if want[k] != n {
			t.Errorf("%s: found %d, want %d", k, n, want[k])
		}
	}
	for k := range want {
		if got[k] == 0 {
			t.Errorf("%s: not found (the guard is not looking at the site)", k)
		}
	}
}
