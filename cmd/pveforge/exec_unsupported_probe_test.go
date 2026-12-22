package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// unsupportedProbeExit is the status the NON-Linux dumpable probe stub reports.
// It lives in a file with no build tag so the assertion below runs on every OS,
// Linux included: the stub (exec_other_test.go, !linux) delegates to it, so a
// `return 0` here is RED on Linux, where the stub itself is not compiled.
// Nonzero is FAIL CLOSED: the probe cannot show the flag was cleared, so it must
// never report success.
func unsupportedProbeExit() int { return 1 }

func TestExec_UnsupportedDumpableProbeFailsClosed(t *testing.T) {
	if got := unsupportedProbeExit(); got == 0 {
		t.Fatalf("the unsupported-platform probe exits %d: it would report success without ever clearing or reading the dumpable flag", got)
	}
}

// The !linux stub must DELEGATE to unsupportedProbeExit. exec_other_test.go is
// not compiled on Linux, but it can be PARSED: the assertion is on its AST, not
// on its text (a name in a comment, or a stub that calls something else, must not
// pass). It FAILS, never skips, when the file, the function or the call is absent.
func TestExec_NonLinuxStubDelegatesToTheFailClosedProbe(t *testing.T) {
	if err := checkStubDelegates("exec_other_test.go", nil); err != nil {
		t.Fatal(err)
	}
}

// checkStubDelegates parses file (or src, when non-nil) and requires the func
// declaration runDumpableProbe() int whose body is EXACTLY
// `return unsupportedProbeExit()`.
func checkStubDelegates(file string, src any) error {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, file, src, 0)
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	var fn *ast.FuncDecl
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv == nil && fd.Name.Name == "runDumpableProbe" {
			fn = fd
		}
	}
	if fn == nil || fn.Body == nil {
		return fmt.Errorf("%s: no func runDumpableProbe declaration", file)
	}
	if len(fn.Body.List) != 1 {
		return fmt.Errorf("%s: runDumpableProbe has %d statements, want exactly one return", file, len(fn.Body.List))
	}
	ret, ok := fn.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return fmt.Errorf("%s: runDumpableProbe's body is not `return <call>`", file)
	}
	call, ok := ret.Results[0].(*ast.CallExpr)
	if !ok || len(call.Args) != 0 {
		return fmt.Errorf("%s: runDumpableProbe does not return a call of unsupportedProbeExit()", file)
	}
	if id, ok := call.Fun.(*ast.Ident); !ok || id.Name != "unsupportedProbeExit" {
		return fmt.Errorf("%s: runDumpableProbe returns a call of something other than unsupportedProbeExit", file)
	}
	return nil
}

// The matcher itself: each broken stub is rejected and the right one accepted.
func TestExec_StubMatcherRejectsEveryBrokenStub(t *testing.T) {
	const head = "//go:build !linux\n\npackage main\n\n"
	if err := checkStubDelegates("x.go", head+"func runDumpableProbe() int { return unsupportedProbeExit() }\n"); err != nil {
		t.Fatalf("control: the correct stub is rejected: %v", err)
	}
	for name, src := range map[string]string{
		"returns 0":                     head + "func runDumpableProbe() int { return 0 }\n",
		"the name only in a comment":    head + "// runDumpableProbe returns unsupportedProbeExit()\nfunc other() int { return unsupportedProbeExit() }\n",
		"calls a different function":    head + "func runDumpableProbe() int { return somethingElse() }\n",
		"the function is missing":       head + "var _ = unsupportedProbeExit\n",
		"the call only in a closure":    head + "func runDumpableProbe() int { f := func() int { return unsupportedProbeExit() }; _ = f; return 0 }\n",
		"call is selector-qualified":    head + "func runDumpableProbe() int { return x.unsupportedProbeExit() }\n",
		"call has an argument":          head + "func runDumpableProbe() int { return unsupportedProbeExit(1) }\n",
		"a statement before the return": head + "func runDumpableProbe() int { println(); return unsupportedProbeExit() }\n",
		"a method, not the function":    head + "func (T) runDumpableProbe() int { return unsupportedProbeExit() }\n",
	} {
		if err := checkStubDelegates("x.go", src); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := checkStubDelegates("does_not_exist_test.go", nil); err == nil {
		t.Error("a missing file was accepted (it must fail, not skip)")
	}
}
