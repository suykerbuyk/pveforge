//go:build !linux

package main

import "testing"

// runDumpableProbe: the dumpable flag is Linux-only (PR_SET_DUMPABLE); the
// probe's argument exists on every platform so testmain_test.go compiles.
func runDumpableProbe() int { return unsupportedProbeExit() }

func TestExec_X9_SetNotDumpableClearsTheFlag(t *testing.T) {
	t.Skip("PR_SET_DUMPABLE is Linux-only")
}

// Where the stub is compiled, the probe must FAIL CLOSED (nonzero), not only be
// skipped. (Linux also covers it: see exec_unsupported_probe_test.go.)
func TestExec_X9_UnsupportedProbeFailsClosed(t *testing.T) {
	if runDumpableProbe() == 0 {
		t.Fatal("the unsupported-platform dumpable probe exits 0")
	}
}
