//go:build !linux

package main

import "testing"

// runDumpableProbe: the dumpable flag is Linux-only (PR_SET_DUMPABLE); the
// probe's argument exists on every platform so testmain_test.go compiles.
func runDumpableProbe() int { return 1 }

func TestExec_X9_SetNotDumpableClearsTheFlag(t *testing.T) {
	t.Skip("PR_SET_DUMPABLE is Linux-only")
}
