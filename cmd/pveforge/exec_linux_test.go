//go:build linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"testing"

	"github.com/suykerbuyk/pveforge/internal/nodump"
)

// runDumpableProbe runs the production nodump.Set and prints the flag
// the kernel then reports for this process.
func runDumpableProbe() int {
	if err := nodump.Set(); err != nil {
		fmt.Println("error:", err)
		return 1
	}
	r, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_GET_DUMPABLE, 0, 0)
	if errno != 0 {
		fmt.Println("error:", errno)
		return 1
	}
	fmt.Println("dumpable:", r)
	return 0
}

func TestExec_X9_SetNotDumpableClearsTheFlag(t *testing.T) {
	out, err := exec.Command(os.Args[0], dumpableProbeArg).CombinedOutput()
	if err != nil || string(out) != "dumpable: 0\n" {
		t.Errorf("probe: %q, %v; want dumpable: 0", out, err)
	}
	// Anti-vacuity: a process that did not call it is dumpable.
	r, _, _ := syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_GET_DUMPABLE, 0, 0)
	if r != 1 {
		t.Errorf("this test process reports dumpable %d; the probe's 0 proves nothing", r)
	}
}
