//go:build linux

package roster

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// Linux-only tests of the passphrase helper: they need a pty (TIOCSPTLCK,
// TIOCGPTN), a raw rt_sigaction, or /proc/<pid>/stat. The platform-neutral
// tests stay in passphrase_command_test.go; TestRun_HelperIsItsOwnSessionLeader
// is here because it reads /proc.

// V2 / AC-4 "no tty": SUPPLEMENTARY end-to-end smoke test. The GUARD of the
// "own session" property is TestRun_HelperIsItsOwnSessionLeader, which is
// deterministic; this one shows the symptom on a real pty. The child is
// re-exec'd with a REAL controlling pty (session leader, Setctty), and the
// helper reads /dev/tty: with a controlling terminal it would stop on SIGTTIN
// until the deadline, without one it fails at once.
//
// WHY IT WAS FLAKY (measured): when the test process inherits SIGTTIN as
// IGNORED (SigIgn bit 21; some runners and job-control wrappers do this) the
// Go runtime keeps it ignored across the child's fork/exec, and a background
// helper's read of its controlling tty then returns EIO at once instead of
// stopping, so even a Setpgid-only helper "fails fast" and the mutant
// survives. The child below resets SIGTTIN to its default disposition (and
// proves it did) so the outcome no longer depends on the caller; if SIGTTIN
// is BLOCKED in the inherited mask the test skips visibly, because the
// symptom cannot be produced.
func TestRun_HelperHasNoControllingTerminal_Child(t *testing.T) {
	dir := os.Getenv("RPPS_PTY_CHILD")
	if dir == "" {
		t.Skip("child half of TestRun_HelperHasNoControllingTerminal")
	}
	passphraseCommandTimeout = 6 * time.Second
	resetSIGTTINToDefault(t)
	os.Setenv(PassphraseEnvVar, "")
	os.Setenv(PassphraseCommandEnvVar, filepath.Join(dir, "h.sh"))
	start := time.Now()
	_, err := ResolvePassphraseContext(context.Background(), filepath.Join(dir, "r.toml"))
	fmt.Fprintf(os.Stdout, "ERR %v\nRESULT elapsed=%d failed=%v timedout=%v\n", err, time.Since(start).Milliseconds(),
		errors.Is(err, ErrPassphraseCommandFailed), errors.Is(err, ErrPassphraseCommandTimedOut))
}

func TestRun_HelperHasNoControllingTerminal(t *testing.T) {
	master, slave := openTestPTY(t)
	defer master.Close()
	defer slave.Close()
	dir := t.TempDir()
	pidf := filepath.Join(dir, "pid")
	os.WriteFile(filepath.Join(dir, "h.sh"), []byte("#!/bin/sh\necho $$ > "+pidf+"\nread x </dev/tty || exit 9\necho tty-read-succeeded\n"), 0o700)
	cmd := exec.Command(os.Args[0], "-test.run=^TestRun_HelperHasNoControllingTerminal_Child$", "-test.v")
	cmd.Env = append(os.Environ(), "RPPS_PTY_CHILD="+dir)
	cmd.Stdin = slave // fd 0 becomes the child's controlling terminal
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Run(); err != nil {
		t.Fatalf("child: %v\n%s", err, out.String())
	}
	line := ""
	for _, l := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(l, "RESULT ") {
			line = l
		}
	}
	var ms int64
	var failed, timedout bool
	if _, err := fmt.Sscanf(line, "RESULT elapsed=%d failed=%t timedout=%t", &ms, &failed, &timedout); err != nil {
		t.Fatalf("no result line in child output:\n%s", out.String())
	}
	if !failed {
		t.Logf("child output:\n%s", out.String())
	}
	if !failed || timedout || ms > 3000 {
		t.Errorf("helper reading /dev/tty: failed=%v timedout=%v after %dms; want a fast ErrPassphraseCommandFailed (a stall to the deadline means it had the terminal)", failed, timedout, ms)
	}
	if !gone(pidFrom(t, pidf)) {
		t.Error("the helper survived")
	}
}

func openTestPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo-terminal: %v", err)
	}
	var unlock int32
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), syscall.TIOCSPTLCK, uintptr(unsafe.Pointer(&unlock))); e != 0 {
		t.Fatalf("unlock the pty: %v", e)
	}
	var n uint32
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), syscall.TIOCGPTN, uintptr(unsafe.Pointer(&n))); e != 0 {
		t.Fatalf("name the pty: %v", e)
	}
	slave, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	return master, slave
}

// resetSIGTTINToDefault undoes an inherited SIG_IGN for SIGTTIN with a raw
// rt_sigaction (the Go runtime leaves an inherited ignore in place, and the
// disposition survives into the helper's exec), then checks /proc/self/status.
func resetSIGTTINToDefault(t *testing.T) {
	t.Helper()
	const sigTTIN = 21
	var act struct {
		handler, flags, restorer uintptr
		mask                     uint64
	}
	if _, _, e := syscall.RawSyscall6(syscall.SYS_RT_SIGACTION, sigTTIN, uintptr(unsafe.Pointer(&act)), 0, 8, 0, 0); e != 0 {
		t.Fatalf("rt_sigaction(SIGTTIN, SIG_DFL): %v", e)
	}
	b, _ := os.ReadFile("/proc/self/status")
	for _, l := range strings.Split(string(b), "\n") {
		for _, f := range []string{"SigIgn:", "SigBlk:"} {
			if strings.HasPrefix(l, f) {
				v, _ := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(l, f)), 16, 64)
				if v&(1<<(sigTTIN-1)) != 0 {
					if f == "SigIgn:" {
						t.Fatalf("SIGTTIN is still ignored after the reset: %s", l)
					}
					t.Skipf("SIGTTIN is blocked in the inherited signal mask (%s): the SIGTTIN symptom cannot be produced here", l)
				}
			}
		}
	}
}

// statSessionPgrp returns session and process-group ids from /proc/<pid>/stat,
// parsed past the comm's closing paren (the comm may hold spaces and parens).
func statSessionPgrp(t *testing.T, pid string) (sid, pgrp int) {
	t.Helper()
	b, err := os.ReadFile("/proc/" + pid + "/stat")
	if err != nil {
		t.Fatal(err)
	}
	rest := strings.Fields(string(b[bytes.LastIndexByte(b, ')')+1:]))
	// rest[0]=state rest[1]=ppid rest[2]=pgrp rest[3]=session
	pg, e1 := strconv.Atoi(rest[2])
	sd, e2 := strconv.Atoi(rest[3])
	if e1 != nil || e2 != nil {
		t.Fatalf("cannot parse stat %q", b)
	}
	return sd, pg
}

// V7: the DETERMINISTIC guard of the helper's isolation. The helper reports
// its own pid and the session and group ids the kernel gives it: it must be a
// session leader (sid == pid, so it has no controlling terminal and cannot
// stop on SIGTTIN), in a session other than the caller's, and the leader of
// its own group (pgid == pid, so killGroup's -pid addresses it). A Setpgid-only
// helper fails (a) and (b); one with neither fails all three.
func TestRun_HelperIsItsOwnSessionLeader(t *testing.T) {
	rec := filepath.Join(t.TempDir(), "ids")
	// field 6 of /proc/$$/stat, after the comm's closing paren: $$ is the sh.
	h := writeHelper(t, fmt.Sprintf(`echo "$$ $(sed 's/^.*) //' /proc/$$/stat | cut -d' ' -f4) $(sed 's/^.*) //' /proc/$$/stat | cut -d' ' -f3)" > %s; echo pw`, rec))
	if _, err := runPassphraseCommand(context.Background(), h, "/x"); err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(readHelperFile(t, rec))
	if len(f) != 3 {
		t.Fatalf("helper report %q", f)
	}
	pid, _ := strconv.Atoi(f[0])
	sid, _ := strconv.Atoi(f[1])
	pgid, _ := strconv.Atoi(f[2])
	mySid, _ := statSessionPgrp(t, "self")
	if sid != pid {
		t.Errorf("helper sid=%d pid=%d: it is not a session leader (it can still have the caller's controlling terminal)", sid, pid)
	}
	if sid == mySid {
		t.Errorf("helper is in the caller's session %d", mySid)
	}
	if pgid != pid {
		t.Errorf("helper pgid=%d pid=%d: killGroup(-pid) would not address its group", pgid, pid)
	}
}
