//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/suykerbuyk/pveforge/internal/roster"
)

// The terminal PROMPT source, through the whole CLI: pveforge is re-executed
// (cliChildEnv) with a real pseudo-terminal as stdin, stdout and stderr and as
// its controlling terminal, the prompt is answered over the master side, and
// the exit status and text are read. The passphrase source must not change the
// status or the text of a wrong passphrase (AC-F1.5): a wrong one typed at the
// prompt on a write verb is exit 4, as from the variable and the helper.

func exit4OpenPTY(t *testing.T) (master, slave *os.File) {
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

type syncOut struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncOut) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncOut) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// runOnPTY re-executes this binary as pveforge with args on a pty. answer, when
// non-empty, is typed once the prompt text appears. It returns the exit status
// and everything the terminal showed.
func runOnPTY(t *testing.T, answer string, args ...string) (code int, shown string) {
	t.Helper()
	master, slave := exit4OpenPTY(t)
	defer master.Close()
	raw, err := json.Marshal(cliChildSpec{Args: args})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), cliChildEnv+"="+string(raw), roster.PassphraseEnvVar+"=", roster.PassphraseCommandEnvVar+"=")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	slave.Close()
	out := &syncOut{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, err := master.Read(buf)
			out.Write(buf[:n])
			if err != nil {
				return
			}
		}
	}()
	typed := false
	waitc := make(chan error, 1)
	go func() { waitc <- cmd.Wait() }()
	deadline := time.After(20 * time.Second)
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case err := <-waitc:
			<-done
			code = 0
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			return code, out.String()
		case <-tick.C:
			if answer != "" && !typed && strings.Contains(out.String(), "passphrase") {
				typed = true
				if _, err := master.Write([]byte(answer + "\n")); err != nil {
					t.Fatal(err)
				}
			}
		case <-deadline:
			_ = cmd.Process.Kill()
			t.Fatalf("the child did not finish; the terminal showed %q", out.String())
		}
	}
}

// A wrong passphrase typed at the prompt: the same status and text as from the
// variable, on a sampled set across the verb families (a REST write, an
// access-family write, the plain constructor's storage write, the access
// constructor's own-refuse verb, a harness verb).
func TestExit4_AWrongPassphraseTypedAtThePromptIsExit4(t *testing.T) {
	for _, name := range []string{"vm set", "user ensure", "storage free-orphans", "acl enable-vm-destroy", "harness vm destroy"} {
		var row exit4Row
		for _, r := range exit4WriteRows() {
			if r.name == name {
				row = r
			}
		}
		t.Run(name, func(t *testing.T) {
			rp := earlyRoster(t)
			code, shown := runOnPTY(t, "definitely-wrong", row.args(rp)...)
			if code != 4 {
				t.Errorf("exit %d, want 4; the terminal showed %q", code, shown)
			}
			if !strings.Contains(shown, "Roster passphrase:") {
				t.Errorf("the prompt never appeared (%q): the cell is vacuous", shown)
			}
			if !strings.Contains(shown, "wrong roster passphrase") || !strings.Contains(shown, "check the roster passphrase source") || !strings.Contains(shown, row.target) {
				t.Errorf("text %q lacks the wrong-passphrase diagnostic", shown)
			}
			// the same text the variable source gives
			noLegacy(t)
			t.Setenv(roster.PassphraseEnvVar, "definitely-wrong")
			vcode, _, vstderr := runRootArgs(row.args(rp)...)
			if vcode != code || !strings.Contains(vstderr, "wrong roster passphrase") {
				t.Errorf("variable source: exit %d %q, prompt source exit %d", vcode, vstderr, code)
			}
		})
	}
	// A read verb typed at the same prompt stays 1.
	t.Run("vm get", func(t *testing.T) {
		rp := earlyRoster(t)
		code, shown := runOnPTY(t, "definitely-wrong", "vm", "get", "--roster", rp, "ins", "100")
		if code != 1 || !strings.Contains(shown, "wrong roster passphrase") {
			t.Errorf("exit %d, %q; want 1 and the wrong-passphrase text", code, shown)
		}
	})
}

// roster init resolves no passphrase from ANY source: on a terminal it never
// prompts (the prompt source of the whitelist witness).
func TestExit4_RosterInitNeverPromptsOnATerminal(t *testing.T) {
	rp := filepath.Join(t.TempDir(), "fresh.toml")
	code, shown := runOnPTY(t, "", "roster", "init", rp)
	if code != 0 {
		t.Errorf("exit %d: %q", code, shown)
	}
	if strings.Contains(strings.ToLower(shown), "passphrase") {
		t.Errorf("roster init mentioned a passphrase on a terminal: %q", shown)
	}
	if _, err := os.Stat(rp); err != nil {
		t.Errorf("roster init wrote nothing: %v", err)
	}
}
