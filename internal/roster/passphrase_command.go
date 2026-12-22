package roster

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode"
)

// PassphraseCommandEnvVar names the environment variable holding the
// passphrase source for a roster: ONE absolute path to an executable that
// is run with the canonical roster path as its only argument and prints the
// roster's passphrase on stdout. It is the per-roster alternative to
// PassphraseEnvVar, in the shape of git's credential helper or SSH_ASKPASS.
// The value is a command, not a secret.
const PassphraseCommandEnvVar = "PVEFORGE_ROSTER_PASSPHRASE_COMMAND"

// pvePasswordEnvName is cmd/pveforge's pvePasswordEnvVar, which this package
// cannot import. A cmd test pins the two equal.
const pvePasswordEnvName = "PVEFORGE_PVE_PASSWORD"

// NeverInheritedEnv is the one list of variables a child pveforge starts on
// the operator's behalf must never receive: both roster passphrase sources
// and the PAM password. `pveforge exec` strips exactly this list, and the
// passphrase helper's environment never carries it.
var NeverInheritedEnv = []string{PassphraseEnvVar, PassphraseCommandEnvVar, pvePasswordEnvName}

// Tunables, package vars so a test lowers them instead of sleeping 30 s.
var (
	// passphraseCommandTimeout bounds one helper run (the
	// sshexec.CommandTimeout precedent).
	passphraseCommandTimeout = 30 * time.Second
	// passphraseCommandCap is the most stdout a helper may print.
	passphraseCommandCap = 4096
)

// passphraseCommandObserver, when set, is called with the context a helper
// is about to run under, before anything is started: the cmd tests use it to
// observe that the write gate is still closed when the helper is resolved.
// passphraseBeforeSelect runs once the helper has started and before the
// runner waits on it: a test holds the runner there so the helper's exit and
// the deadline are both already due, which makes the precedence rule testable.
var (
	passphraseCommandObserver func(ctx context.Context)
	passphraseBeforeSelect    = func() {}
)

// SetPassphraseCommandObserverForTests installs fn as the observer and
// returns the function that restores the previous one; the same idiom as
// SetScryptWorkFactorForTests. Nothing in production calls it.
func SetPassphraseCommandObserverForTests(fn func(ctx context.Context)) (restore func()) {
	orig := passphraseCommandObserver
	passphraseCommandObserver = fn
	return func() { passphraseCommandObserver = orig }
}

// SetPassphraseCommandTimeoutForTests lowers the helper's deadline to d and
// returns the function that restores the value it had on entry, so a cmd test
// can drive the timeout refusal without sleeping 30 s. Nothing in production
// calls it.
func SetPassphraseCommandTimeoutForTests(d time.Duration) (restore func()) {
	orig := passphraseCommandTimeout
	passphraseCommandTimeout = d
	return func() { passphraseCommandTimeout = orig }
}

// passphraseSourceObserver, when set, is called once each time a passphrase
// resolution starts (both resolvers, ResolvePassphraseContext and
// ResolvePassphraseForWriteContext, enter resolveFromSources first), whatever
// source then answers: the variable, the helper, the prompt or nothing. The
// cmd tests use it to prove a verb's "no passphrase" refusal came from the
// resolver and not from an earlier refusal that prints the same words, and
// that a verb that must resolve none (roster init) never starts a resolution
// under ANY source: a witness that counted only the no-source refusal would be
// blind to a resolver the environment variable answers.
var passphraseSourceObserver func()

// SetPassphraseSourceObserverForTests installs fn as the observer and returns
// the function that restores the previous one. Nothing in production calls it.
func SetPassphraseSourceObserverForTests(fn func()) (restore func()) {
	orig := passphraseSourceObserver
	passphraseSourceObserver = fn
	return func() { passphraseSourceObserver = orig }
}

// Refusals of the helper path. Every message is FIXED: the helper's stdout
// and stderr are never quoted (instrument #16), and no wrapped error is an
// *exec.ExitError.
var (
	ErrPassphraseCommandUnusable    = errors.New("the roster passphrase command is unusable: it must be one absolute path to a regular executable that is not setuid, setgid or writable by group or other")
	ErrPassphraseCommandFailed      = errors.New("the roster passphrase command failed")
	ErrPassphraseCommandKilled      = errors.New("the roster passphrase command was killed by a signal")
	ErrPassphraseCommandEmpty       = errors.New("the roster passphrase command printed no passphrase")
	ErrPassphraseCommandBadOutput   = errors.New("the roster passphrase command printed more than one line, a control character, or more than the 4 KiB allowed")
	ErrPassphraseCommandNoStart     = errors.New("the roster passphrase command could not be started")
	ErrPassphraseCommandTimedOut    = errors.New("the roster passphrase command timed out")
	ErrPassphraseCommandInterrupted = errors.New("the roster passphrase command was interrupted")
	ErrRosterPathUnresolvable       = errors.New("the roster path cannot be resolved to a canonical path")
)

// timeoutError is a refusal that is also context.DeadlineExceeded.
type timeoutError struct{}

func (timeoutError) Error() string {
	return fmt.Sprintf("%s after %s", ErrPassphraseCommandTimedOut, passphraseCommandTimeout)
}
func (timeoutError) Is(t error) bool {
	return t == ErrPassphraseCommandTimedOut || t == context.DeadlineExceeded
}

type exitError struct{ code int }

func (e exitError) Error() string {
	return fmt.Sprintf("%s: exit status %d", ErrPassphraseCommandFailed, e.code)
}
func (e exitError) Is(t error) bool { return t == ErrPassphraseCommandFailed }

// CanonicalPath is the one spelling of a roster path every passphrase
// source sees: absolute, with every symlink resolved. A roster that does not
// exist yet (bootstrap's first write) keeps its base name under its
// canonical directory. A directory that cannot be resolved, or a dangling
// final symlink, is a refusal: there is no fallback to the typed string.
//
// The path is NEVER lexically cleaned before its symlinks are resolved:
// filepath.Abs would turn link/../x into the parent of the LINK, while the
// kernel (and so the loader's open) takes the parent of the link's TARGET.
// The working directory is prefixed textually, and filepath.EvalSymlinks
// resolves the rest with kernel semantics, ".." after a symlink included.
func CanonicalPath(p string) (string, error) {
	if p == "" {
		return "", ErrRosterPathUnresolvable
	}
	abs := p
	if !filepath.IsAbs(p) {
		wd, err := os.Getwd()
		if err != nil {
			return "", ErrRosterPathUnresolvable
		}
		abs = wd + string(filepath.Separator) + p
	}
	if _, lerr := os.Lstat(abs); lerr == nil {
		real, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return "", ErrRosterPathUnresolvable // dangling link, loop, unreadable dir
		}
		return real, nil
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return "", ErrRosterPathUnresolvable
	}
	// Absent roster: split the LAST component off textually, resolve the
	// directory string, join the base.
	i := strings.LastIndexByte(abs, filepath.Separator)
	dirStr, base := abs[:i], abs[i+1:]
	if base == "" || base == "." || base == ".." {
		return "", ErrRosterPathUnresolvable
	}
	if dirStr == "" {
		dirStr = string(filepath.Separator)
	}
	dir, err := filepath.EvalSymlinks(dirStr)
	if err != nil {
		return "", ErrRosterPathUnresolvable
	}
	return filepath.Join(dir, base), nil
}

// checkHelperExecutable returns the path to execute: command resolved
// through any symlinks, after the policy checks on the final target.
func checkHelperExecutable(command string) (string, error) {
	if !filepath.IsAbs(command) || filepath.Clean(command) != command {
		return "", ErrPassphraseCommandUnusable
	}
	real, err := filepath.EvalSymlinks(command) // refuses a loop
	if err != nil {
		return "", ErrPassphraseCommandUnusable
	}
	fi, err := os.Stat(real)
	if err != nil {
		return "", ErrPassphraseCommandUnusable
	}
	m := fi.Mode()
	if !m.IsRegular() || m.Perm()&0o111 == 0 || m&(os.ModeSetuid|os.ModeSetgid) != 0 || m.Perm()&0o022 != 0 {
		return "", ErrPassphraseCommandUnusable
	}
	return real, nil
}

// helperEnv is the allow-listed environment for the helper: PATH, HOME,
// USER, LANG, SSH_AUTH_SOCK and XDG_*, AGE_*, GPG_*, each copied only when
// present (an absent HOME stays absent), minus NeverInheritedEnv.
func helperEnv(environ []string) []string {
	never := map[string]bool{}
	for _, n := range NeverInheritedEnv {
		never[n] = true
	}
	var out []string
	for _, kv := range environ {
		name, _, ok := strings.Cut(kv, "=")
		if !ok || never[name] {
			continue
		}
		switch name {
		case "PATH", "HOME", "USER", "LANG", "SSH_AUTH_SOCK":
		default:
			if !strings.HasPrefix(name, "XDG_") && !strings.HasPrefix(name, "AGE_") && !strings.HasPrefix(name, "GPG_") {
				continue
			}
		}
		out = append(out, kv)
	}
	return out
}

type readResult struct {
	data     []byte
	overflow bool
	err      error
}

func killGroup(pid int) { _ = syscall.Kill(-pid, syscall.SIGKILL) }

// runPassphraseCommand is the ONE place pveforge starts a passphrase helper
// (pinned by a sourceguard test). The helper gets argv[1] = rosterArg, stdin
// /dev/null, stderr /dev/null, the allow-listed environment, and its own
// session and process group (it leads both), which is SIGKILLed whole on the
// deadline, on cancellation and at cap+1 bytes of stdout, and again once the
// helper has exited. That reaches every member of the group; it does NOT
// reach a descendant that calls setsid() (or setpgid) itself and so leaves
// the group: such a process is not killed and may outlive the call. If ctx ends before the helper is reaped the
// result is a refusal even when the helper exited 0.
func runPassphraseCommand(ctx context.Context, command, rosterArg string) (string, error) {
	if obs := passphraseCommandObserver; obs != nil {
		obs(ctx)
	}
	exe, err := checkHelperExecutable(command)
	if err != nil {
		return "", err
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		return "", ErrPassphraseCommandNoStart
	}
	defer pr.Close()

	runCtx, cancel := context.WithTimeout(ctx, passphraseCommandTimeout)
	defer cancel()

	cmd := exec.Command(exe, rosterArg) // the one spawn site
	cmd.Stdin = nil                     // /dev/null
	cmd.Stderr = nil                    // /dev/null
	cmd.Stdout = pw
	cmd.Env = helperEnv(os.Environ())
	// Its own SESSION (which also makes it a process group leader, so
	// killing -pid still reaches every member): the helper has NO controlling
	// terminal, so one that reads /dev/tty fails fast instead of stopping on
	// SIGTTIN in a background process group.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		pw.Close()
		return "", ErrPassphraseCommandNoStart
	}
	pw.Close()
	pid := cmd.Process.Pid

	capN := passphraseCommandCap
	readCh := make(chan readResult, 1)
	go func() {
		b, err := io.ReadAll(io.LimitReader(pr, int64(capN)+1))
		readCh <- readResult{data: b, overflow: len(b) > capN, err: err}
	}()
	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()

	passphraseBeforeSelect()
	reap := func() { killGroup(pid); <-waitCh }
	ctxErr := func() error {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			return timeoutError{}
		}
		return fmt.Errorf("%w: %w", ErrPassphraseCommandInterrupted, context.Cause(ctx))
	}

	var rd readResult
	haveRead := false
	var waitErr error
	for {
		select {
		case rd = <-readCh:
			if rd.overflow || rd.err != nil {
				reap()
				if rd.overflow {
					return "", ErrPassphraseCommandBadOutput
				}
				return "", ErrPassphraseCommandFailed
			}
			haveRead = true
			readCh = nil // EOF seen; now wait for exit
		case waitErr = <-waitCh:
			// The helper was reaped before ctx ended, or ctx ended too: a
			// deadline observed here wins over any exit status.
			// Wait has already reaped the helper. This kill is for a DESCENDANT
			// in the helper's group that outlived it holding the stdout pipe
			// (one that left the group with setsid() is out of reach). Safe enough: while any
			// member of the session/group is alive its pgid cannot be recycled
			// (the kernel keeps a pgid while a member exists), so -pid still
			// names our group. The residual window is the case where the last
			// member has already exited too: then there is nothing to kill, and
			// only a recycled id could be hit, which needs the pid space to wrap
			// between that exit and this line.
			killGroup(pid)
			if runCtx.Err() != nil {
				return "", ctxErr()
			}
			if !haveRead {
				rd = <-readCh
				if rd.overflow {
					return "", ErrPassphraseCommandBadOutput
				}
				if rd.err != nil {
					return "", ErrPassphraseCommandFailed
				}
			}
			return finishHelper(waitErr, rd.data)
		case <-runCtx.Done():
			reap()
			return "", ctxErr()
		}
	}
}

func finishHelper(waitErr error, out []byte) (string, error) {
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			if ee.ExitCode() < 0 {
				return "", ErrPassphraseCommandKilled
			}
			return "", exitError{ee.ExitCode()}
		}
		return "", ErrPassphraseCommandFailed
	}
	s := string(out)
	if strings.HasSuffix(s, "\r\n") {
		s = s[:len(s)-2]
	} else if strings.HasSuffix(s, "\n") {
		s = s[:len(s)-1]
	}
	if s == "" {
		return "", ErrPassphraseCommandEmpty
	}
	for _, r := range s {
		if unicode.IsControl(r) { // C0, DEL and C1 (U+0080-U+009F)
			return "", ErrPassphraseCommandBadOutput
		}
	}
	return s, nil
}

// resolveFromSources is the ONE funnel both resolvers use for the
// non-interactive sources, in this order: PVEFORGE_ROSTER_PASSPHRASE,
// PVEFORGE_ROSTER_PASSPHRASE_COMMAND. found is false when neither is set
// (the caller then prompts or refuses). A configured source that fails is an
// error and never falls through to the prompt. Nothing is cached: every call
// asks the source for the roster at path.
func resolveFromSources(ctx context.Context, path string) (pass string, found bool, err error) {
	if passphraseSourceObserver != nil {
		passphraseSourceObserver()
	}
	envPass, haveEnv := os.LookupEnv(PassphraseEnvVar)
	haveEnv = haveEnv && envPass != ""
	cmdv, haveCmd := os.LookupEnv(PassphraseCommandEnvVar)
	haveCmd = haveCmd && cmdv != ""
	if haveEnv {
		if haveCmd {
			fmt.Fprintf(os.Stderr, "notice: %s takes precedence over %s; the command was not run\n", PassphraseEnvVar, PassphraseCommandEnvVar)
		}
		return envPass, true, nil
	}
	if !haveCmd {
		return "", false, nil
	}
	canon, err := CanonicalPath(path)
	if err != nil {
		return "", true, err
	}
	pass, err = runPassphraseCommand(ctx, cmdv, canon)
	if err != nil {
		return "", true, err
	}
	return pass, true, nil
}

// errNoPassphraseSource is the refusal with no source and no terminal; it
// names every variable that would have supplied one.
func errNoPassphraseSource() error {
	return fmt.Errorf("no roster passphrase available: set %s or %s, or run interactively", PassphraseEnvVar, PassphraseCommandEnvVar)
}
