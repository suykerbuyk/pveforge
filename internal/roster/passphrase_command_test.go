package roster

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// These tests run REAL helper scripts through the real resolver and runner;
// nothing replaces the resolver with a recorder (instrument #25). Every
// helper records an execution marker, so "the helper ran" is never inferred
// from success.

const canary = "S3CR3T-7f3a9c41d2e8"

// writeHelper writes an executable /bin/sh script and returns its path.
func writeHelper(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "helper.sh")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

// useHelper points the command variable at h and clears the legacy variable.
func useHelper(t *testing.T, h string) {
	t.Helper()
	t.Setenv(PassphraseCommandEnvVar, h)
	t.Setenv(PassphraseEnvVar, "")
}

func lowerTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	orig := passphraseCommandTimeout
	t.Cleanup(func() { passphraseCommandTimeout = orig })
	passphraseCommandTimeout = d
}

func readHelperFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// gone reports whether pid is dead (a zombie awaiting its reaper counts as dead).
func gone(pid int) bool {
	for i := 0; i < 100; i++ {
		b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		if err != nil || bytes.Contains(b, []byte(") Z ")) {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

func pidFrom(t *testing.T, p string) int {
	t.Helper()
	for i := 0; i < 100 && !exists(p); i++ {
		time.Sleep(20 * time.Millisecond)
	}
	n, err := strconv.Atoi(strings.TrimSpace(readHelperFile(t, p)))
	if err != nil {
		t.Fatalf("pid file %s: %v", p, err)
	}
	return n
}

// AC-1 (resolver level, M17): two resolutions in ONE process with different
// paths each get their own answer; a third path is refused; a cache of the
// first answer fails the second assertion.
func TestResolve_PerRosterAnswersInOneProcess(t *testing.T) {
	dir := t.TempDir()
	a, b, c := filepath.Join(dir, "a.toml"), filepath.Join(dir, "b.toml"), filepath.Join(dir, "c.toml")
	count := filepath.Join(dir, "count")
	h := writeHelper(t, fmt.Sprintf(`echo x >> %s
case "$1" in
 %s) echo pA;;
 %s) echo pB;;
 *) exit 3;;
esac`, count, a, b))
	useHelper(t, h)
	for _, tc := range []struct{ path, want string }{{a, "pA"}, {b, "pB"}, {a, "pA"}} {
		got, err := ResolvePassphraseContext(context.Background(), tc.path)
		if err != nil || got != tc.want {
			t.Fatalf("%s: %q, %v; want %q", tc.path, got, err, tc.want)
		}
	}
	if _, err := ResolvePassphraseContext(context.Background(), c); !errors.Is(err, ErrPassphraseCommandFailed) {
		t.Fatalf("a third roster: %v, want ErrPassphraseCommandFailed", err)
	}
	if n := strings.Count(readHelperFile(t, count), "x"); n != 4 {
		t.Errorf("helper ran %d times for 4 resolutions, want 4 (no cache)", n)
	}
}

// AC-2: no source, no terminal: refused naming BOTH variables, and no prompt.
func TestResolve_NoSourceNamesBothVariablesAndNeverPrompts(t *testing.T) {
	t.Setenv(PassphraseCommandEnvVar, "")
	t.Setenv(PassphraseEnvVar, "")
	reads := withPrompts(t, false)
	for _, f := range []func() (string, error){
		func() (string, error) { return ResolvePassphraseContext(context.Background(), "x.toml") },
		func() (string, error) { return ResolvePassphraseForWriteContext(context.Background(), "x.toml") },
	} {
		_, err := f()
		if err == nil || !strings.Contains(err.Error(), PassphraseEnvVar) || !strings.Contains(err.Error(), PassphraseCommandEnvVar) {
			t.Errorf("error %v, want one naming both variables", err)
		}
	}
	if *reads != 0 {
		t.Errorf("%d prompt reads, want 0", *reads)
	}
}

// AC-3 (M1, M2, M3): the legacy variable wins in BOTH resolvers and the
// helper is never run; the marker file proves it.
func TestResolve_LegacyVariableWinsAndHelperNeverRuns(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	h := writeHelper(t, "touch "+marker+"; echo wrong")
	useHelper(t, h)
	t.Setenv(PassphraseEnvVar, "right")
	for name, f := range map[string]func(context.Context, string) (string, error){
		"read":  ResolvePassphraseContext,
		"write": ResolvePassphraseForWriteContext,
	} {
		got, err := f(context.Background(), filepath.Join(t.TempDir(), "r.toml"))
		if err != nil || got != "right" {
			t.Errorf("%s: %q, %v; want right", name, got, err)
		}
		if exists(marker) {
			t.Fatalf("%s: the helper ran although %s is set", name, PassphraseEnvVar)
		}
	}
}

// F1's notice: both set prints one line on stderr and still does not run it.
func TestResolve_BothSetPrintsOneNotice(t *testing.T) {
	useHelper(t, writeHelper(t, "echo wrong"))
	t.Setenv(PassphraseEnvVar, "right")
	r, w, _ := os.Pipe()
	orig := os.Stderr
	os.Stderr = w
	_, err := ResolvePassphraseContext(context.Background(), "x.toml")
	os.Stderr = orig
	w.Close()
	var buf bytes.Buffer
	buf.ReadFrom(r)
	if err != nil || strings.Count(buf.String(), "\n") != 1 || !strings.HasPrefix(buf.String(), "notice: ") || !strings.Contains(buf.String(), PassphraseCommandEnvVar) {
		t.Errorf("err %v, stderr %q: want one notice line naming the command variable", err, buf.String())
	}
}

// AC-4: each failure row is a fixed refusal, carries no helper output, and
// never reaches the prompt (AC-10 b: the terminal is a real "terminal" here).
func TestResolve_HelperFailureRows(t *testing.T) {
	big := `head -c 10485760 /dev/zero | tr '\0' a`
	for _, tc := range []struct {
		name, body string
		want       error
		wantOK     string
	}{
		{"exit nonzero", `echo ` + canary + `; echo ` + canary + ` >&2; exit 7`, ErrPassphraseCommandFailed, ""},
		{"prints nothing", `exit 0`, ErrPassphraseCommandEmpty, ""},
		{"only a newline", `echo`, ErrPassphraseCommandEmpty, ""},
		{"trailing newline", `printf 'pA\n'`, nil, "pA"},
		{"trailing crlf", `printf 'pA\r\n'`, nil, "pA"},
		{"keeps other whitespace", `printf ' pA \n'`, nil, " pA "},
		{"embedded newline", `printf 'a\nb\n'`, ErrPassphraseCommandBadOutput, ""},
		{"control character", `printf 'a\tb\n'`, ErrPassphraseCommandBadOutput, ""},
		{"huge output", big, ErrPassphraseCommandBadOutput, ""},
		{"killed by signal", `kill -9 $$`, ErrPassphraseCommandKilled, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := withPrompts(t, true, "typed")
			useHelper(t, writeHelper(t, tc.body))
			got, err := ResolvePassphraseContext(context.Background(), filepath.Join(t.TempDir(), "r.toml"))
			if tc.want == nil {
				if err != nil || got != tc.wantOK {
					t.Fatalf("%q, %v; want %q", got, err, tc.wantOK)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("%v, want %v", err, tc.want)
			}
			if strings.Contains(err.Error(), canary) || strings.Contains(err.Error(), "aaaa") {
				t.Errorf("error carries helper output: %.80q", err.Error())
			}
			if *reads != 0 {
				t.Errorf("a prompt was attempted after a helper failure (%d reads)", *reads)
			}
		})
	}
}

// The helper's stderr and stdout never reach pveforge's own stderr or stdout.
func TestResolve_HelperOutputNeverLeaks(t *testing.T) {
	useHelper(t, writeHelper(t, `echo `+canary+` >&2; echo `+canary+`; exit 1`))
	r, w, _ := os.Pipe()
	orig := os.Stderr
	os.Stderr = w
	_, err := ResolvePassphraseContext(context.Background(), "x.toml")
	os.Stderr = orig
	w.Close()
	var buf bytes.Buffer
	buf.ReadFrom(r)
	if err == nil || strings.Contains(buf.String(), canary) || strings.Contains(err.Error(), canary) {
		t.Errorf("err %v, stderr %q: canary leaked", err, buf.String())
	}
}

// AC-4: a cap overflow kills at once, not at the timeout; the 5 KiB then
// close-stdout-then-sleep helper is the one a drain-then-wait runner fails.
func TestRun_CapOverflowKillsImmediately(t *testing.T) {
	lowerTimeout(t, 10*time.Second)
	pidf := filepath.Join(t.TempDir(), "pid")
	h := writeHelper(t, fmt.Sprintf(`echo $$ > %s; head -c 5000 /dev/zero | tr '\0' a; exec 1>&-; sleep 600`, pidf))
	start := time.Now()
	_, err := runPassphraseCommand(context.Background(), h, "/x")
	if !errors.Is(err, ErrPassphraseCommandBadOutput) {
		t.Fatalf("%v, want ErrPassphraseCommandBadOutput", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %v: it waited for the timeout instead of killing at cap+1", d)
	}
	if !gone(pidFrom(t, pidf)) {
		t.Error("the helper survived")
	}
}

// AC-4: a descendant holding stdout is killed with the group, and Wait does
// not hang on it.
func TestRun_GrandchildHoldingStdoutIsKilled(t *testing.T) {
	pidf := filepath.Join(t.TempDir(), "pid")
	h := writeHelper(t, fmt.Sprintf(`sleep 600 & echo $! > %s; echo pw`, pidf))
	start := time.Now()
	got, err := runPassphraseCommand(context.Background(), h, "/x")
	if err != nil || got != "pw" {
		t.Fatalf("%q, %v; want pw", got, err)
	}
	if time.Since(start) > 5*time.Second {
		t.Error("Wait hung on the grandchild")
	}
	if !gone(pidFrom(t, pidf)) {
		t.Error("the grandchild survived: only the direct child was killed")
	}
}

// AC-4: the timeout kills the whole group and is context.DeadlineExceeded.
func TestRun_TimeoutKillsTheGroup(t *testing.T) {
	lowerTimeout(t, 300*time.Millisecond)
	pidf := filepath.Join(t.TempDir(), "pid")
	h := writeHelper(t, fmt.Sprintf(`sleep 600 & echo $! > %s; wait`, pidf))
	start := time.Now()
	_, err := runPassphraseCommand(context.Background(), h, "/x")
	if !errors.Is(err, ErrPassphraseCommandTimedOut) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("%v, want the timeout refusal", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Error("the timeout did not bound the run")
	}
	if !gone(pidFrom(t, pidf)) {
		t.Error("the helper's child survived the timeout")
	}
}

// AC-4: the caller's cancellation kills the group, and is NOT reported as
// our timeout.
func TestRun_CancellationKillsTheGroup(t *testing.T) {
	pidf := filepath.Join(t.TempDir(), "pid")
	h := writeHelper(t, fmt.Sprintf(`sleep 600 & echo $! > %s; wait`, pidf))
	ctx, cancel := context.WithCancel(context.Background())
	go func() { pidFrom(t, pidf); cancel() }()
	_, err := runPassphraseCommand(ctx, h, "/x")
	if !errors.Is(err, ErrPassphraseCommandInterrupted) || !errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("%v, want the interrupted refusal wrapping context.Canceled", err)
	}
	if !gone(pidFrom(t, pidf)) {
		t.Error("the helper's child survived cancellation")
	}
}

// AC-4: the command policy, refused before any exec.
func TestRun_CommandPolicy(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	mk := func(name string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\ntouch "+marker+"\necho pw\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	l1, l2 := filepath.Join(dir, "l1"), filepath.Join(dir, "l2")
	os.Symlink(l2, l1)
	os.Symlink(l1, l2)
	good := mk("good", 0o755)
	link := filepath.Join(dir, "link")
	os.Symlink(good, link)
	for name, cmd := range map[string]string{
		"relative": "helper.sh", "dot-relative": "./good", "directory": dir, "missing": filepath.Join(dir, "nope"),
		"loop": l1, "setuid": mk("suid", 0o755|os.ModeSetuid), "setgid": mk("sgid", 0o755|os.ModeSetgid),
		"world-writable": mk("w777", 0o777), "group-writable": mk("g775", 0o775), "not executable": mk("noexec", 0o644),
		"unclean": dir + "/./good",
	} {
		if _, err := runPassphraseCommand(context.Background(), cmd, "/x"); !errors.Is(err, ErrPassphraseCommandUnusable) {
			t.Errorf("%s: %v, want ErrPassphraseCommandUnusable", name, err)
		}
	}
	if exists(marker) {
		t.Fatal("a refused command was executed")
	}
	// F5: a symlink to a good executable is fine.
	if got, err := runPassphraseCommand(context.Background(), link, "/x"); err != nil || got != "pw" {
		t.Errorf("symlinked helper: %q, %v; want pw", got, err)
	}
}

// AC-8 (M8): stdin is /dev/null, so a helper cannot take import-token's token.
func TestRun_StdinIsDevNull(t *testing.T) {
	// go test hands the binary /dev/null already, which would make an
	// inherited stdin look right: give the process a pipe instead.
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	origIn := os.Stdin
	os.Stdin = pr
	t.Cleanup(func() { os.Stdin = origIn; pr.Close(); pw.Close() })
	rec := filepath.Join(t.TempDir(), "fd0")
	h := writeHelper(t, fmt.Sprintf(`readlink /proc/self/fd/0 > %s; echo pw`, rec))
	if _, err := runPassphraseCommand(context.Background(), h, "/x"); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(readHelperFile(t, rec)); got != os.DevNull {
		t.Errorf("helper stdin = %q, want %s", got, os.DevNull)
	}
}

// AC-15 (M15, M20): the helper's environment, one assertion per predicate.
func TestRun_HelperEnvironment(t *testing.T) {
	run := func(t *testing.T) map[string]string {
		rec := filepath.Join(t.TempDir(), "env")
		h := writeHelper(t, fmt.Sprintf(`env > %s; echo pw`, rec))
		if _, err := runPassphraseCommand(context.Background(), h, "/x"); err != nil {
			t.Fatal(err)
		}
		m := map[string]string{}
		for _, kv := range strings.Split(readHelperFile(t, rec), "\n") {
			if k, v, ok := strings.Cut(kv, "="); ok {
				m[k] = v
			}
		}
		return m
	}
	t.Setenv("HOME", "/h/set")
	t.Setenv("AGE_IDENTITY_FILE", "/id/a")
	t.Setenv("GPG_TTY", "/dev/x")
	t.Setenv("XDG_RUNTIME_DIR", "/run/u")
	t.Setenv("SSH_AUTH_SOCK", "/s")
	t.Setenv("FOO", "bar")
	t.Setenv(PassphraseEnvVar, "x")
	t.Setenv(PassphraseCommandEnvVar, "/h")
	t.Setenv(pvePasswordEnvName, "pw")
	env := run(t)
	for k, v := range map[string]string{"HOME": "/h/set", "AGE_IDENTITY_FILE": "/id/a", "GPG_TTY": "/dev/x", "XDG_RUNTIME_DIR": "/run/u", "SSH_AUTH_SOCK": "/s", "PATH": os.Getenv("PATH")} {
		if env[k] != v {
			t.Errorf("%s = %q, want %q", k, env[k], v)
		}
	}
	for _, k := range []string{"FOO", PassphraseEnvVar, PassphraseCommandEnvVar, pvePasswordEnvName} {
		if _, ok := env[k]; ok {
			t.Errorf("%s reached the helper", k)
		}
	}
	os.Unsetenv("HOME")
	if _, ok := run(t)["HOME"]; ok {
		t.Error("HOME was synthesized although the caller had none")
	}
}

// NeverInheritedEnv is the one list: it holds all three names.
func TestNeverInheritedEnvHoldsTheThreeNames(t *testing.T) {
	got := strings.Join(NeverInheritedEnv, " ")
	for _, n := range []string{"PVEFORGE_ROSTER_PASSPHRASE", "PVEFORGE_ROSTER_PASSPHRASE_COMMAND", "PVEFORGE_PVE_PASSWORD"} {
		if !strings.Contains(got, n) {
			t.Errorf("%s missing from %v", n, NeverInheritedEnv)
		}
	}
}

// AC-11 (M9, M19): every spelling of one roster reaches the helper as the
// same canonical argument; a newline basename is one byte-exact element; a
// dangling link is refused and the helper not run.
func TestResolve_CanonicalPathArgument(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(root, "d", "R.toml")
	os.MkdirAll(filepath.Dir(real), 0o755)
	os.WriteFile(real, []byte(""), 0o600)
	os.Symlink(real, filepath.Join(root, "L"))
	os.Symlink(filepath.Join(root, "d"), filepath.Join(root, "D2"))
	rec := filepath.Join(t.TempDir(), "arg")
	h := writeHelper(t, fmt.Sprintf(`printf '%%s' "$1" > %s; echo pw`, rec))
	useHelper(t, h)
	wd, _ := os.Getwd()
	t.Cleanup(func() { os.Chdir(wd) })
	os.Chdir(filepath.Join(root, "d"))
	rel, _ := filepath.Rel(filepath.Join(root, "d"), real)
	for name, spelling := range map[string]string{
		"relative": rel, "dot": "./R.toml", "dotdot": "../d/R.toml", "absolute": real,
		"symlink": filepath.Join(root, "L"), "symlinked parent": filepath.Join(root, "D2", "R.toml"),
	} {
		os.Remove(rec)
		if _, err := ResolvePassphraseContext(context.Background(), spelling); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := readHelperFile(t, rec); got != real {
			t.Errorf("%s: helper got %q, want %q", name, got, real)
		}
	}
	// absent roster: canonical dir + base
	os.Remove(rec)
	if _, err := ResolvePassphraseContext(context.Background(), filepath.Join(root, "D2", "new.toml")); err != nil {
		t.Fatal(err)
	}
	if got, want := readHelperFile(t, rec), filepath.Join(root, "d", "new.toml"); got != want {
		t.Errorf("absent roster: %q, want %q", got, want)
	}
	// newline basename, one element; and a typed leading "-" stays absolute
	nl := filepath.Join(root, "d", "a\nb.toml")
	os.WriteFile(nl, nil, 0o600)
	if _, err := ResolvePassphraseContext(context.Background(), nl); err != nil || readHelperFile(t, rec) != nl {
		t.Errorf("newline basename: %v, got %q", err, readHelperFile(t, rec))
	}
	os.Mkdir(filepath.Join(root, "d", "-x"), 0o755)
	if _, err := ResolvePassphraseContext(context.Background(), "-x/R.toml"); err != nil || !strings.HasPrefix(readHelperFile(t, rec), "/") {
		t.Errorf("typed -x/R.toml: %v, argument %q is not absolute", err, readHelperFile(t, rec))
	}
	// dangling link: refused, helper not run
	os.Symlink(filepath.Join(root, "missing"), filepath.Join(root, "dangling"))
	os.Remove(rec)
	if _, err := ResolvePassphraseContext(context.Background(), filepath.Join(root, "dangling")); !errors.Is(err, ErrRosterPathUnresolvable) || exists(rec) {
		t.Errorf("dangling link: %v, helper ran=%v; want ErrRosterPathUnresolvable and no run", err, exists(rec))
	}
}

// AC-10 (d): a helper-sourced passphrase is taken as given by the write
// resolver (no double prompt), and a failing helper never prompts.
func TestResolveForWrite_HelperTakenAsGiven(t *testing.T) {
	reads := withPrompts(t, true, "x", "x")
	useHelper(t, writeHelper(t, "echo pw"))
	got, err := ResolvePassphraseForWriteContext(context.Background(), filepath.Join(t.TempDir(), "new.toml"))
	if err != nil || got != "pw" || *reads != 0 {
		t.Errorf("%q, %v after %d prompt reads; want pw and none", got, err, *reads)
	}
	reads = withPrompts(t, true, "x", "x")
	useHelper(t, writeHelper(t, "exit 1"))
	if _, err := ResolvePassphraseForWriteContext(context.Background(), "new.toml"); !errors.Is(err, ErrPassphraseCommandFailed) || *reads != 0 {
		t.Errorf("%v after %d reads; want a refusal and no prompt", err, *reads)
	}
}

// Nothing in the process environment or argv holds the passphrase while the
// helper runs or after it returns (AC-5).
func TestRun_SecretNeverInEnvironOrArgv(t *testing.T) {
	rec := filepath.Join(t.TempDir(), "rec")
	h := writeHelper(t, fmt.Sprintf(`cat /proc/$$/environ /proc/$$/cmdline > %s; echo %s`, rec, canary))
	got, err := runPassphraseCommand(context.Background(), h, "/x")
	if err != nil || got != canary {
		t.Fatalf("%q, %v", got, err)
	}
	for _, kv := range os.Environ() { // os.Setenv does not show in /proc/self/environ
		if strings.Contains(kv, canary) {
			t.Error("the passphrase was parked in pveforge's environment")
		}
	}
	if strings.Contains(readHelperFile(t, rec), canary) {
		t.Error("the helper's own environ/cmdline held the passphrase")
	}
	env, _ := os.ReadFile("/proc/self/environ")
	cmdl, _ := os.ReadFile("/proc/self/cmdline")
	if bytes.Contains(env, []byte(canary)) || bytes.Contains(cmdl, []byte(canary)) {
		t.Error("pveforge's own environ/cmdline held the passphrase")
	}
	_ = syscall.SIGKILL
}

// AC-4: more than the cap with stdout STILL OPEN and the helper asleep: the
// read stops at cap+1 and the group is killed then, not at the timeout (an
// unbounded read would wait for an EOF that never comes).
func TestRun_CapOverflowWithStdoutOpen(t *testing.T) {
	lowerTimeout(t, 10*time.Second)
	pidf := filepath.Join(t.TempDir(), "pid")
	h := writeHelper(t, fmt.Sprintf(`echo $$ > %s; head -c 5000 /dev/zero | tr '\0' a; sleep 600`, pidf))
	start := time.Now()
	_, err := runPassphraseCommand(context.Background(), h, "/x")
	if !errors.Is(err, ErrPassphraseCommandBadOutput) {
		t.Fatalf("%v, want ErrPassphraseCommandBadOutput", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %v: the read did not stop at cap+1", d)
	}
	if !gone(pidFrom(t, pidf)) {
		t.Error("the helper survived")
	}
}

// AC-4 exit-0-at-the-deadline: when the deadline has passed before the
// runner looks, a helper that exited 0 with a valid passphrase is still a
// refusal. The hook holds the runner past the deadline, so the helper's exit
// and the deadline are both due when it waits; the select then picks either
// at random, so the run repeats until a skipped check would have shown.
func TestRun_ExitZeroAtTheDeadlineIsARefusal(t *testing.T) {
	lowerTimeout(t, 100*time.Millisecond)
	orig := passphraseBeforeSelect
	t.Cleanup(func() { passphraseBeforeSelect = orig })
	passphraseBeforeSelect = func() { time.Sleep(400 * time.Millisecond) }
	h := writeHelper(t, "echo pw")
	for i := 0; i < 12; i++ {
		got, err := runPassphraseCommand(context.Background(), h, "/x")
		if err == nil || got != "" {
			t.Fatalf("run %d: %q, %v; want a refusal (the deadline passed before the exit was read)", i, got, err)
		}
	}
}

// V1 (R1): the canonical argument identifies the SAME file the loader's
// open() reaches, for a path that goes through a symlink and then "..".
func TestCanonicalPath_SymlinkThenDotDotIsTheFileTheOSOpens(t *testing.T) {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	real := filepath.Join(root, "real")
	sub := filepath.Join(real, "sub")
	os.MkdirAll(sub, 0o755)
	os.WriteFile(filepath.Join(real, "roster.toml"), []byte("real"), 0o600)
	os.WriteFile(filepath.Join(root, "roster.toml"), []byte("decoy"), 0o600)
	link := filepath.Join(root, "link")
	if err := os.Symlink(sub, link); err != nil {
		t.Fatal(err)
	}
	// existing: link/../roster.toml is real/roster.toml (the target's parent)
	typed := link + "/../roster.toml"
	got, err := CanonicalPath(typed)
	if err != nil {
		t.Fatal(err)
	}
	f1, _ := os.Open(typed)
	defer f1.Close()
	f2, err := os.Open(got)
	if err != nil {
		t.Fatal(err)
	}
	defer f2.Close()
	s1, _ := f1.Stat()
	s2, _ := f2.Stat()
	if !os.SameFile(s1, s2) || got != filepath.Join(real, "roster.toml") {
		t.Errorf("existing: canonical %q is not the file %q opens (want %q)", got, typed, filepath.Join(real, "roster.toml"))
	}
	// relative spelling through the same link
	wd, _ := os.Getwd()
	t.Cleanup(func() { os.Chdir(wd) })
	os.Chdir(root)
	if got2, err := CanonicalPath("link/../roster.toml"); err != nil || got2 != got {
		t.Errorf("relative: %q, %v; want %q", got2, err, got)
	}
	// absent (bootstrap): link/../new.toml would be created in real/
	absent, err := CanonicalPath(link + "/../new.toml")
	if err != nil || absent != filepath.Join(real, "new.toml") {
		t.Errorf("absent: %q, %v; want %q", absent, err, filepath.Join(real, "new.toml"))
	}
	if fw, err := os.Create(link + "/../new.toml"); err == nil {
		fw.Close()
		a, _ := os.Stat(absent)
		b, _ := os.Stat(link + "/../new.toml")
		if !os.SameFile(a, b) {
			t.Error("absent: the file the OS created is not at the canonical path")
		}
	} else {
		t.Fatal(err)
	}
	// dangling: link2 -> missing, then ..
	os.Symlink(filepath.Join(root, "missing"), filepath.Join(root, "dangle"))
	if _, err := CanonicalPath(filepath.Join(root, "dangle") + "/../x.toml"); !errors.Is(err, ErrRosterPathUnresolvable) {
		t.Errorf("dangling then ..: %v, want ErrRosterPathUnresolvable", err)
	}
	if _, err := CanonicalPath(filepath.Join(root, "dangle")); !errors.Is(err, ErrRosterPathUnresolvable) {
		t.Errorf("dangling final: %v", err)
	}
}

// V4 (R6): an empty path is refused and the helper does NOT run.
func TestResolve_EmptyPathIsRefusedAndTheHelperDoesNotRun(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	useHelper(t, writeHelper(t, "touch "+marker+"; echo pw"))
	if _, err := CanonicalPath(""); !errors.Is(err, ErrRosterPathUnresolvable) {
		t.Errorf("CanonicalPath(\"\"): %v", err)
	}
	for name, f := range map[string]func(context.Context, string) (string, error){"read": ResolvePassphraseContext, "write": ResolvePassphraseForWriteContext} {
		if _, err := f(context.Background(), ""); !errors.Is(err, ErrRosterPathUnresolvable) {
			t.Errorf("%s resolver, empty path: %v", name, err)
		}
	}
	if exists(marker) {
		t.Fatal("the helper ran for an empty path")
	}
}

// V3 (R3): Unicode control characters (C1 included) are refused; a printable
// non-ASCII passphrase is accepted.
func TestRun_UnicodeControlClassification(t *testing.T) {
	for name, body := range map[string]string{"U+0085": `printf 'a\302\205b\n'`, "U+009F": `printf 'a\302\237b\n'`, "U+0080": `printf '\302\200\n'`} {
		if _, err := runPassphraseCommand(context.Background(), writeHelper(t, body), "/x"); !errors.Is(err, ErrPassphraseCommandBadOutput) {
			t.Errorf("%s: %v, want ErrPassphraseCommandBadOutput", name, err)
		}
	}
	got, err := runPassphraseCommand(context.Background(), writeHelper(t, `printf 'p\303\244ssw\303\266rd\n'`), "/x")
	if err != nil || got != "pässwörd" {
		t.Errorf("printable non-ASCII: %q, %v; want pässwörd", got, err)
	}
}
