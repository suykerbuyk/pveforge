package roster

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"
	"golang.org/x/term"
)

// scryptWorkFactorOverride, when non-zero, is the scrypt work factor (log2 N)
// EncryptString writes instead of age's own default. Zero means "leave age's
// default alone", which is exactly what EncryptString did before this seam
// existed, by never calling SetWorkFactor at all — so production behaviour is
// unchanged by construction, not merely by intent.
//
// WHY THIS EXISTS. age's default work factor is 18, which costs about 0.8s
// per derivation on this project's reference host and about 6.3s under the
// race detector. internal/bootstrap's tests perform 79 derivations and
// internal/roster's 35, which between them set `make test`'s wall clock.
// Neither package can be fixed by a _test.go fixture, because more than half
// of those derivations happen inside production code under test. Only a
// production-side seam reaches them.
//
// WHY THAT IS SAFE. Four layers, and each has a mutant in
// internal/roster/kdf_seam_test.go and kdf_guard_test.go that must kill it:
// the runtime gate below; a module-wide static guard that forbids every name
// involved outside this one file; kdf_guard_test.go pinning EncryptString's
// output at exactly 18 over a table of inputs; and the blast radius, which is
// ciphertext a test writes into its own t.TempDir() and nothing else.
//
// WHAT THOSE FOUR LAYERS DO NOT COVER. They are not exhaustive, and the gap
// below was MEASURED rather than reasoned about — a guarantee stated without
// its limit is worth less than no guarantee, because the next reader budgets
// against it.
//
// What they do buy: no ORDINARY Go reference to this variable, to
// SetScryptWorkFactorForTests, or to setScryptWorkFactor survives in a
// non-test file. The static guard walks every non-test file in the module
// and matches bare identifiers and qualified selectors, resolving the
// qualifier through each file's own imports — so renaming the import, or
// reaching the var from a second file in this package, is caught. That was
// attacked across seven vectors during review; six were blocked.
//
// What they do not buy: a deliberate //go:linkname defeats all four. A
// non-test file anywhere else in the module that imports unsafe and writes
//
//	//go:linkname knob github.com/suykerbuyk/pveforge/internal/roster.scryptWorkFactorOverride
//	var knob int
//
// can then assign knob and lower the work factor in a binary built by
// `go build`. Measured: go build rc=0, the resulting binary emits scrypt
// logN 10, and TestSeam_NoProductionReferences, go vet and make lint are all
// rc=0. The runtime gate never fires because neither setter is ever called;
// the static guard never fires because the directive is a COMMENT, which no
// AST walk sees, and `import _ "unsafe"` binds no identifier to match on.
//
// Two things bound that, and both were executed rather than assumed:
//
//   - Naming the local alias scryptWorkFactorOverride IS caught. The guard
//     matches the alias declaration itself as a bare identifier, so the lazy
//     form of this evasion fails and the working one has to rename the alias
//     on purpose.
//   - kdf_guard_test.go still catches it whenever the offending file lands in
//     a package that internal/roster's own test binary links, because that
//     guard observes the process it runs in: it reports
//     "scryptWorkFactorOverride = 10 at rest, want 0". The escape therefore
//     needs BOTH a renamed alias AND a package outside that test binary, such
//     as a cmd/.
//
// No AST-based guard can close that, so a fifth layer does it at the text
// level: sourceguard.DirectiveEvasions, run over the whole module by
// internal/sourceguard's TestModule_NoDirectiveEvasions, reads every
// non-test file as bytes and refuses ANY //go:linkname directive, any import
// of "unsafe", and any non-Go source (assembly can write this variable with
// no directive at all) — whatever they name, and under any build tag. The
// escaping case above (a renamed alias, outside internal/roster's test
// binary) now fails that test by name.
//
// What that fifth layer does not buy, stated for the same reason: it covers
// this module's own tree only. A dependency could //go:linkname into this
// package without importing it; the module guard pins which dependencies
// exist, and scanning the module cache is a separate decision
// (pveforge-golinkname-defeats-source-guards).
var scryptWorkFactorOverride = 0

// SetScryptWorkFactorForTests lowers the scrypt work factor EncryptString
// writes, process-wide, restoring the previous value via the returned func
// (call it, typically via t.Cleanup or a TestMain, once the test is done).
//
// It PANICS unless called from a binary built by `go test`, so the seam is
// inert in a shipped pveforge no matter who calls it.
// internal/roster/testdata/weakprobe is a non-test `package main` that calls
// it, and TestSeam_WeakProbeIsRejectedOutsideATestBinary runs that probe with
// `go run` and requires it to die — because a gate nobody has watched refuse
// has not been shown to refuse.
//
// Production code must never call this. That is not left to convention:
// TestSeam_NoProductionReferences forbids this name, setScryptWorkFactor,
// scryptWorkFactorOverride, any SetWorkFactor selector and
// age.NewScryptRecipient in every non-test file in the module except this
// one.
//
// Not safe for two test packages to use concurrently — it mutates
// process-wide state with no locking, matching pve.SetSSHPortForIntegrationTests,
// whose caveat and shape this deliberately copies. Each
// package's tests run in their own process, so the hazard is only ever
// intra-package: the module's no-parallel pin
// (internal/sourceguard/noparallel_guard_test.go) holds that no package using
// it calls t.Parallel.
//
// COST OF THE testing IMPORT, measured rather than asserted, because
// "production code imports testing" is the kind of thing a later reader
// reverts on reflex: the pveforge binary grows 10,860 bytes, from 18,526,958
// to 18,537,818 (0.06%). It adds testing and runtime/trace to the binary's
// dependency graph; flag and regexp were already there. No test.* flags
// appear in `pveforge --help`, and the binary contains no "test.v" string,
// because testing.Init is never called outside a test binary.
func SetScryptWorkFactorForTests(logN int) (restore func()) {
	return setScryptWorkFactor(logN, testing.Testing())
}

// setScryptWorkFactor holds the whole decision, with the "am I in a test
// binary" answer PASSED IN rather than read, for one reason: the refusal
// branch is then reachable from an ordinary in-process test, so it is covered
// by the suite rather than only by a subprocess whose coverage the profile
// never sees. A gate weakened to make coverage green is not a gate, and a
// gate with no coverage at all is not one either.
//
// The subprocess probe still earns its place: it is the only thing that
// proves testing.Testing() really is false in a non-test binary, which no
// in-process test can show.
func setScryptWorkFactor(logN int, inTestBinary bool) (restore func()) {
	if !inTestBinary {
		panic("roster: SetScryptWorkFactorForTests called outside a test binary")
	}
	// age.SetWorkFactor panics outside [1,30] with a message that names
	// neither this function nor the caller; 0 would silently mean "no
	// override" given the sentinel above; and anything above 20 is slower
	// than production, which no test wants. 18 stays legal so a test can
	// pin production's own value explicitly.
	if logN < 1 || logN > 20 {
		panic(fmt.Sprintf("roster: SetScryptWorkFactorForTests: logN %d out of range [1,20]", logN))
	}
	orig := scryptWorkFactorOverride
	scryptWorkFactorOverride = logN
	return func() { scryptWorkFactorOverride = orig }
}

// EncryptString encrypts plaintext with a scrypt (passphrase-based) age
// recipient and returns ASCII-armored ciphertext, suitable for embedding
// verbatim as a TOML multi-line literal string value.
func EncryptString(plaintext []byte, passphrase string) (string, error) {
	recipient, err := age.NewScryptRecipient(passphrase)
	if err != nil {
		return "", fmt.Errorf("build scrypt recipient: %w", err)
	}
	// The only SetWorkFactor call in non-test code in this module, and the
	// static guard in kdf_seam_test.go pins that. Guarded by != 0 rather
	// than by a bool so the zero value IS the production configuration:
	// dropping the condition calls SetWorkFactor(0), which age refuses.
	if scryptWorkFactorOverride != 0 {
		recipient.SetWorkFactor(scryptWorkFactorOverride)
	}

	var buf bytes.Buffer
	aw := armor.NewWriter(&buf)
	w, err := age.Encrypt(aw, recipient)
	if err != nil {
		return "", fmt.Errorf("start age encryption: %w", err)
	}
	if _, err := w.Write(plaintext); err != nil {
		return "", fmt.Errorf("write plaintext: %w", err)
	}
	if err := w.Close(); err != nil {
		return "", fmt.Errorf("finalize age stream: %w", err)
	}
	if err := aw.Close(); err != nil {
		return "", fmt.Errorf("finalize armor: %w", err)
	}
	return buf.String(), nil
}

// DecryptOutcome is what one DecryptString call came to, as the test
// observer sees it.
type DecryptOutcome string

const (
	// DecryptOK: the secret opened.
	DecryptOK DecryptOutcome = "ok"
	// DecryptRejected: age answered age.ErrIncorrectIdentity, so the
	// passphrase does not open this secret (ErrWrongPassphrase).
	DecryptRejected DecryptOutcome = "rejected"
	// DecryptFailed: any other failure (a corrupt or truncated secret, an
	// empty passphrase): NOT a wrong passphrase.
	DecryptFailed DecryptOutcome = "failed"
)

// decryptObserver, when set, is called once per DecryptString with the
// ciphertext it was given and what became of it. The cmd tests use it to prove
// a verb REACHED the decrypt of its own target (a refusal that printed the
// same words earlier fires it zero times).
var decryptObserver func(armored string, outcome DecryptOutcome)

// SetDecryptObserverForTests installs fn as the observer and returns the
// function that restores the previous one; the same idiom as
// SetPassphraseCommandObserverForTests. Nothing in production calls it.
func SetDecryptObserverForTests(fn func(armored string, outcome DecryptOutcome)) (restore func()) {
	orig := decryptObserver
	decryptObserver = fn
	return func() { decryptObserver = orig }
}

// DecryptString reverses EncryptString. A passphrase that does not open the
// secret is ErrWrongPassphrase, and ONLY that: age's own verdict
// age.ErrIncorrectIdentity is the one the error is typed on, so a truncated,
// garbled or empty secret, an empty passphrase and a corrupt payload keep
// their plain errors. Both stay reachable (errors.Is finds ErrWrongPassphrase
// and age.ErrIncorrectIdentity). Known limit of age, not of this code: a
// corrupted wrapped-key line of the scrypt stanza, and a valid ciphertext
// sealed for another recipient type, are indistinguishable from a wrong
// passphrase.
func DecryptString(armored string, passphrase string) ([]byte, error) {
	out, outcome, err := decryptString(armored, passphrase)
	if decryptObserver != nil {
		decryptObserver(armored, outcome)
	}
	return out, err
}

func decryptString(armored string, passphrase string) ([]byte, DecryptOutcome, error) {
	identity, err := age.NewScryptIdentity(passphrase)
	if err != nil {
		return nil, DecryptFailed, fmt.Errorf("build scrypt identity: %w", err)
	}
	ar := armor.NewReader(strings.NewReader(armored))
	r, err := age.Decrypt(ar, identity)
	if errors.Is(err, age.ErrIncorrectIdentity) {
		return nil, DecryptRejected, fmt.Errorf("decrypt: %w: %w", ErrWrongPassphrase, err)
	}
	if err != nil {
		return nil, DecryptFailed, fmt.Errorf("decrypt: %w", err)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		return nil, DecryptFailed, fmt.Errorf("read decrypted plaintext: %w", err)
	}
	return out, DecryptOK, nil
}

// ResolvePassphraseContext resolves the passphrase of the roster at path:
// PVEFORGE_ROSTER_PASSPHRASE, else the helper named by
// PVEFORGE_ROSTER_PASSPHRASE_COMMAND (run with the roster's canonical path),
// else an interactive terminal prompt, else an error. It errors rather than
// hanging when none is available, so pveforge stays safe to invoke from
// scripts, cron, and CI. A configured source that fails is a refusal: it
// never falls through to the prompt. ctx ends the helper and the prompt: a
// signal at the prompt restores the terminal and returns ErrPromptInterrupted.
func ResolvePassphraseContext(ctx context.Context, path string) (string, error) {
	if pass, found, err := resolveFromSources(ctx, path); found || err != nil {
		return pass, err
	}
	fd := int(os.Stdin.Fd())
	if !stdinIsTerminal(fd) {
		return "", errNoPassphraseSource()
	}
	return promptPassphrase(ctx, fd, "Roster passphrase: ", "roster passphrase")
}

// ResolvePassphraseForWriteContext is ResolvePassphraseContext for a
// command that may seal the roster's FIRST secret, and so set its
// passphrase for good: when the passphrase comes from the prompt and the
// roster at path holds no secret yet (or cannot be read to show it does),
// it is asked for twice, and two entries that differ are refused
// (ErrPassphraseMismatch) before anything happens. A passphrase from
// PVEFORGE_ROSTER_PASSPHRASE or the helper is taken as given: a script has
// no second entry to compare.
func ResolvePassphraseForWriteContext(ctx context.Context, path string) (string, error) {
	if pass, found, err := resolveFromSources(ctx, path); found || err != nil {
		return pass, err
	}
	fd := int(os.Stdin.Fd())
	if !stdinIsTerminal(fd) {
		return "", errNoPassphraseSource()
	}
	if holdsSecret(path) {
		return promptPassphrase(ctx, fd, "Roster passphrase: ", "roster passphrase")
	}
	fmt.Fprintln(os.Stderr, "This roster holds no secret yet: the passphrase you enter now becomes its passphrase.")
	return promptTwice(ctx, fd, "Roster passphrase: ", "Roster passphrase again: ", "roster passphrase")
}

// ReadNewPassphraseContext reads a roster's NEW passphrase (roster rekey):
// from the terminal only, never the environment, twice, refusing an empty
// entry and two entries that differ.
func ReadNewPassphraseContext(ctx context.Context) (string, error) {
	fd := int(os.Stdin.Fd())
	if !stdinIsTerminal(fd) {
		return "", ErrNewPassphraseNeedsTerminal
	}
	return promptTwice(ctx, fd, "New roster passphrase: ", "New roster passphrase again: ", "new roster passphrase")
}

// ErrNewPassphraseNeedsTerminal: a new passphrase is read from a terminal
// only, so it is typed twice by a person and never passes through an
// environment, a file or an agent's session.
var ErrNewPassphraseNeedsTerminal = errors.New("the new roster passphrase is read from a terminal only (no environment variable, no pipe): run this in your own terminal")

// ErrPassphraseMismatch: the two entries of a passphrase being set differ.
var ErrPassphraseMismatch = errors.New("the two passphrase entries differ; nothing was changed")

// stdinIsTerminal is a seam over term.IsTerminal, so this package's tests
// can drive the prompts without a terminal.
var stdinIsTerminal = term.IsTerminal

// holdsSecret reports whether the roster at path holds any secret. A roster
// that cannot be read reports false, so the caller confirms: a second
// prompt costs little, a mistyped first passphrase costs the roster.
func holdsSecret(path string) bool {
	r, err := Load(path)
	if err != nil {
		return false
	}
	return len(secretsInProofOrder(r, "")) > 0
}

// promptTwice reads a secret twice with no echo and requires the two to be
// equal and non-empty.
func promptTwice(ctx context.Context, fd int, first, again, what string) (string, error) {
	a, err := promptPassphrase(ctx, fd, first, what)
	if err != nil {
		return "", err
	}
	b, err := promptPassphrase(ctx, fd, again, what)
	if err != nil {
		return "", err
	}
	if a != b {
		return "", ErrPassphraseMismatch
	}
	return a, nil
}

// promptPassphrase prints label on stderr and reads one non-empty secret
// from fd with no echo.
func promptPassphrase(ctx context.Context, fd int, label, what string) (string, error) {
	fmt.Fprint(os.Stderr, label)
	b, err := ReadSecret(ctx, fd, what)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		if errors.Is(err, ErrPromptInterrupted) {
			return "", err
		}
		return "", fmt.Errorf("read passphrase: %w", err)
	}
	if len(b) == 0 {
		return "", fmt.Errorf("empty passphrase")
	}
	return string(b), nil
}

// ErrPromptInterrupted: the context ended while a secret prompt was waiting
// for input (ReadSecret). Its text names only where that happened.
var ErrPromptInterrupted = errors.New("interrupted")

// Seams over golang.org/x/term, so this package's tests can drive
// ReadSecret without a terminal.
var (
	readPassword  = term.ReadPassword
	getTermState  = term.GetState
	restoreTermFn = term.Restore
)

// ReadSecret reads a secret from the terminal fd without echo, as
// term.ReadPassword does, but returns when ctx ends: it restores the
// terminal to the state it had before the prompt (the read had turned echo
// off) and returns ErrPromptInterrupted, naming what (e.g. "roster
// passphrase") and the context's cause. The abandoned read stays blocked on
// the terminal; the process is on its way out.
func ReadSecret(ctx context.Context, fd int, what string) ([]byte, error) {
	state, err := getTermState(fd)
	if err != nil {
		return nil, fmt.Errorf("read %s: save terminal state: %w", what, err)
	}
	type result struct {
		b   []byte
		err error
	}
	done := make(chan result, 1)
	read := readPassword // captured: the read may outlive this call
	go func() {
		b, err := read(fd)
		done <- result{b, err}
	}()
	select {
	case r := <-done:
		return r.b, r.err
	case <-ctx.Done():
		_ = restoreTermFn(fd, state)
		return nil, fmt.Errorf("%w (%v) at the %s prompt", ErrPromptInterrupted, context.Cause(ctx), what)
	}
}

// ResolvedTarget is a short-lived, in-memory view of a Target with its
// secrets decrypted. It is never serialized back to disk — only the
// splice-writer (writeback.go) writes to the roster file, and only with
// freshly produced ciphertext.
type ResolvedTarget struct {
	Target
	TokenSecret   []byte
	SSHPrivateKey []byte
}

// TokenSecret decrypts t's API token secret, and nothing else: the SSH key,
// if t holds one, stays sealed. A passphrase that does not open the secret
// is ErrWrongPassphrase, naming no variable (the source may be a command).
func (t *Target) TokenSecret(passphrase string) ([]byte, error) {
	if t.Token == nil {
		return nil, fmt.Errorf("target %q holds no API token", t.ID)
	}
	pt, err := DecryptString(t.Token.SecretEnc, passphrase)
	if errors.Is(err, ErrWrongPassphrase) {
		return nil, fmt.Errorf("%w: it does not open the token secret of target %s; check the roster passphrase source", ErrWrongPassphrase, t.ID)
	}
	if err != nil {
		return nil, fmt.Errorf("decrypt token secret for %q: %w", t.ID, err)
	}
	return pt, nil
}

// Resolve decrypts t's secrets using passphrase.
func (t *Target) Resolve(passphrase string) (*ResolvedTarget, error) {
	rt := &ResolvedTarget{Target: *t}
	if t.Token != nil {
		pt, err := DecryptString(t.Token.SecretEnc, passphrase)
		if err != nil {
			return nil, fmt.Errorf("decrypt token secret for %q: %w", t.ID, err)
		}
		rt.TokenSecret = pt
	}
	if t.SSH != nil {
		pt, err := DecryptString(t.SSH.PrivateKeyEnc, passphrase)
		if err != nil {
			return nil, fmt.Errorf("decrypt ssh private key for %q: %w", t.ID, err)
		}
		rt.SSHPrivateKey = pt
	}
	return rt, nil
}
