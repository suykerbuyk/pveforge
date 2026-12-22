package roster

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"
)

// DecryptString raises ErrWrongPassphrase IF AND ONLY IF age answered
// age.ErrIncorrectIdentity. The table below was produced by EXECUTING age
// (filippo.io/age as pinned in go.mod) against each ciphertext; the rows that
// classify are exactly the ones age itself cannot tell from a wrong
// passphrase. A library change that makes a pinned "classifies" row
// distinguishable (or the other way round) surfaces here as a test failure,
// not as a silent change in an exit status.

const classifyPass = "right-passphrase"

func sealedForClassify(t *testing.T) string {
	t.Helper()
	t.Cleanup(SetScryptWorkFactorForTests(10))
	a, err := EncryptString([]byte("the secret"), classifyPass)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// rearmor decodes a's armor, lets edit change the raw age file, and armors it
// again.
func rearmor(t *testing.T, a string, edit func(raw []byte) []byte) string {
	t.Helper()
	raw := mustDearmor(t, a)
	raw = edit(raw)
	var buf bytes.Buffer
	w := armor.NewWriter(&buf)
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func mustDearmor(t *testing.T, a string) []byte {
	t.Helper()
	var out bytes.Buffer
	if _, err := out.ReadFrom(armor.NewReader(strings.NewReader(a))); err != nil {
		t.Fatalf("dearmor: %v", err)
	}
	return out.Bytes()
}

// swapBase64Char replaces raw[i], a character of a base64 body line, with a
// DIFFERENT valid base64 character ('A', or 'B' if it already is one). A bit
// flip would sometimes (when the character is '/' or '+') leave the alphabet,
// and age would then reject the line as malformed rather than as a failed key
// unwrap: the row's outcome must not depend on the random salt and key.
func swapBase64Char(raw []byte, i int) []byte {
	out := append([]byte(nil), raw...)
	if out[i] == 'A' {
		out[i] = 'B'
	} else {
		out[i] = 'A'
	}
	return out
}

// flipByte flips the low bit of raw[i].
func flipByte(raw []byte, i int) []byte {
	out := bytes.Clone(raw)
	out[i] ^= 1
	return out
}

// lineStart returns the offset of the n-th (0-based) line of raw.
func rawLineStart(raw []byte, n int) int {
	off := 0
	for ; n > 0; n-- {
		off += bytes.IndexByte(raw[off:], '\n') + 1
	}
	return off
}

func TestDecryptString_ClassifiesExactlyAnAuthenticationFailureAsWrongPassphrase(t *testing.T) {
	good := sealedForClassify(t)
	other, err := EncryptString([]byte("the secret"), "another-passphrase")
	if err != nil {
		t.Fatal(err)
	}
	x25519 := func() string {
		id, err := age.GenerateX25519Identity()
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		aw := armor.NewWriter(&buf)
		w, err := age.Encrypt(aw, id.Recipient())
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte("the secret"))
		w.Close()
		aw.Close()
		return buf.String()
	}()
	rows := []struct {
		name    string
		armored string
		pass    string
		wrong   bool // want ErrWrongPassphrase (and age.ErrIncorrectIdentity: they travel together)
		ok      bool
	}{
		{name: "right passphrase", armored: good, pass: classifyPass, ok: true},
		{name: "wrong passphrase", armored: good, pass: "definitely-wrong", wrong: true},
		{name: "another passphrase's ciphertext", armored: other, pass: classifyPass, wrong: true},
		{name: "empty passphrase", armored: good, pass: ""},
		{name: "truncated armor", armored: good[:len(good)/2], pass: classifyPass},
		{name: "not armor at all", armored: "this is not an age file\n", pass: classifyPass},
		{name: "empty ciphertext", armored: "", pass: classifyPass},
		{name: "intro byte flipped", armored: rearmor(t, good, func(r []byte) []byte { return flipByte(r, 0) }), pass: classifyPass},
		{name: "scrypt stanza header flipped", armored: rearmor(t, good, func(r []byte) []byte { return flipByte(r, rawLineStart(r, 1)+1) }), pass: classifyPass},
		{name: "closing mac line flipped", armored: rearmor(t, good, func(r []byte) []byte { return flipByte(r, rawLineStart(r, 3)+1) }), pass: classifyPass},
		{name: "payload flipped", armored: rearmor(t, good, func(r []byte) []byte { return flipByte(r, len(r)-3) }), pass: classifyPass},
		// The known limit of age: the wrapped-key line is authenticated only
		// by the passphrase-derived key, so a corrupted one IS "incorrect
		// passphrase". Pinned as classifying (fork F1-A).
		{name: "scrypt wrapped-key line flipped (age cannot tell)", armored: rearmor(t, good, func(r []byte) []byte { return swapBase64Char(r, rawLineStart(r, 2)+1) }), pass: classifyPass, wrong: true},
		// A valid ciphertext for another recipient type also answers
		// age.ErrIncorrectIdentity (chair ruling F1). pveforge writes only
		// scrypt; pinned as classifying.
		{name: "valid ciphertext for an X25519 recipient (age cannot tell)", armored: x25519, pass: classifyPass, wrong: true},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			var seen []DecryptOutcome
			t.Cleanup(SetDecryptObserverForTests(func(armored string, o DecryptOutcome) {
				if armored != row.armored {
					t.Errorf("observer got another ciphertext")
				}
				seen = append(seen, o)
			}))
			out, err := DecryptString(row.armored, row.pass)
			gotWrong := errors.Is(err, ErrWrongPassphrase)
			gotAge := errors.Is(err, age.ErrIncorrectIdentity)
			if gotWrong != row.wrong || gotAge != row.wrong {
				t.Errorf("ErrWrongPassphrase=%v age.ErrIncorrectIdentity=%v, want both %v (err = %v)", gotWrong, gotAge, row.wrong, err)
			}
			if row.ok && (err != nil || string(out) != "the secret") {
				t.Errorf("right passphrase: %q, %v", out, err)
			}
			if !row.ok && err == nil {
				t.Errorf("no error for a row that must fail")
			}
			want := DecryptFailed
			switch {
			case row.ok:
				want = DecryptOK
			case row.wrong:
				want = DecryptRejected
			}
			if len(seen) != 1 || seen[0] != want {
				t.Errorf("observer = %v, want exactly [%s]", seen, want)
			}
		})
	}
}
