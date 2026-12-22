package pve

import (
	"context"
	"errors"
	"testing"

	"github.com/suykerbuyk/pveforge/internal/dispatch"
	"github.com/suykerbuyk/pveforge/internal/roster"
)

// The one wrong-passphrase detection OUTSIDE both CLI constructors: the SSH key
// of a target is decrypted lazily, at first SSH use (dialSSH). It is reachable
// only with a SPLIT roster (token sealed under P, SSH key under Q), because a
// target routed through NewRoutedClient must hold a token whose decrypt used
// the same passphrase. pve marks nothing as a refusal (it knows no command), so
// the error reaches runRoot plain whatever the gate says: exit 1, by the
// settled fork F1-B. The assertion that matters in BOTH gate states is that it
// is never a dispatch refusal: a marked error with an open gate would claim
// "nothing was written" after a write.
func TestRoutedClient_LazySSHKeyWrongPassphraseIsTypedAndNeverRefused(t *testing.T) {
	const p, q = "pass-for-the-token", "pass-for-the-key"
	tok, err := fixtureEncrypt([]byte("tok"), p)
	if err != nil {
		t.Fatal(err)
	}
	key, err := fixtureEncrypt([]byte("not a key"), q)
	if err != nil {
		t.Fatal(err)
	}
	target := &roster.Target{
		ID: "split", Host: "h.invalid", Node: "n", InsecureTLS: true,
		TLS:   &roster.TLSPin{SPKISHA256: "sha256//AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="},
		Token: &roster.TokenAuth{ID: "root@pam!x", SecretEnc: tok},
		SSH:   &roster.SSHAuth{User: "root", HostKeyFingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", PrivateKeyEnc: key},
	}
	rc, err := NewRoutedClient(target, p)
	if err != nil {
		t.Fatalf("construction must succeed (the token opens under %q): %v", p, err)
	}
	defer rc.Close()
	for _, open := range []bool{false, true} {
		ctx, _ := dispatch.With(context.Background())
		if open {
			dispatch.Open(ctx)
		}
		var seen []roster.DecryptOutcome
		restore := roster.SetDecryptObserverForTests(func(_ string, o roster.DecryptOutcome) { seen = append(seen, o) })
		err := rc.SetVMConfigFieldOverSSH(ctx, 100, "name", "x")
		restore()
		if !errors.Is(err, roster.ErrWrongPassphrase) {
			t.Fatalf("gateOpen=%v: err = %v, want ErrWrongPassphrase from the lazy SSH-key decrypt", open, err)
		}
		if dispatch.IsRefused(err) {
			t.Errorf("gateOpen=%v: the lazy decrypt failure is marked a refusal; it must stay exit 1 (F1-B)", open)
		}
		if len(seen) != 1 || seen[0] != roster.DecryptRejected {
			t.Errorf("gateOpen=%v: decrypt observations %v, want exactly one rejection (the key's)", open, seen)
		}
	}
}
