package main

import (
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/suykerbuyk/pveforge/internal/bootstrap"
	"github.com/suykerbuyk/pveforge/internal/dispatch"
	"github.com/suykerbuyk/pveforge/internal/kvjson"
	"github.com/suykerbuyk/pveforge/internal/roster"
	"github.com/suykerbuyk/pveforge/internal/tlspin"
)

// Seams for the import command's stdin, so tests can pipe a secret and
// stand in for a terminal. Production reads os.Stdin.
var (
	importStdin           = func() io.Reader { return os.Stdin }
	importStdinIsTerminal = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) }
)

func newRosterImportTokenCmd() *cobra.Command {
	var (
		host, node, tokenID string
		expect              string
		grantSpecs          []string
		apiPort             int
		insecureTLS         bool
		replace             bool
		resolveFormat       func() (kvjson.Format, error)
	)
	cmd := &cobra.Command{
		Use:   "import-token <target-id>",
		Short: "Put an API token minted outside pveforge into the roster, once PVE proves its grants",
		Long: `Import an API token minted outside pveforge into the roster.

The secret is read from stdin, which must NOT be a terminal: pipe it from
wherever the token was minted. There is no flag or environment variable for
it. The roster passphrase therefore cannot be prompted for either: set
` + roster.PassphraseEnvVar + `, or ` + roster.PassphraseCommandEnvVar + ` to a helper
that prints it (the helper runs with stdin closed, so it cannot read the token).

Before anything is written, PVE is asked, as the token, what it can do, and
that must be exactly the --grant scopes (the validation bootstrap runs). A
token that fails is not written, and nothing on PVE is ever touched: an import
creates nothing there, so it never revokes anything.

A target that already holds a DIFFERENT token is refused unless --replace is
given; the replaced token is not revoked and stays live on PVE. Importing the
token the target already holds is a no-op (already_held).

An insecure_tls target (--insecure-tls, or the roster's own setting) needs a
TLS pin: the roster's, or the pin you verified by other means, given with
--expect sha256//…. The validation's connection must present that key, checked
in the handshake before any request (the token included) is sent, and it is
written with source expect only after the token validated. Without one, the
import is refused before the secret is read.

An imported target holds a token but no SSH key, so a later plain
"pveforge bootstrap" of it is refused: pass --no-ssh-key to keep it keyless.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveFormat()
			if err != nil {
				return err
			}
			grants, err := bootstrap.ParseGrants(grantSpecs)
			if err != nil {
				return dispatch.Refuse(cmd.Context(), err)
			}
			if err := roster.ValidateTargetID(args[0]); err != nil {
				return dispatch.Refuse(cmd.Context(), err)
			}
			if err := bootstrap.CheckImportTokenID(tokenID); err != nil {
				return dispatch.Refuse(cmd.Context(), err)
			}
			if importStdinIsTerminal() {
				return dispatch.Refuse(cmd.Context(), fmt.Errorf("import-token reads the token secret from stdin, which is a terminal: pipe the secret in instead"))
			}
			rosterPath, err := resolveRosterPathFromFlagOrEnv(cmd)
			if err != nil {
				return dispatch.Refuse(cmd.Context(), err)
			}
			iopts := bootstrap.ImportOptions{
				TargetID: args[0], Host: host, Node: node, APIPort: apiPort, InsecureTLS: insecureTLS,
				TokenID: tokenID, Grants: grants, Replace: replace,
				RosterPath: rosterPath,
			}
			if cmd.Flags().Changed("expect") {
				// A value that was GIVEN must be one: an empty --expect is
				// refused, never read as "no --expect".
				p, err := tlspin.Parse(expect)
				if err != nil {
					return dispatch.Refuse(cmd.Context(), fmt.Errorf("--expect: %w", err))
				}
				iopts.Expect = p
			}
			// Every refusal that needs no secret before the passphrase and
			// the secret: they read only the roster's unencrypted fields, and
			// a new target with no host, an unpinned insecure target or a
			// roster that cannot take the write must cost neither.
			if err := bootstrap.CheckImportBeforePrompt(iopts); err != nil {
				return dispatch.Refuse(cmd.Context(), err)
			}
			// The passphrase before the secret: with stdin piped it can
			// only come from the environment, and a missing one must not
			// cost the piped secret.
			rawPassphrase, err := promptRosterPassphrase(cmd.Context(), rosterPath)
			if err != nil {
				return dispatch.Refuse(cmd.Context(), err)
			}
			// And proven before the secret is read, for the same reason: a
			// mistyped passphrase must not cost the piped secret either.
			passphrase, err := proveRosterPassphrase(rosterPath, args[0], rawPassphrase)
			if err != nil {
				return dispatch.Refuse(cmd.Context(), err)
			}
			iopts.Passphrase = passphrase
			secret, err := readImportedSecret(importStdin())
			if err != nil {
				return dispatch.Refuse(cmd.Context(), err)
			}
			iopts.Secret = secret
			res, err := bootstrap.Import(cmd.Context(), iopts, newBootstrapValidator())
			return finishBootstrap(cmd.OutOrStdout(), cmd.ErrOrStderr(), format, args[0], res, err)
		},
	}
	cmd.Flags().StringVar(&tokenID, "token-id", "", "the full token id, <user>@<realm>!<token name> (required)")
	cmd.Flags().StringArrayVar(&grantSpecs, "grant", nil, "a scope the token must hold, PATH:ROLE[:PRIVS[:PROPAGATE]] (repeatable, at least one; the token must hold exactly these)")
	cmd.Flags().StringVar(&host, "host", "", "the target's API host (defaults to the roster's, required for a new target)")
	cmd.Flags().StringVar(&node, "node", "", "the target's node name (defaults to the roster's, required for a new target)")
	cmd.Flags().IntVar(&apiPort, "api-port", 0, "the target's API port (default 8006)")
	cmd.Flags().BoolVar(&insecureTLS, "insecure-tls", false, "skip a new target's API certificate chain check and pin its key instead: the target then needs a TLS pin, the roster's or --expect's, or the import is refused before the secret is read")
	cmd.Flags().StringVar(&expect, "expect", "", "for a target the roster holds no TLS pin for: the pin you verified, sha256//<base64>; the validation's connection must present exactly that key, and it is written (source expect) after the token validates. Required for an insecure_tls target; for a CA-verified one it is optional and pins it as well")
	cmd.Flags().BoolVar(&replace, "replace", false, "replace a different token the target already holds (the old token is not revoked)")
	resolveFormat = addOutputFlag(cmd)
	addLockWaitFlag(cmd)
	_ = cmd.MarkFlagRequired("token-id")
	// Destructive, by the worst case that sets every command's tier: with
	// --replace it overwrites the roster's only copy of the token secret the
	// target held, which neither PVE nor pveforge can give back (PVE shows a
	// token's secret once, at creation). Without --replace it only adds.
	markDestructive(cmd)
	return cmd
}

// readImportedSecret reads at most MaxImportedSecretLen+1 bytes from r,
// strips ONE trailing newline ("\n" or "\r\n"), and checks the result
// (bootstrap.CheckTokenSecret). Its errors never include the secret.
func readImportedSecret(r io.Reader) (string, error) {
	b, err := io.ReadAll(io.LimitReader(r, bootstrap.MaxImportedSecretLen+1+2))
	if err != nil {
		return "", fmt.Errorf("read the token secret from stdin: %w", err)
	}
	s := string(b)
	switch {
	case len(s) >= 2 && s[len(s)-2:] == "\r\n":
		s = s[:len(s)-2]
	case len(s) >= 1 && s[len(s)-1] == '\n':
		s = s[:len(s)-1]
	}
	if err := bootstrap.CheckTokenSecret(s); err != nil {
		return "", err
	}
	return s, nil
}
