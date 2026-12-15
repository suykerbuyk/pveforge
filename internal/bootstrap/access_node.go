package bootstrap

import (
	"context"
	"errors"
	"fmt"
)

// The root channel `pveforge network dhcp ensure` runs through (the Op is
// idempotent.DHCPEnsure; cmd/pveforge adapts these four methods to its
// NodeShell). Every command still goes through rootRun, RootAccess's one
// command runner, so each is bounded by sshexec.CommandTimeout unless the
// caller's context carries its own bound.

// NodeRead runs a read as root: it never marks the command a write, so the
// run's write gate stays closed.
func (a *RootAccess) NodeRead(ctx context.Context, cmd string) (RunResult, error) {
	return a.rootRun(ctx, cmd)
}

// NodeWrite runs a command as root and marks it a root-SSH write (configWrite),
// which opens the run's write gate when it is sent and makes a write that was
// sent and timed out an unobserved dispatch.
func (a *RootAccess) NodeWrite(ctx context.Context, cmd string) (RunResult, error) {
	return a.rootRun(configWrite(ctx), cmd)
}

// fileWriter is a session that can write a file atomically (the production
// session, over sshexec.Client.WriteFile).
type fileWriter interface {
	WriteFile(ctx context.Context, path string, content []byte, mode string) error
}

// ErrNoFileWriter means the session cannot write files: a test double that
// does not implement the capability.
var ErrNoFileWriter = errors.New("the root session cannot write files")

// NodeWriteFile writes content to path as root (sshexec.Client.WriteFile:
// base64 in argv, a same-directory temporary file, an atomic rename). The
// write marks the gate itself.
func (a *RootAccess) NodeWriteFile(ctx context.Context, path string, content []byte, mode string) error {
	s, err := a.root(ctx)
	if err != nil {
		return err
	}
	fw, ok := s.(fileWriter)
	if !ok {
		return fmt.Errorf("write %s: %w", path, ErrNoFileWriter)
	}
	return fw.WriteFile(ctx, path, content, mode)
}

// Redial drops the current session so the next command dials a new one with
// the same credentials and the same host-key pin: a pin that no longer matches
// is an error then, never accepted.
func (a *RootAccess) Redial(context.Context) error {
	if a.session == nil {
		return nil
	}
	err := a.session.Close()
	a.session = nil
	return err
}
