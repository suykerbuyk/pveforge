package main

import (
	"os"
	"strings"
	"testing"

	"github.com/suykerbuyk/pveforge/internal/roster"
)

// The per-verb argument table of the exit-4 unit: for every verb that resolves
// a roster passphrase, the arguments that carry it to the passphrase (or
// decrypt) site against the earlyRoster fixture. It is the ONE table the
// matrix (exit4_matrix_test.go) and the OLD-tree probe share, so the OLD and
// NEW columns are measured on identical arguments.

// exit4Row is one verb (or one variant of a verb that reaches the passphrase
// by a second route).
type exit4Row struct {
	name string // unique; the command path, plus " [variant]" for a second route
	path string // the command path without the root: the registry key
	// target is the earlyRoster target the verb decrypts first.
	target string
	args   func(rp string) []string
	// fixture, when set, builds this verb's roster instead of earlyRoster
	// (exec needs an export-marked target, so it has its own fixture).
	fixture func(t *testing.T) string
	// pass is the roster's own passphrase (rosterPassphrase unless the
	// fixture sealed it under another).
	pass string
	// early marks the verbs that already exit 4 at 4f89c80 on their own proof
	// (bootstrap, roster import-token/pin-tls/rekey; exec has its own runner).
	early bool
}

// exit4WriteRows is every non-safe verb that resolves a roster passphrase:
// 36 verbs, one row each, plus the second route of vm create.
func exit4WriteRows() []exit4Row {
	a := func(args ...string) func(string) []string {
		return func(rp string) []string {
			// --roster goes after the verb words; every verb here accepts it.
			return append(append([]string{}, args...), "--roster", rp)
		}
	}
	return []exit4Row{
		{name: "vm create", path: "vm create", target: "ins", args: a("vm", "create", "ins", "100", "name=x")},
		{name: "vm create [unique-tag]", path: "vm create", target: "keyed", args: a("vm", "create", "keyed", "100", "name=x", "tags=t1", "--unique-tag", "t1")},
		{name: "vm set", path: "vm set", target: "ins", args: a("vm", "set", "ins", "100", "name=x")},
		{name: "vm destroy", path: "vm destroy", target: "ins", args: a("vm", "destroy", "ins", "100", "--yes")},
		{name: "vm snapshot create", path: "vm snapshot create", target: "ins", args: a("vm", "snapshot", "create", "ins", "100", "s1")},
		{name: "vm snapshot delete", path: "vm snapshot delete", target: "ins", args: a("vm", "snapshot", "delete", "ins", "100", "s1")},
		{name: "vm snapshot rollback", path: "vm snapshot rollback", target: "ins", args: a("vm", "snapshot", "rollback", "ins", "100", "s1")},
		{name: "network bridge create", path: "network bridge create", target: "ins", args: a("network", "bridge", "create", "ins", "vmbr9", "--management-bridge", "vmbr0")},
		{name: "network bridge destroy", path: "network bridge destroy", target: "ins", args: a("network", "bridge", "destroy", "ins", "vmbr9", "--management-bridge", "vmbr0")},
		{name: "network set", path: "network set", target: "ins", args: a("network", "set", "ins", "vmbr0", "comments=x")},
		{name: "network dhcp ensure", path: "network dhcp ensure", target: "keyed", args: a("network", "dhcp", "ensure", "keyed", "vmbr0", "--yes")},
		{name: "storage set-content", path: "storage set-content", target: "ins", args: a("storage", "set-content", "ins", "local", "iso")},
		{name: "storage alloc", path: "storage alloc", target: "ins", args: a("storage", "alloc", "ins", "local", "vm-100-disk-0.raw", "1G", "100")},
		{name: "storage create", path: "storage create", target: "ins", args: a("storage", "create", "ins", "newstore", "--type", "dir", "--data", "path=/srv/x")},
		{name: "storage free-orphans", path: "storage free-orphans", target: "keyed", args: a("storage", "free-orphans", "keyed", "local", "100")},
		{name: "user ensure", path: "user ensure", target: "keyed", args: a("user", "ensure", "keyed", "u1@pve")},
		{name: "group ensure", path: "group ensure", target: "keyed", args: a("group", "ensure", "keyed", "g1")},
		{name: "acl grant", path: "acl grant", target: "keyed", args: a("acl", "grant", "keyed", "--user", "u1@pve", "--grant", "/vms/100:PVEVMUser")},
		{name: "acl enable-vm-destroy", path: "acl enable-vm-destroy", target: "keyed", args: a("acl", "enable-vm-destroy", "keyed", "--yes")},
		{name: "api post", path: "api post", target: "ins", args: a("api", "post", "/nodes/n1/qemu/100/status/start", "ins")},
		{name: "api put", path: "api put", target: "ins", args: a("api", "put", "/nodes/n1/qemu/100/config", "ins")},
		{name: "api delete", path: "api delete", target: "ins", args: a("api", "delete", "/nodes/n1/qemu/100/snapshot/s1", "ins")},
		{name: "harness build", path: "harness build", target: "ins", args: a("harness", "build", "ins")},
		{name: "harness golden", path: "harness golden", target: "ins", args: a("harness", "golden", "ins")},
		{name: "harness probe", path: "harness probe", target: "ins", args: a("harness", "probe", "ins")},
		{name: "harness reset", path: "harness reset", target: "ins", args: a("harness", "reset", "ins")},
		{name: "harness vm destroy", path: "harness vm destroy", target: "ins", args: a("harness", "vm", "destroy", "ins", "690", "--yes")},
		{name: "harness vm shutdown", path: "harness vm shutdown", target: "ins", args: a("harness", "vm", "shutdown", "ins", "690")},
		{name: "harness vm stop", path: "harness vm stop", target: "ins", args: a("harness", "vm", "stop", "ins", "690")},
		{name: "harness vm snapshot create", path: "harness vm snapshot create", target: "ins", args: a("harness", "vm", "snapshot", "create", "ins", "690", "s1")},
		{name: "harness vm snapshot delete", path: "harness vm snapshot delete", target: "ins", args: a("harness", "vm", "snapshot", "delete", "ins", "690", "s1")},
		{name: "harness vm snapshot rollback", path: "harness vm snapshot rollback", target: "ins", args: a("harness", "vm", "snapshot", "rollback", "ins", "690", "s1")},
		// The four verbs that already exit 4 on their own passphrase proof.
		{name: "bootstrap", path: "bootstrap", target: "keyed", early: true, args: func(rp string) []string {
			return []string{"bootstrap", "keyed", "--roster", rp, "--host", "h2", "--node", "n2", "--grant", "/:PVEVMAdmin::1"}
		}},
		{name: "roster import-token", path: "roster import-token", target: "ins-pinned", early: true, args: func(rp string) []string {
			return append([]string{"roster", "import-token", "ins-pinned", "--roster", rp}, importArgs...)
		}},
		{name: "roster pin-tls", path: "roster pin-tls", target: "keyed", early: true, args: func(rp string) []string {
			return []string{"roster", "pin-tls", "keyed", "--roster", rp}
		}},
		{name: "roster rekey", path: "roster rekey", target: "ins", early: true, args: func(rp string) []string {
			return []string{"roster", "rekey", "--roster", rp}
		}},
	}
}

// exit4ExecRow is exec: an export-marked target (newExecFixture), run
// in-process. Every cell here is refused before the handover, so execve is
// never reached; the command after "--" is only a placeholder.
func exit4ExecRow() exit4Row {
	return exit4Row{name: "exec", path: "exec", target: "qa-exp", early: true, pass: execPassphrase,
		fixture: func(t *testing.T) string { return newExecFixture(t).roster },
		args: func(rp string) []string {
			return []string{"exec", "qa-exp", "--roster", rp, "--", "/bin/false"}
		}}
}

// exit4AllWriteRows is every row of the write set: the table, and exec.
func exit4AllWriteRows() []exit4Row { return append(exit4WriteRows(), exit4ExecRow()) }

// exit4Roster builds the row's roster.
func exit4Roster(t *testing.T, row exit4Row) string {
	t.Helper()
	if row.fixture != nil {
		return row.fixture(t)
	}
	return earlyRoster(t)
}

// exit4NoPassphrase is the EXACT whitelist of non-safe verbs that resolve no
// roster passphrase. It is a literal on purpose: adding a path is a reviewed
// change, and TestExit4_TheNoPassphraseWhitelistIsExact fails both ways.
var exit4NoPassphrase = []string{"roster init"}

// exit4ReadRows is every safe verb that resolves a roster passphrase.
func exit4ReadRows() []exit4Row {
	a := func(args ...string) func(string) []string {
		return func(rp string) []string { return append(append([]string{}, args...), "--roster", rp) }
	}
	return []exit4Row{
		{name: "vm get", path: "vm get", target: "ins", args: a("vm", "get", "ins", "100")},
		{name: "vm snapshot list", path: "vm snapshot list", target: "ins", args: a("vm", "snapshot", "list", "ins", "100")},
		{name: "node get", path: "node get", target: "ins", args: a("node", "get", "ins")},
		{name: "storage get", path: "storage get", target: "ins", args: a("storage", "get", "ins", "local")},
		{name: "storage orphans", path: "storage orphans", target: "ins", args: a("storage", "orphans", "ins")},
		{name: "network get", path: "network get", target: "ins", args: a("network", "get", "ins", "vmbr0")},
		{name: "api get", path: "api get", target: "ins", args: a("api", "get", "/version", "ins")},
		{name: "discover node", path: "discover node", target: "ins", args: a("discover", "node", "ins")},
		{name: "discover network", path: "discover network", target: "ins", args: a("discover", "network", "ins")},
		{name: "discover storage", path: "discover storage", target: "ins", args: a("discover", "storage", "ins")},
		{name: "discover vm", path: "discover vm", target: "ins", args: a("discover", "vm", "ins")},
		{name: "doctor", path: "doctor", target: "ins", args: a("doctor", "ins")},
		{name: "access keys", path: "access keys", target: "keyed", args: a("access", "keys", "keyed")},
		{name: "access inventory", path: "access inventory", target: "keyed", args: a("access", "inventory", "keyed")},
		{name: "harness vm snapshot list", path: "harness vm snapshot list", target: "ins", args: a("harness", "vm", "snapshot", "list", "ins", "690")},
		{name: "harness vm gone", path: "harness vm gone", target: "ins", args: a("harness", "vm", "gone", "ins", "690", "--destroy-task", "UPID:n1:0000000A:00000001:00000001:qmdestroy:690:root@pam:")},
	}
}

// rowPass is the passphrase that opens the row's roster.
func (r exit4Row) rowPass() string {
	if r.pass != "" {
		return r.pass
	}
	return rosterPassphrase
}

// The failures that are NOT about the passphrase: the right passphrase is
// supplied and the roster, its ciphertext or the target is what is wrong.
// Each keeps today's status (corrupt roster, truncated ciphertext, an
// unreadable file, a target that is not in the roster).
var exit4NonSourceKinds = []string{"corrupt", "truncated", "unreadable", "missing"}

// exit4Mangle damages the roster at rp as kind says. It reports false when the
// cell cannot be built here (an unreadable file is not unreadable to root).
func exit4Mangle(t *testing.T, rp, kind, pass string) bool {
	t.Helper()
	switch kind {
	case "corrupt":
		if err := os.WriteFile(rp, []byte("this is [[not toml"), 0o600); err != nil {
			t.Fatal(err)
		}
	case "truncated":
		b, err := os.ReadFile(rp)
		if err != nil {
			t.Fatal(err)
		}
		cut := strings.ReplaceAll(string(b), "-----END AGE ENCRYPTED FILE-----\n", "")
		if cut == string(b) {
			t.Fatal("the truncated cell changed nothing: the roster holds no armored secret")
		}
		if err := os.WriteFile(rp, []byte(cut), 0o600); err != nil {
			t.Fatal(err)
		}
	case "unreadable":
		if os.Geteuid() == 0 {
			return false
		}
		if err := os.Chmod(rp, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(rp, 0o600) })
	case "missing":
		if err := os.WriteFile(rp, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := roster.AppendTarget(rp, roster.Target{ID: "zz", Host: "hz", Node: "nz", InsecureTLS: true}); err != nil {
			t.Fatal(err)
		}
		if err := roster.WriteTokenAuth(rp, "zz", roster.TokenWrite{TokenID: "root@pam!pveforge", SecretPlaintext: []byte("s")}, roster.NewPassphrase(pass)); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("unknown kind %q", kind)
	}
	return true
}
