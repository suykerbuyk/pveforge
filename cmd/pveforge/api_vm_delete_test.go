package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/suykerbuyk/pveforge/internal/roster"
)

func TestQEMUVMDeletePath_Refused(t *testing.T) {
	for _, p := range []string{
		"/nodes/n/qemu/100", "/nodes/n/qemu/100/", "//nodes//n/qemu//100", "nodes/n/qemu/100",
		"/nodes/n/qemu/%31%30%30", "/nodes/n/qemu%2F100", "%2Fnodes%2Fn%2Fqemu%2F100", "/nodes/n/qemu%252F100", "/nodes/n/qemu/100%3Fx",
		"/nodes/n/qemu/100?purge=1", "/nodes/n/qemu/100?skiplock=1", "/nodes/n/qemu/100#x",
		"/nodes/n/qemu/100?a=/snapshot/s1", "/nodes/n/qemu/100#/config",
		"/nodes/n/qemu/100/.", "/nodes/n/qemu/100/snapshot/..", "/nodes/./qemu/100", "/nodes/n/qemu/..",
		"/nodes/n/qemu/0100", "/nodes/n/qemu/+100", "/nodes/n/qemu/100%20", "/nodes/n/qemu/abc",
		"/../json/nodes/n/qemu/100", "/NODES/n/QEMU/100",
	} {
		if _, _, ok := qemuVMDeletePath(p); !ok {
			t.Errorf("%q is not refused", p)
		}
	}
}

func TestQEMUVMDeletePath_NotRefused(t *testing.T) {
	for _, p := range []string{
		"/nodes/n/qemu/100/snapshot/s1", "/nodes/n/qemu/100/snapshot/s1/", "/nodes/n/qemu/100/config",
		"/nodes/n/qemu/100/firewall/rules/0", "/nodes/n/qemu/100/snapshot/s1?force=1",
		"/nodes/n/qemu", "/nodes/n/qemu/", "/nodes/n/lxc/100", "/nodes/n/storage/s/content/v",
		"/pools/qemu/100", "/nodes/n/qemux/100", "/xnodes/n/qemu/100",
	} {
		if _, _, ok := qemuVMDeletePath(p); ok {
			t.Errorf("%q is refused", p)
		}
	}
}

func TestRefuseQEMUVMDelete_NamesTheVerb(t *testing.T) {
	for p, want := range map[string]string{
		"/nodes/pve-1/qemu/100":  "use: pveforge vm destroy <target-id> 100 --yes (with a target whose node is pve-1)",
		"/nodes/n%20x/qemu/0100": "use: pveforge vm destroy <target-id> <vmid> --yes (with a target whose node is <node>)",
	} {
		if err := refuseQEMUVMDelete(p); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", p, err, want)
		}
	}
	long := "/nodes/n/qemu/100?" + strings.Repeat("x", 2*maxErrTextBytes) + "END"
	if err := refuseQEMUVMDelete(long); err == nil || strings.Contains(err.Error(), "END") || !strings.Contains(err.Error(), "bytes elided") {
		t.Errorf("the argument is not bounded: %v", err)
	}
}

// requestLog is a PVE server that records every request.
func requestLog(t *testing.T) (rosterPath string, requests func() []string) {
	t.Helper()
	var mu sync.Mutex
	var got []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, r.Method+" "+r.URL.Path)
		_, _ = w.Write([]byte(`{"data":null}`))
	}))
	t.Cleanup(srv.Close)
	rosterPath = newTestRosterWithTLSTarget(t, srv, "qa-pve-01", "qa-pve-01")
	t.Setenv(roster.PassphraseEnvVar, rosterPassphrase)
	return rosterPath, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(got)
	}
}

func TestAPIDelete_QEMUVMRefusedBeforeAnything(t *testing.T) {
	const vm = "/nodes/qa-pve-01/qemu/100"
	for name, c := range map[string]struct {
		extra        []string
		roster       string
		noPassphrase bool
	}{
		"plain":            {},
		"--unsafe-no-lock": {extra: []string{"--unsafe-no-lock"}},
		"--no-wait":        {extra: []string{"--no-wait"}},
		"--data":           {extra: []string{"--data", "purge=1"}},
		"no roster file":   {roster: "missing"},
		"no passphrase":    {noPassphrase: true},
	} {
		t.Run(name, func(t *testing.T) {
			rosterPath, requests := requestLog(t)
			if c.roster != "" {
				rosterPath = filepath.Join(t.TempDir(), c.roster)
			}
			if c.noPassphrase {
				t.Setenv(roster.PassphraseEnvVar, "")
				t.Setenv(roster.PassphraseCommandEnvVar, "")
			}
			code, stdout, stderr := runRootArgs(append([]string{"api", "delete", vm, "qa-pve-01", "--roster", rosterPath}, c.extra...)...)
			if code != 4 || stdout != "" || !strings.Contains(stderr, "pveforge vm destroy <target-id> 100 --yes") {
				t.Errorf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
			}
			if got := requests(); len(got) != 0 {
				t.Errorf("requests %q", got)
			}
		})
	}
}

func TestAPI_OtherVerbsAndPathsStillReachPVE(t *testing.T) {
	for _, c := range []struct{ verb, path, want string }{
		{"get", "/nodes/qa-pve-01/qemu/100", "GET"},
		{"post", "/nodes/qa-pve-01/qemu/100", "POST"},
		{"put", "/nodes/qa-pve-01/qemu/100", "PUT"},
		{"delete", "/nodes/qa-pve-01/qemu/100/snapshot/s1", "DELETE"},
	} {
		t.Run(c.verb, func(t *testing.T) {
			rosterPath, requests := requestLog(t)
			code, _, stderr := runRootArgs("api", c.verb, c.path, "qa-pve-01", "--roster", rosterPath)
			if want := c.want + " /api2/json" + c.path; code != 0 || !slices.Contains(requests(), want) {
				t.Errorf("exit %d, requests %q, want %q\n%s", code, requests(), want, stderr)
			}
		})
	}
}
