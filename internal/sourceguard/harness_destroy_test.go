package sourceguard

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// lib.sh destroys a VM with `pveforge harness vm destroy` and never with
// `api delete`, which pveforge refuses on a VM's path.

// destroyFlags is what follows the VMID on lib's destroy, the paths
// normalized by normalizeCall.
const destroyFlags = "--yes --roster R --created-file C --pool pveforge-harness --tag pveforge-harness -o json"

// createdRecord is this run's own record of created VMs, by the name lib
// gives it: only that path reads as C.
var createdRecord = regexp.MustCompile(`--created-file \S+/harness-runs/created\.[A-Za-z0-9]+`)

func normalizeCall(line, roster string) string {
	return createdRecord.ReplaceAllString(strings.ReplaceAll(line, roster, "R"), "--created-file C")
}

// destroyReport is `harness vm destroy -o json`'s report of a proven destroy.
func destroyReport(upid string) string {
	return fmt.Sprintf(`{"proof":"gone","result":"destroyed","target":"qa-pve-07-harness","upid":%q,"vmid":690}`, upid)
}

// unprovenReport is its report, with status 1, of a destroy whose task ended
// and whose gone-proof failed.
func unprovenReport(upid string) string {
	return fmt.Sprintf(`{"proof":"not-proven","result":"destroy-task-ended","target":"qa-pve-07-harness","upid":%q,"vmid":690}`, upid)
}

// vmDestroyCall matches a fake's argv line that destroys a VM.
var vmDestroyCall = regexp.MustCompile(`^(api delete /nodes/qa-pve-07/qemu/\d+ |harness vm destroy )`)

func namesADestroy(script []byte) bool {
	for _, s := range []string{"harness_vm_destroy", "api delete", "harness vm destroy"} {
		if bytes.Contains(script, []byte(s)) {
			return true
		}
	}
	return false
}

// The "never destroys" and "no write" checks must see the destroy lib really
// sends: without this they would pass over it.
func TestHarnessDestroy_TheChecksSeeTheDestroyCall(t *testing.T) {
	call := "harness vm destroy qa-pve-07-harness 690 " + destroyFlags
	if !isWrite(call) || !vmDestroyCall.MatchString(call) {
		t.Errorf("%q: write %t, VM destroy %t, want both", call, isWrite(call), vmDestroyCall.MatchString(call))
	}
	if vmDestroyCall.MatchString("api delete /nodes/qa-pve-07/qemu/690/snapshot/s1 qa-pve-07-harness") {
		t.Error("a snapshot delete reads as a VM destroy")
	}
	if !namesADestroy([]byte("x=$(\"$PVEFORGE_BIN\" harness vm destroy t 690)\n")) || namesADestroy([]byte("harness_vm_delete 690 snapshot/s1\n")) {
		t.Error("namesADestroy does not tell a destroy from a snapshot delete")
	}
	lib, err := os.ReadFile(filepath.Join(harnessDir, "lib.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !namesADestroy(lib) {
		t.Error("lib.sh names no destroy")
	}
}

// destroyCases drive harness_vm_destroy through lib alone.
func destroyCases(t *testing.T) []harnessCase {
	t.Helper()
	const (
		created = `harness_vm_create 690 '{"cores":"1"}'` + "\n"
		upid    = "UPID:the-task:"
		answer  = "ans=$(harness_vm_destroy 690)\necho \"ANS=$ans\" >&2\n"
	)
	destroyed := "harness vm destroy qa-pve-07-harness 690 " + destroyFlags
	cs := []harnessCase{
		{name: "destroy: a proven destroy prints the task's UPID", resp: map[string]string{pDestroy: destroyReport(upid)}, body: stdInit + created + answer,
			wantErr: `ANS="` + upid + `"`, wantLast: destroyed},
		{name: "destroy: not-proven with status 1 prints the task's UPID", resp: map[string]string{pDestroy: unprovenReport(upid)}, rc: map[string]int{pDestroy: 1}, body: stdInit + created + answer,
			wantErr: `ANS="` + upid + `"`, wantLast: destroyed},
		// The pool and the tag are the site file's, not the verb's defaults.
		{name: "destroy: the site file's pool and tag", outerEnv: exampleOuterEnv(t, "OUTER_POOL=otherpool", "OUTER_TAG=othertag"),
			resp: map[string]string{
				"get /pools poolid=otherpool": `[{"poolid":"otherpool","members":[{"type":"qemu","vmid":690,"node":"qa-pve-07"}]}]`,
				keyConf:                       `{"tags":"othertag"}`,
			},
			body:     stdInit + created + "harness_vm_destroy 690\n",
			wantLast: "harness vm destroy qa-pve-07-harness 690 --yes --roster R --created-file C --pool otherpool --tag othertag -o json"},
		{name: "destroy: api delete of the VM is not served", body: stdInit + `_harness_api delete /nodes/qa-pve-07/qemu/690` + "\n", wantCode: 98, wantErr: "api delete of a VM is refused"},
	}
	// Every other answer stops the script with the verb's status.
	for _, c := range []struct {
		name, resp string
		rc, want   int
	}{
		{"status 3", "", 3, 3},
		{"status 4", "", 4, 4},
		{"status 130", "", 130, 130},
		{"status 143", "", 143, 143},
		{"status 1, nothing on stdout", "", 1, 1},
		{"status 1, a report saying gone", destroyReport(upid), 1, 1},
		{"status 3, a not-proven report", unprovenReport(upid), 3, 3},
		{"status 130, a not-proven report", unprovenReport(upid), 130, 130},
		{"status 0, no upid", `{"proof":"gone","result":"destroyed"}`, 0, 1},
		{"status 0, nothing on stdout", "", 0, 1},
		{"status 0, a upid that is no string", `{"proof":"gone","upid":7}`, 0, 1},
		{"status 0, two reports", destroyReport(upid) + destroyReport(upid), 0, 1},
		{"status 1, not-proven without a upid", `{"proof":"not-proven"}`, 1, 1},
	} {
		for form, call := range map[string]string{
			"plain": answer,
			"if !":  "if ! harness_vm_destroy 690; then echo CONTINUED >&2; fi\necho CONTINUED >&2\n",
		} {
			cs = append(cs, harnessCase{name: "destroy " + form + ": " + c.name, resp: map[string]string{pDestroy: c.resp}, rc: map[string]int{pDestroy: c.rc},
				body: stdInit + created + call, wantCode: c.want, wantErr: "harness vm destroy failed", wantNotErr: map[string]string{"plain": "ANS=", "if !": "CONTINUED"}[form], wantLast: destroyed})
		}
	}
	return cs
}

// Each leg of the verb's gone-proof that can fail after the destroy task
// ended (status 1, proof=not-proven): lib.sh hands the task to
// harness_vm_gone, which judges it again and still fails.
func TestProbe_UnprovenDestroyIsStillJudged(t *testing.T) {
	for name, c := range map[string]struct {
		edit func(s *probeSpec)
		want string
	}{
		"task WARNINGS": {func(s *probeSpec) {
			s.resp[pTask] = taskStatus(upid690, "qa-pve-07", "qmdestroy", "690", "stopped", "WARNINGS: 1")
		}, "the destroy task " + upid690 + " is not a stopped qmdestroy of VM 690"},
		"nextid fails":        {func(s *probeSpec) { s.goneRC = map[string]int{pNextID: 1} }, "/cluster/nextid did not answer 200"},
		"the pool unreadable": {func(s *probeSpec) { s.goneRC = map[string]int{pPool: 1} }, "reading pool pveforge-harness failed"},
	} {
		t.Run(name, func(t *testing.T) {
			s := zfsWorld()
			s.resp[pDestroy] = unprovenReport(upid690)
			s.rc[pDestroy] = map[int]int{0: 1}
			s.destroyLands = []string{"690"}
			c.edit(&s)
			r := runProbe(t, s)
			want := "VM 690 is not proven gone after the destroy: " + c.want
			if r.code != 4 || !strings.Contains(r.stderr, want) {
				t.Errorf("exit %d, want 4 and %q:\n%s", r.code, want, r.stderr)
			}
			if got := r.evidence(t, "destroy.out"); got != `"`+upid690+`"`+"\n" {
				t.Errorf("the wrapper returned %q, want the verb's UPID", got)
			}
			if _, ok := r.rule(); ok {
				t.Error("an unproven destroy wrote the rule")
			}
		})
	}
}
