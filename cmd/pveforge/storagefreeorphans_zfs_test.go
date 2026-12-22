package main

import (
	"strings"
	"testing"

	"github.com/suykerbuyk/pveforge/internal/pvefake"
	"github.com/suykerbuyk/pveforge/internal/roster"
)

const zfsUPID = "UPID:qa-pve-01:00000001:00000002:00000003:imgdel:5:root@pam:"

// zfsFreeRun drives the whole `storage free-orphans` command against a node whose
// root VM list is empty (no VM 5) and whose storage "z" serves statusBody and a
// content list holding the base row, a decoy clone of VM 6 and rows.
func zfsFreeRun(t *testing.T, statusBody, rows string) (code int, stdout, stderr string, reqs []string) {
	t.Helper()
	content := `{"volid":"z:base-9-disk-0","vmid":9,"content":"images"},` +
		`{"volid":"z:base-9-disk-0/vm-6-disk-0","vmid":6,"content":"images"}`
	if rows != "" {
		content += "," + rows
	}
	routes := map[string]string{
		"GET /api2/json/nodes/qa-pve-01/storage/z/content":                                `{"data":[` + content + `]}`,
		"DELETE /api2/json/nodes/qa-pve-01/storage/z/content/z:base-9-disk-0/vm-5-disk-0": `{"data":"` + zfsUPID + `"}`,
		"DELETE /api2/json/nodes/qa-pve-01/storage/z/content/z:vm-5-disk-0":               `{"data":"` + zfsUPID + `"}`,
		"GET /api2/json/nodes/qa-pve-01/tasks/" + zfsUPID + "/status":                     `{"data":{"status":"stopped","exitstatus":"OK"}}`,
	}
	if statusBody != "" {
		routes["GET /api2/json/nodes/qa-pve-01/storage/z/status"] = `{"data":` + statusBody + `}`
	}
	exec := func(cmd string) (string, string, int) {
		switch {
		case strings.HasPrefix(cmd, "readlink /etc/pve/local"):
			return "nodes/qa-pve-01\n", "", 0
		case strings.Contains(cmd, "/cluster/status"):
			return `[{"type":"cluster","name":"c","nodes":1,"quorate":1}]`, "", 0
		case strings.Contains(cmd, "/qemu"):
			return "[]", "", 0
		}
		return "", "", 0
	}
	rp, _, rf := accessSetupExec(t, routes, exec)
	code, stdout, stderr = runRootArgs("storage", "free-orphans", "qa-pve-01", "z", "5", "--roster", rp)
	return code, stdout, stderr, rf.got()
}

// The freed list prints the compound volid verbatim, and the one DELETE named it.
func TestStorageFreeOrphans_ZFSLeakedClone_FreedListVerbatim(t *testing.T) {
	code, stdout, stderr, reqs := zfsFreeRun(t, `{"storage":"z","type":"zfspool","shared":0}`,
		`{"volid":"z:base-9-disk-0/vm-5-disk-0","vmid":5,"content":"images"}`)
	if code != 0 {
		t.Fatalf("exit %d; stderr=%q", code, stderr)
	}
	if want := "qa-pve-01: freed 1 orphan volume(s) on z: z:base-9-disk-0/vm-5-disk-0\n"; stdout != want {
		t.Errorf("stdout = %q; want %q", stdout, want)
	}
	var deletes []string
	for _, r := range reqs {
		if strings.HasPrefix(r, "DELETE ") {
			deletes = append(deletes, r)
		}
	}
	if len(deletes) != 1 || deletes[0] != "DELETE /api2/json/nodes/qa-pve-01/storage/z/content/z:base-9-disk-0/vm-5-disk-0" {
		t.Errorf("DELETEs = %q; want exactly the one compound volid", deletes)
	}
}

// On a storage whose type is not zfspool the same compound row is not selected:
// "nothing freed" and no DELETE.
func TestStorageFreeOrphans_ZFSLeakedClone_NotOnLVMThin(t *testing.T) {
	code, stdout, stderr, reqs := zfsFreeRun(t, `{"storage":"z","type":"lvmthin","shared":0}`,
		`{"volid":"z:base-9-disk-0/vm-5-disk-0","vmid":5,"content":"images"}`)
	if code != 0 || !strings.Contains(stdout, "nothing freed") {
		t.Fatalf("exit %d stdout=%q stderr=%q", code, stdout, stderr)
	}
	for _, r := range reqs {
		if strings.HasPrefix(r, "DELETE ") {
			t.Errorf("unexpected %s", r)
		}
	}
}

// The "nothing freed" message names the compound shape too (AC-A6), anchored so
// the test FAILS when the anchor text is absent (instrument 23).
func TestStorageFreeOrphans_NothingFreedMessageNamesCompoundShape(t *testing.T) {
	_, stdout, _, _ := zfsFreeRun(t, `{"storage":"z","type":"zfspool","shared":0}`, "")
	want := "qa-pve-01: no orphan volumes matching vm-5-* (or a ZFS linked clone's base-*/vm-5-*) on z; nothing freed\n"
	if stdout != want {
		t.Errorf("stdout = %q; want %q", stdout, want)
	}
}

// A5-d at the CLI: on the shared (cluster) path the scanner re-reads the status
// itself; when that second read is typeless the COMPOUND row is skipped, the
// plain row is still freed, and the command prints exactly one stderr note.
func TestStorageFreeOrphans_ZFSLeakedClone_TypelessStatusNotePrinted(t *testing.T) {
	// every read after the command's own is typeless (a persistent condition: the
	// note is reported ONCE although Run scans again after Apply)
	sharedNoteRun(t, func(hit int) bool { return hit >= 2 })
}

// F2 regression: the status is typed on the command's read, typeless on the
// scanner's FIRST read, and typed again on Run's post-Apply re-read. The note
// from the first scan must still be printed, exactly once.
func TestStorageFreeOrphans_ZFSLeakedClone_NoteSurvivesTransientStatusFailure(t *testing.T) {
	sharedNoteRun(t, func(hit int) bool { return hit == 2 })
}

// sharedNoteRun serves a shared zfspool whose status read number N (1-based) is
// typeless when typeless(N), and asserts exit 0, the plain row freed, and
// exactly one validation note on stderr.
func sharedNoteRun(t *testing.T, typeless func(hit int) bool) {
	t.Helper()
	var statusHits int
	routes := map[string]string{
		"GET /api2/json/nodes/qa-pve-01/storage/z/content": `{"data":[` +
			`{"volid":"z:base-9-disk-0","vmid":9,"content":"images"},` +
			`{"volid":"z:base-9-disk-0/vm-6-disk-0","vmid":6,"content":"images"},` +
			`{"volid":"z:vm-5-disk-0","vmid":5,"content":"images"},` +
			`{"volid":"z:base-9-disk-0/vm-5-disk-1","vmid":5,"content":"images"}]}`,
		"DELETE /api2/json/nodes/qa-pve-01/storage/z/content/z:vm-5-disk-0": `{"data":"` + zfsUPID + `"}`,
		"GET /api2/json/nodes/qa-pve-01/tasks/" + zfsUPID + "/status":       `{"data":{"status":"stopped","exitstatus":"OK"}}`,
	}
	srv, rf := newRouteFakeFunc(t, func(key string) (string, bool) {
		if key == "GET /api2/json/nodes/qa-pve-01/storage/z/status" {
			statusHits++
			if typeless(statusHits) {
				return `{"data":{"storage":"z","shared":1}}`, true
			}
			return `{"data":{"storage":"z","type":"zfspool","shared":1}}`, true
		}
		b, ok := routes[key]
		return b, ok
	})
	fs := pvefake.NewSSHServer(t)
	fs.HandleExec(func(cmd string) (string, string, int) {
		switch {
		case strings.HasPrefix(cmd, "readlink /etc/pve/local"):
			return "nodes/qa-pve-01\n", "", 0
		case strings.Contains(cmd, "/cluster/resources"):
			return `[]`, "", 0
		case strings.Contains(cmd, "/cluster/status"):
			return `[{"type":"cluster","name":"c","nodes":1,"quorate":1},{"type":"node","name":"qa-pve-01","online":1}]`, "", 0
		}
		return "", "", 0
	})
	rp := newTestRosterWithSSHTarget(t, srv, fs)
	t.Setenv(roster.PassphraseEnvVar, rosterPassphrase)
	rootAt(t, fs)

	code, stdout, stderr := runRootArgs("storage", "free-orphans", "qa-pve-01", "z", "5", "--roster", rp)
	if code != 0 {
		t.Fatalf("exit %d; stderr=%q", code, stderr)
	}
	if want := "qa-pve-01: freed 1 orphan volume(s) on z: z:vm-5-disk-0\n"; stdout != want {
		t.Errorf("stdout = %q; want %q", stdout, want)
	}
	if n := strings.Count(stderr, "note: qa-pve-01: storage \"z\" on \"qa-pve-01\": the storage type could not be validated ("); n != 1 {
		t.Errorf("want exactly one validation note on stderr; got %d in %q", n, stderr)
	}
	if !strings.Contains(stderr, "compound linked-clone volids were skipped\n") {
		t.Errorf("note text incomplete in %q", stderr)
	}
	if statusHits < 3 {
		t.Errorf("status read %d times; want at least 3 (the command's own, the scanner's, the re-read's scanner)", statusHits)
	}
	for _, r := range rf.got() {
		if strings.HasPrefix(r, "DELETE ") && !strings.HasSuffix(r, "/content/z:vm-5-disk-0") {
			t.Errorf("unexpected %s", r)
		}
	}
}
