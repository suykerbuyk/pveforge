package pve

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
)

// The run-state rule of CreateSnapshot: vmstate is required of the created
// snapshot UNLESS the collision read (the first snapshot list) showed the
// guest stopped — its "current" entry carrying running=0. PVE saves RAM only
// for a running guest, so a stopped guest's snapshot can never carry vmstate.

// runList builds a snapshot-list body whose "current" entry carries the given
// raw JSON for running (empty means: no running field at all).
func runList(running string, extra ...string) string {
	cur := `{"name":"current","description":"You are here!","snaptime":0`
	if running != "" {
		cur += `,"running":` + running
	}
	cur += `}`
	return `{"data":[` + strings.Join(append([]string{cur}, extra...), ",") + `]}`
}

const (
	newDiskOnly = `{"name":"s1","snaptime":1700000000}`
	newWithRAM  = `{"name":"s1","snaptime":1700000000,"vmstate":1}`
)

// RS1: a stopped guest's disk-only snapshot is success, and the wire still
// carries vmstate=1 (the race argument in CreateSnapshot's doc comment).
func TestCreateSnapshot_StoppedGuestDiskOnlyIsSuccess(t *testing.T) {
	f, c := newSnapshotFixture(t, "qa-pve-01", 100, runList("0"), runList("0", newDiskOnly))
	if err := c.CreateSnapshot(context.Background(), "qa-pve-01", 100, "s1", ""); err != nil {
		t.Fatalf("CreateSnapshot on a stopped guest: %v", err)
	}
	if got := f.createForm.Get("vmstate"); got != "1" {
		t.Errorf("form vmstate = %q, want 1: vmstate=1 is sent for a stopped guest too", got)
	}
	if got := atomic.LoadInt32(&f.createCalls); got != 1 {
		t.Errorf("create hit %d times, want 1", got)
	}
}

// RS2: the rule does not FORBID vmstate on a stopped guest.
func TestCreateSnapshot_StoppedGuestWithVmstateIsSuccess(t *testing.T) {
	_, c := newSnapshotFixture(t, "qa-pve-01", 100, runList("0"), runList("0", newWithRAM))
	if err := c.CreateSnapshot(context.Background(), "qa-pve-01", 100, "s1", ""); err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}
}

// RS3: a running guest with vmstate is success (unchanged).
func TestCreateSnapshot_RunningGuestWithVmstateIsSuccess(t *testing.T) {
	_, c := newSnapshotFixture(t, "qa-pve-01", 100, runList("1"), runList("1", newWithRAM))
	if err := c.CreateSnapshot(context.Background(), "qa-pve-01", 100, "s1", ""); err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}
}

// RS4: a running guest whose snapshot has no vmstate still fails, and the
// message says the snapshot EXISTS and is disk-only (not "absent").
func TestCreateSnapshot_RunningGuestWithoutVmstateFails(t *testing.T) {
	f, c := newSnapshotFixture(t, "qa-pve-01", 100, runList("1"), runList("1", newDiskOnly))
	err := c.CreateSnapshot(context.Background(), "qa-pve-01", 100, "s1", "")
	if err == nil {
		t.Fatal("expected an error: a running guest's snapshot carries no vm state")
	}
	for _, want := range []string{"vmstate", "EXISTS", "disk-only", "task reported success but the snapshot has no vm state captured"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %v, want it to contain %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "absent") {
		t.Errorf("error = %v: the snapshot IS present", err)
	}
	if got := atomic.LoadInt32(&f.createCalls); got != 1 {
		t.Errorf("create hit %d times, want 1", got)
	}
}

// RS5: every answer other than a plain JSON 0 requires vmstate (fail closed).
func TestCreateSnapshot_UnclearRunStateRequiresVmstate(t *testing.T) {
	for _, tc := range []struct{ name, running string }{
		{"running field absent", ""},
		{"running null", `null`},
		{"running string zero", `"0"`},
		{"running false", `false`},
		{"running 2", `2`},
		{"running decimal zero", `0.0`},
		{"running empty string", `""`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, c := newSnapshotFixture(t, "qa-pve-01", 100, runList(tc.running), runList(tc.running, newDiskOnly))
			err := c.CreateSnapshot(context.Background(), "qa-pve-01", 100, "s1", "")
			if err == nil || !strings.Contains(err.Error(), "vmstate") {
				t.Fatalf("err = %v, want the vmstate failure: only a plain 0 counts as stopped", err)
			}
		})
	}
}

// RS6: the run state comes from the COLLISION list, never from the verify
// list. Both directions, so neither list can be the one that is read.
func TestCreateSnapshot_RunStateIsReadFromTheCollisionList(t *testing.T) {
	t.Run("collision running, verify stopped: still requires vmstate", func(t *testing.T) {
		_, c := newSnapshotFixture(t, "qa-pve-01", 100, runList("1"), runList("0", newDiskOnly))
		if err := c.CreateSnapshot(context.Background(), "qa-pve-01", 100, "s1", ""); err == nil {
			t.Fatal("want the vmstate failure: the collision read saw the guest running")
		}
	})
	t.Run("collision stopped, verify running: accepted", func(t *testing.T) {
		_, c := newSnapshotFixture(t, "qa-pve-01", 100, runList("0"), runList("1", newDiskOnly))
		if err := c.CreateSnapshot(context.Background(), "qa-pve-01", 100, "s1", ""); err != nil {
			t.Fatalf("want success: the collision read saw the guest stopped: %v", err)
		}
	})
}

// RS7 (T7): no new request. The sequence is exactly list, create, task
// polling, list: no status/current, no config, no other read.
func TestCreateSnapshot_RequestSequenceHasNoRunStateRead(t *testing.T) {
	f, c := newSnapshotFixture(t, "qa-pve-01", 100, runList("0"), runList("0", newDiskOnly))
	if err := c.CreateSnapshot(context.Background(), "qa-pve-01", 100, "s1", ""); err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}
	f.mu.Lock()
	seq := append([]string(nil), f.seq...)
	f.mu.Unlock()
	const list, post = "GET /nodes/qa-pve-01/qemu/100/snapshot", "POST /nodes/qa-pve-01/qemu/100/snapshot"
	if len(seq) < 3 || seq[0] != list || seq[1] != post || seq[len(seq)-1] != list {
		t.Fatalf("request sequence = %v, want list, create, task polling, list", seq)
	}
	for _, r := range seq[2 : len(seq)-1] {
		if !strings.Contains(r, "/tasks/") {
			t.Errorf("unexpected request %q between the create and the verify read; sequence %v", r, seq)
		}
	}
	for _, r := range seq {
		if strings.Contains(r, "/status/current") || strings.HasSuffix(r, "/config") {
			t.Errorf("request %q: the run state must come from the snapshot list, not a VM read", r)
		}
	}
}

// RS8: guestSeenStopped itself, decoded from real JSON, including the shapes
// that must NOT read as stopped.
func TestGuestSeenStopped(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want bool
	}{
		{"running 0", `[{"name":"current","running":0}]`, true},
		{"running 0 with spaces", `[{"name":"current","running": 0 }]`, true},
		{"running 1", `[{"name":"current","running":1}]`, false},
		{"running absent", `[{"name":"current"}]`, false},
		{"running null", `[{"name":"current","running":null}]`, false},
		{"running string 0", `[{"name":"current","running":"0"}]`, false},
		{"running false", `[{"name":"current","running":false}]`, false},
		{"no current entry", `[{"name":"snap1","running":0}]`, false},
		{"current by another case", `[{"name":"Current","running":0}]`, false},
		{"empty list", `[]`, false},
		{"null element then stopped current", `[null,{"name":"current","running":0}]`, true},
		{"a snapshot's running does not count", `[{"name":"current","running":1},{"name":"s","running":0}]`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var entries []*snapshotListEntry
			if err := json.Unmarshal([]byte(tc.body), &entries); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if got := guestSeenStopped(entries); got != tc.want {
				t.Errorf("guestSeenStopped = %v, want %v", got, tc.want)
			}
		})
	}
}

// RS9: the extra field must not change what ListSnapshots hands back: the
// go-proxmox fields still decode, a JSON null element stays nil, and an empty
// list stays non-nil.
func TestListSnapshots_StillDecodesAfterRunningField(t *testing.T) {
	_, c := newSnapshotFixture(t, "qa-pve-01", 100, `{"data":[{"name":"current","running":1},null,{"name":"s1","snaptime":5,"vmstate":1,"parent":"current","description":"d"}]}`)
	snaps, err := c.ListSnapshots(context.Background(), "qa-pve-01", 100)
	if err != nil {
		t.Fatalf("ListSnapshots: %v", err)
	}
	if len(snaps) != 3 || snaps[1] != nil || snaps[0].Name != "current" || snaps[2].Name != "s1" || snaps[2].Vmstate != 1 || snaps[2].Snaptime != 5 || snaps[2].Parent != "current" || snaps[2].Description != "d" {
		t.Fatalf("decoded = %+v", snaps)
	}
	_, c2 := newSnapshotFixture(t, "qa-pve-01", 100, `{"data":[]}`)
	empty, err := c2.ListSnapshots(context.Background(), "qa-pve-01", 100)
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("empty list = %v, %v: want non-nil empty", empty, err)
	}
}
