package pve

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	proxmox "github.com/suykerbuyk/go-proxmox"
)

// zfsFake serves one storage "z" on node "n": a status carrying statusBody
// (empty means a 404), and a content list made of the BASE row z:base-9-disk-0
// (vmid 9) and a DECOY clone of ANOTHER VM (z:base-9-disk-0/vm-6-disk-0, vmid
// 6) plus the rows under test (instrument 11/vacuity: both are in every case).
func zfsFake(t *testing.T, statusBody string, rows string) *Client {
	t.Helper()
	return zfsFakeWithClaims(t, statusBody, rows, nil)
}

// zfsFakeWithClaims additionally serves, per VM, a config whose scsi0 slot
// claims the volid in claims[vmid] (and an empty snapshot list), for the
// claimed-set cases. VMs not in claims 404 on their config.
func zfsFakeWithClaims(t *testing.T, statusBody string, rows string, claims map[int]string) *Client {
	t.Helper()
	const fixed = `{"volid":"z:base-9-disk-0","vmid":9,"content":"images"},` +
		`{"volid":"z:base-9-disk-0/vm-6-disk-0","vmid":6,"content":"images"}`
	content := fixed
	if rows != "" {
		content += "," + rows
	}
	return testClient(t, newFakeAPIServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/nodes/n/storage/z/status":
			if statusBody == "" {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte(`{"data":` + statusBody + `}`))
		case "/nodes/n/qemu":
			var vms []string
			for vmid := range claims {
				vms = append(vms, fmt.Sprintf(`{"vmid":%d}`, vmid))
			}
			_, _ = w.Write([]byte(`{"data":[` + strings.Join(vms, ",") + `]}`))
		case "/nodes/n/storage/z/content":
			_, _ = w.Write([]byte(`{"data":[` + content + `]}`))
		default:
			for vmid, volid := range claims {
				cfg := fmt.Sprintf("/nodes/n/qemu/%d/config", vmid)
				snap := fmt.Sprintf("/nodes/n/qemu/%d/snapshot", vmid)
				if r.URL.Path == cfg {
					_, _ = w.Write([]byte(fmt.Sprintf(`{"data":{"digest":"d%d","scsi0":%q}}`, vmid, volid+",size=1G")))
					return
				}
				if r.URL.Path == snap {
					_, _ = w.Write([]byte(`{"data":[{"name":"current"}]}`))
					return
				}
			}
			http.NotFound(w, r)
		}
	}))
}

const zfsStatus = `{"storage":"z","type":"zfspool","shared":0}`

// AC-A1: the gap, RED on ede975d. The leaked linked clone's compound volid must
// be selected for vmid 5 through BOTH complete paths; the plain row stays.
func TestZFSLeakedClone_CompoundVolidSelected_BothPaths(t *testing.T) {
	rows := `{"volid":"z:vm-5-disk-0","vmid":5,"content":"images"},` +
		`{"volid":"z:base-9-disk-0/vm-5-disk-1","vmid":5,"content":"images"}`
	want := []string{"z:base-9-disk-0/vm-5-disk-1", "z:vm-5-disk-0"}

	c := zfsFake(t, zfsStatus, rows)
	node, err := c.OrphanVolumesForVMIDWithVMList(context.Background(), "n", "z", 5, []int{})
	if err != nil {
		t.Fatalf("node path: %v", err)
	}
	var got []string
	for _, o := range node {
		got = append(got, o.Volid)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("node path selected %q; want %q", got, want)
	}

	cl, err := c.OrphanVolumesClusterForVMID(context.Background(), "n", "z", 5, []NodeVMID{})
	if err != nil {
		t.Fatalf("cluster path: %v", err)
	}
	got = nil
	for _, o := range cl {
		got = append(got, o.Volid)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("cluster path selected %q; want %q", got, want)
	}
}

// zrow renders one content row; the volid is JSON-escaped so hostile bytes
// (NUL, tab, newline) reach the wire as PVE would send them.
func zrow(volid string, vmid int) string {
	v, _ := json.Marshal(volid)
	return fmt.Sprintf(`{"volid":%s,"vmid":%d,"content":"images"}`, v, vmid)
}

func zvolids(l []*proxmox.StorageContent) []string {
	var out []string
	for _, o := range l {
		out = append(out, o.Volid)
	}
	return out
}

type zcase struct {
	name    string
	status  string // "" = 404 status
	rows    string // the row(s) under test, JSON, comma-joined
	vmid    int    // requested vmid (default 5)
	present []int  // VMs in the complete list, each claiming volid claims[vmid]
	claims  map[int]string
	want    []string // literal expected selected volids, sorted
	note    bool     // cluster path must report the type-validation note
}

// runBothPaths runs one case through the node path AND the cluster path, whole
// (the fake serves base+decoy rows in every case) and asserts the literal result.
func runBothPaths(t *testing.T, tc zcase) {
	t.Helper()
	vmid := tc.vmid
	if vmid == 0 {
		vmid = 5
	}
	c := zfsFakeWithClaims(t, tc.status, tc.rows, tc.claims)
	present := tc.present
	if present == nil {
		present = []int{}
	}
	pairs := make([]NodeVMID, 0, len(present))
	for _, v := range present {
		pairs = append(pairs, NodeVMID{Node: "n", VMID: v})
	}

	nodeGot, nerr := c.OrphanVolumesForVMIDWithVMList(context.Background(), "n", "z", vmid, present)
	if tc.status == "" || !strings.Contains(tc.status, `"type"`) || strings.Contains(tc.status, `"type":""`) {
		// Existing behaviour, unchanged: the node path refuses on a status read
		// failure or a typeless status (refuseIfShared). Pinned, not hidden.
		if nerr == nil {
			t.Errorf("node path: want the pre-existing status refusal, got %q", zvolids(nodeGot))
		}
	} else {
		if nerr != nil {
			t.Fatalf("node path: %v", nerr)
		}
		if g := zvolids(nodeGot); !reflect.DeepEqual(g, tc.want) {
			t.Errorf("node path selected %q; want %q", g, tc.want)
		}
	}

	var notes []string
	ctx := WithOrphanNotes(context.Background(), func(s string) { notes = append(notes, s) })
	clGot, cerr := c.OrphanVolumesClusterForVMID(ctx, "n", "z", vmid, pairs)
	if cerr != nil {
		t.Fatalf("cluster path: %v", cerr)
	}
	if g := zvolids(clGot); !reflect.DeepEqual(g, tc.want) {
		t.Errorf("cluster path selected %q; want %q", g, tc.want)
	}
	if tc.note != (len(notes) == 1) || (tc.note && !strings.Contains(notes[0], "the storage type could not be validated")) {
		t.Errorf("cluster path notes = %q; want note=%v", notes, tc.note)
	}
	if !tc.note && len(notes) != 0 {
		t.Errorf("unexpected notes %q", notes)
	}
}

func TestZFSLeakedClone_SelectorTable(t *testing.T) {
	// comp255 pads a component prefix ("vm-5-") with name bytes to EXACTLY 255.
	comp255 := func(prefix string) string {
		c := prefix + strings.Repeat("a", 255-len(prefix))
		if len(c) != 255 {
			t.Fatalf("fixture %q is %d bytes; want 255", prefix, len(c))
		}
		return c
	}
	cases := []zcase{
		{name: "A2-1 plain", status: zfsStatus, rows: zrow("z:vm-5-disk-0", 5), want: []string{"z:vm-5-disk-0"}},
		{name: "A2-2 compound", status: zfsStatus, rows: zrow("z:base-9-disk-0/vm-5-disk-0", 5), want: []string{"z:base-9-disk-0/vm-5-disk-0"}},
		{name: "A2-3 base row, vmid 5", status: zfsStatus, rows: zrow("z:base-5-disk-0", 5)},
		{name: "A2-3 base row, vmid arg 9", status: zfsStatus, vmid: 9, rows: zrow("z:base-9-disk-0", 9)},
		{name: "A2-4 clone of another vm", status: zfsStatus, rows: zrow("z:base-9-disk-0/vm-6-disk-0", 6)},
		// A2-4b: the BASE component names the requested vmid (5) and the field says 5,
		// but the OWNER is VM 6: taking the owner from the base component would select it.
		{name: "A2-4b base is vmid 5, owner is vm 6, field 5", status: zfsStatus, rows: zrow("z:base-5-disk-0/vm-6-disk-1", 5)},
		// F3: the plain rule is untouched, so today's laxness stays (a follow-up task
		// tightens it): these two ARE selected, exactly as on ede975d.
		{name: "F3 plain vm-5-../x stays selected", status: zfsStatus, rows: zrow("z:vm-5-../x", 5), want: []string{"z:vm-5-../x"}},
		{name: "F3 plain vm-5-a b stays selected", status: zfsStatus, rows: zrow("z:vm-5-a b", 5), want: []string{"z:vm-5-a b"}},
		{name: "A2-1b plain vm-50 for vmid 5", status: zfsStatus, rows: zrow("z:vm-50-disk-0", 50)},
		// An unparsed shape never aborts the other candidates (SP18).
		{name: "A5 unparsed shape beside valid rows", status: zfsStatus, rows: zrow("z:vm-5-disk-0", 5) + "," + zrow("z:base-9-disk-0/vm-5-a%b", 5) + "," + zrow("z:base-9-disk-0/vm-5-disk-2", 5), want: []string{"z:base-9-disk-0/vm-5-disk-2", "z:vm-5-disk-0"}},
		{name: "A2-5 base owned by same vmid", status: zfsStatus, rows: zrow("z:base-5-disk-0/vm-5-disk-1", 5)},
		{name: "A2-6 owner is a base", status: zfsStatus, rows: zrow("z:base-9-disk-0/base-5-disk-0", 5)},
		{name: "A2-7 plain state name", status: zfsStatus, rows: zrow("z:vm-5-state-snap1", 5), want: []string{"z:vm-5-state-snap1"}},
		{name: "A2-7 compound state name", status: zfsStatus, rows: zrow("z:base-9-disk-0/vm-5-state-x", 5), want: []string{"z:base-9-disk-0/vm-5-state-x"}},
		{name: "A2-8 second slash", status: zfsStatus, rows: zrow("z:base-9-disk-0/vm-5-disk-0/vm-5-disk-1", 5) + "," + zrow("z:a/b/vm-5-disk-0", 5)},
		{name: "A2-10 lvmthin", status: `{"storage":"z","type":"lvmthin","shared":0}`, rows: zrow("z:base-9-disk-0/vm-5-disk-0", 5)},
		{name: "A2-10 dir", status: `{"storage":"z","type":"dir","shared":0}`, rows: zrow("z:base-9-disk-0/vm-5-disk-0", 5)},
		{name: "A2-11 other storage prefix", status: zfsStatus, rows: zrow("y:base-9-disk-0/vm-5-disk-0", 5)},
		{name: "A2-12 vmid prefix confusion", status: zfsStatus, rows: zrow("z:base-9-disk-0/vm-50-disk-0", 50)},
		// A2-12b/c: name and field each must EQUAL the requested vmid; a prefix
		// match on either side alone (5 is a prefix of 50) must not select.
		{name: "A2-12b name vm-50, field 5", status: zfsStatus, rows: zrow("z:base-9-disk-0/vm-50-disk-0", 5)},
		{name: "A2-12c name vm-5, field 50", status: zfsStatus, rows: zrow("z:base-9-disk-0/vm-5-disk-0", 50)},
		{name: "A2-13a owner VM exists, unclaimed", status: zfsStatus, rows: zrow("z:base-9-disk-0/vm-5-disk-0", 5), present: []int{5}, claims: map[int]string{5: "z:vm-5-disk-9"}},
		// A2-13b: the claim comes from ANOTHER present VM (7) while VM 5 is absent,
		// so ONLY the claimed-set difference can protect the row (no equivalent mutant).
		{name: "A2-13b claimed by another VM", status: zfsStatus, rows: zrow("z:base-9-disk-0/vm-5-disk-0", 5), present: []int{7}, claims: map[int]string{7: "z:base-9-disk-0/vm-5-disk-0"}},
		{name: "A2-14 base with other clones", status: zfsStatus, rows: zrow("z:base-9-disk-0/vm-5-disk-0", 5) + "," + zrow("z:base-9-disk-0/vm-7-disk-0", 7), want: []string{"z:base-9-disk-0/vm-5-disk-0"}},
		{name: "A2-15a field says 6 for vm-5", status: zfsStatus, rows: zrow("z:base-9-disk-0/vm-5-disk-0", 6)},
		{name: "A2-15b field says 5 for vm-6", status: zfsStatus, rows: zrow("z:base-9-disk-0/vm-6-disk-1", 5)},
		{name: "A2-16 field absent", status: zfsStatus, rows: `{"volid":"z:base-9-disk-0/vm-5-disk-0","content":"images"}`},
		{name: "A2-17 field null", status: zfsStatus, rows: `{"volid":"z:base-9-disk-0/vm-5-disk-0","vmid":null,"content":"images"}`},
		// A2-20: the bound is on the WHOLE component (each at most 255 bytes).
		{name: "A2-20 owner component 255 bytes", status: zfsStatus, rows: zrow("z:base-9-disk-0/"+comp255("vm-5-"), 5), want: []string{"z:base-9-disk-0/" + comp255("vm-5-")}},
		{name: "A2-20 owner component 256 bytes", status: zfsStatus, rows: zrow("z:base-9-disk-0/"+comp255("vm-5-")+"x", 5)},
		{name: "A2-20 base component 255 bytes", status: zfsStatus, rows: zrow("z:"+comp255("base-9-")+"/vm-5-disk-0", 5), want: []string{"z:" + comp255("base-9-") + "/vm-5-disk-0"}},
		{name: "A2-20 base component 256 bytes", status: zfsStatus, rows: zrow("z:"+comp255("base-9-")+"x/vm-5-disk-0", 5)},
		// V2: two distinct compound rows for the same absent vmid both survive, in
		// literal (volid-sorted) order.
		{name: "V2 two compound rows, same owner", status: zfsStatus, rows: zrow("z:base-9-disk-0/vm-5-disk-1", 5) + "," + zrow("z:base-8-disk-0/vm-5-disk-2", 5), want: []string{"z:base-8-disk-0/vm-5-disk-2", "z:base-9-disk-0/vm-5-disk-1"}},
		{name: "A5-c status 404", status: "", rows: zrow("z:vm-5-disk-0", 5) + "," + zrow("z:base-9-disk-0/vm-5-disk-1", 5), want: []string{"z:vm-5-disk-0"}, note: true},
		{name: "A5-d status typeless", status: `{"storage":"z","shared":0}`, rows: zrow("z:vm-5-disk-0", 5) + "," + zrow("z:base-9-disk-0/vm-5-disk-1", 5), want: []string{"z:vm-5-disk-0"}, note: true},
	}
	// Type LOOK-ALIKES: the gate is EXACT. Each serves the compound row for the
	// absent vmid 5 plus the plain row; only the plain row may be selected. (The
	// base row and the decoy clone are always served by the fake.) "zfs" is PVE's
	// ZFS-over-iSCSI type, whose volname grammar and clone behaviour were never
	// measured by this unit.
	for _, lt := range []string{"zfs", "zfspool2", "zfspool-x", "ZFSPOOL", "Zfspool", "zfspool ", " zfspool", "zfs-pool"} {
		cases = append(cases, zcase{
			name:   fmt.Sprintf("type look-alike %q", lt),
			status: fmt.Sprintf(`{"storage":"z","type":%q,"shared":0}`, lt),
			rows:   zrow("z:vm-5-disk-0", 5) + "," + zrow("z:base-9-disk-0/vm-5-disk-1", 5),
			want:   []string{"z:vm-5-disk-0"},
		})
	}
	// the empty type: the cluster path notes and skips the compound; the node path
	// keeps its pre-existing refusal (GetStorage refuses a typeless status).
	cases = append(cases, zcase{name: `type empty string`, status: `{"storage":"z","type":"","shared":0}`,
		rows: zrow("z:vm-5-disk-0", 5) + "," + zrow("z:base-9-disk-0/vm-5-disk-1", 5), want: []string{"z:vm-5-disk-0"}, note: true})
	// the positive control: the exact type selects the compound row.
	cases = append(cases, zcase{name: "type exactly zfspool (positive control)", status: zfsStatus,
		rows: zrow("z:vm-5-disk-0", 5) + "," + zrow("z:base-9-disk-0/vm-5-disk-1", 5), want: []string{"z:base-9-disk-0/vm-5-disk-1", "z:vm-5-disk-0"}})
	// A2-9 hostile names: each its own sub-case, never selected.
	for _, h := range []string{
		"z:base-9-disk-0/vm-5-disk-0%2F", "z:base-9-disk-0/vm-5-a%b",
		"z:base-9-disk-0/vm-5-a b", "z:base-9-disk-0/vm-5-a\tb", "z:base-9-disk-0/vm-5-a\nb",
		"z:base-9-disk-0/vm-5-a\x00b", "z:base-9-disk-0/vm-5-a\x01b", "z:base-9-disk-0/vm-5-aé", "z:base-9-disk-0/vm-5-٣",
		"z:base-9-disk-0/vm-5-", "z:base-9-disk-0/vm-05-disk-0", "z:base-9-disk-0/vm-+5-disk-0", "z:base-9-disk-0/vm--5-disk-0",
		" z:base-9-disk-0/vm-5-disk-0", "z:base-9-disk-0/vm-5-disk-0 ", "z:base-09-disk-0/vm-5-disk-0", "z:base--9-disk-0/vm-5-disk-0",
		"z:base-9-/vm-5-disk-0", "z:base-9-a b/vm-5-disk-0",
	} {
		cases = append(cases, zcase{name: "A2-9 hostile " + fmt.Sprintf("%q", h), status: zfsStatus, rows: zrow(h, 5)})
	}
	// A2-19 false negatives (R2): selected.
	for _, ok := range []string{
		"z:base-9-disk-0/vm-5-.hidden", "z:base-9-disk-0/vm-5--x", "z:base-9-disk-0/vm-5-_x",
		"z:base-9-disk-0/vm-5-a:b", "z:base-9-.x/vm-5-disk-0", "z:base-9-a:b/vm-5-disk-0",
		// a ".." run is in PVE's $ZFS_CHAR_RE class and legal in a ZFS name (V5a)
		"z:base-9-disk-0/vm-5-a..b", "z:base-9-a..b/vm-5-disk-0", "z:base-9-disk-0/vm-5-..", "z:base-9-disk-0/vm-5-.-..-:_",
	} {
		cases = append(cases, zcase{name: "A2-19 accepted " + ok, status: zfsStatus, rows: zrow(ok, 5), want: []string{ok}})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { runBothPaths(t, tc) })
	}
}

// A2-18: a vmid field that is a JSON STRING fails the typed content decode, so
// the whole scan refuses closed through BOTH paths (an error, not "selects
// nothing").
func TestZFSLeakedClone_StringVMIDRefusesTheScan(t *testing.T) {
	c := zfsFake(t, zfsStatus, `{"volid":"z:base-9-disk-0/vm-5-disk-0","vmid":"5","content":"images"}`)
	got, err := c.OrphanVolumesForVMIDWithVMList(context.Background(), "n", "z", 5, []int{})
	if err == nil || len(got) != 0 {
		t.Errorf("node path: got %q err=%v; want a scan error and nothing selected", zvolids(got), err)
	}
	got, err = c.OrphanVolumesClusterForVMID(context.Background(), "n", "z", 5, []NodeVMID{})
	if err == nil || len(got) != 0 {
		t.Errorf("cluster path: got %q err=%v; want a scan error and nothing selected", zvolids(got), err)
	}
}

// A vmid 0 request never authorizes a compound selection even when the field is
// absent/null/0 (decodes to 0).
func TestZFSLeakedClone_VMIDZeroNeverSelects(t *testing.T) {
	c := zfsFake(t, zfsStatus, `{"volid":"z:base-9-disk-0/vm-0-disk-0","vmid":0,"content":"images"}`)
	got, err := c.OrphanVolumesClusterForVMID(context.Background(), "n", "z", 0, []NodeVMID{})
	if err != nil || len(got) != 0 {
		t.Errorf("got %q err=%v; want nothing", zvolids(got), err)
	}
}

// A5-a/b with the type served explicitly: only zfspool selects the compound row
// and no note is reported either way (the note is for an UNVALIDATED type).
func TestZFSLeakedClone_TypeGate_A5ab(t *testing.T) {
	row := zrow("z:base-9-disk-0/vm-5-disk-0", 5)
	runBothPaths(t, zcase{name: "a", status: zfsStatus, rows: row, want: []string{"z:base-9-disk-0/vm-5-disk-0"}})
	runBothPaths(t, zcase{name: "b1", status: `{"storage":"z","type":"lvmthin","shared":0}`, rows: row})
	runBothPaths(t, zcase{name: "b2", status: `{"storage":"z","type":"dir","shared":0}`, rows: row})
}

// A5-c/d on the cluster path: the failing/typeless status skips ONLY the
// compound, with exactly one non-fatal note, and the plain row is still selected
// (asserted inside runBothPaths via the table); here the note TEXT is pinned.
func TestZFSLeakedClone_NoteText(t *testing.T) {
	c := zfsFake(t, "", zrow("z:vm-5-disk-0", 5)+","+zrow("z:base-9-disk-0/vm-5-disk-1", 5))
	var notes []string
	ctx := WithOrphanNotes(context.Background(), func(s string) { notes = append(notes, s) })
	got, err := c.OrphanVolumesClusterForVMID(ctx, "n", "z", 5, []NodeVMID{})
	if err != nil || !reflect.DeepEqual(zvolids(got), []string{"z:vm-5-disk-0"}) {
		t.Fatalf("got %q err=%v", zvolids(got), err)
	}
	if len(notes) != 1 || !strings.HasPrefix(notes[0], `storage "z" on "n": the storage type could not be validated (`) || !strings.HasSuffix(notes[0], "); compound linked-clone volids were skipped") {
		t.Errorf("notes = %q", notes)
	}
}

// F2: the advisory read verb already lists every unclaimed images row, the
// compound row included (no change, pinned with the base and decoy rows).
func TestZFSLeakedClone_StorageOrphansListsCompoundRow(t *testing.T) {
	c := zfsFake(t, zfsStatus, zrow("z:base-9-disk-0/vm-5-disk-0", 5))
	got, err := c.OrphanVolumes(context.Background(), "n", "z")
	if err != nil {
		t.Fatalf("OrphanVolumes: %v", err)
	}
	want := []string{"z:base-9-disk-0", "z:base-9-disk-0/vm-5-disk-0", "z:base-9-disk-0/vm-6-disk-0"}
	if g := zvolids(got); !reflect.DeepEqual(g, want) {
		t.Errorf("listed %q; want %q", g, want)
	}
}

// The third entry point (token-sourced OrphanVolumesForVMID) shares the
// selector: VM 5 absent from the token list selects the compound row; VM 5
// present (claiming something else) does not.
func TestZFSLeakedClone_TokenPathEntryPoint(t *testing.T) {
	row := zrow("z:base-9-disk-0/vm-5-disk-0", 5)
	c := zfsFake(t, zfsStatus, row)
	got, err := c.OrphanVolumesForVMID(context.Background(), "n", "z", 5)
	if err != nil {
		t.Fatalf("absent: %v", err)
	}
	if g := zvolids(got); !reflect.DeepEqual(g, []string{"z:base-9-disk-0/vm-5-disk-0"}) {
		t.Errorf("owner absent: selected %q", g)
	}
	c = zfsFakeWithClaims(t, `{"storage":"z","type":"lvmthin","shared":0}`, row, nil)
	got, err = c.OrphanVolumesForVMID(context.Background(), "n", "z", 5)
	if err != nil || len(got) != 0 {
		t.Errorf("token path on lvmthin: selected %q err=%v; want nothing", zvolids(got), err)
	}
	c = zfsFakeWithClaims(t, zfsStatus, row, map[int]string{5: "z:other:vm-5-disk-9"})
	got, err = c.OrphanVolumesForVMID(context.Background(), "n", "z", 5)
	if err != nil {
		t.Fatalf("present: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("owner present: selected %q; want nothing", zvolids(got))
	}
}

// The cluster scanner reads the storage status itself, lazily: not at all when
// no row is a compound candidate (so an ordinary free makes no extra request),
// and exactly once however many compound candidates there are.
func TestZFSLeakedClone_ClusterScannerStatusReadIsLazyAndOnce(t *testing.T) {
	for _, tc := range []struct {
		name string
		rows string
		hits int
	}{
		{"plain only", zrow("z:vm-5-disk-0", 5), 0},
		{"another VM's compound only", zrow("z:base-9-disk-0/vm-7-disk-0", 7), 0},
		{"two compound candidates", zrow("z:base-9-disk-0/vm-5-disk-0", 5) + "," + zrow("z:base-9-disk-0/vm-5-disk-1", 5), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits int
			c := testClient(t, newFakeAPIServer(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/nodes/n/storage/z/status":
					hits++
					_, _ = w.Write([]byte(`{"data":` + zfsStatus + `}`))
				case "/nodes/n/storage/z/content":
					_, _ = w.Write([]byte(`{"data":[` + tc.rows + `]}`))
				default:
					http.NotFound(w, r)
				}
			}))
			if _, err := c.OrphanVolumesClusterForVMID(context.Background(), "n", "z", 5, []NodeVMID{}); err != nil {
				t.Fatal(err)
			}
			if hits != tc.hits {
				t.Errorf("status read %d times; want %d", hits, tc.hits)
			}
		})
	}
}

// V1 (F3): on the SHARED path the owner-presence list is the whole cluster pair
// list, not node-local. The compound row for vmid 5 is served by storage "z" on
// node "n"; VM configs live on their own node; no config claims the candidate.
func TestZFSLeakedClone_SharedPathOwnerPresenceIsClusterWide(t *testing.T) {
	const row = "z:base-9-disk-0/vm-5-disk-0"
	for _, tc := range []struct {
		name  string
		pairs []NodeVMID
		want  []string
	}{
		{"owner on node B only (absent on n)", []NodeVMID{{Node: "B", VMID: 5}, {Node: "n", VMID: 7}}, nil},
		{"owner on node n only", []NodeVMID{{Node: "n", VMID: 5}, {Node: "B", VMID: 7}}, nil},
		{"owner absent everywhere", []NodeVMID{{Node: "B", VMID: 7}, {Node: "n", VMID: 8}}, []string{row}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testClient(t, newFakeAPIServer(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.URL.Path == "/nodes/n/storage/z/status":
					_, _ = w.Write([]byte(`{"data":` + zfsStatus + `}`))
				case r.URL.Path == "/nodes/n/storage/z/content":
					_, _ = w.Write([]byte(`{"data":[` +
						`{"volid":"z:base-9-disk-0","vmid":9,"content":"images"},` +
						`{"volid":"z:base-9-disk-0/vm-6-disk-0","vmid":6,"content":"images"},` +
						zrow(row, 5) + `]}`))
				default:
					// every pair's config (any node, any vmid) claims an unrelated volid
					for _, node := range []string{"n", "B"} {
						for _, vmid := range []int{5, 7, 8} {
							if r.URL.Path == fmt.Sprintf("/nodes/%s/qemu/%d/config", node, vmid) {
								_, _ = w.Write([]byte(fmt.Sprintf(`{"data":{"digest":"d","scsi0":"z:vm-%d-disk-9,size=1G"}}`, vmid)))
								return
							}
							if r.URL.Path == fmt.Sprintf("/nodes/%s/qemu/%d/snapshot", node, vmid) {
								_, _ = w.Write([]byte(`{"data":[{"name":"current"}]}`))
								return
							}
						}
					}
					http.NotFound(w, r)
				}
			}))
			got, err := c.OrphanVolumesClusterForVMID(context.Background(), "n", "z", 5, tc.pairs)
			if err != nil {
				t.Fatal(err)
			}
			if g := zvolids(got); !reflect.DeepEqual(g, tc.want) {
				t.Errorf("selected %q; want %q", g, tc.want)
			}
		})
	}
}

// V2 on the token-sourced entry point: two compound rows for the same absent
// vmid both survive, in literal order.
func TestZFSLeakedClone_TokenPathKeepsEveryCompoundRow(t *testing.T) {
	c := zfsFake(t, zfsStatus, zrow("z:base-9-disk-0/vm-5-disk-1", 5)+","+zrow("z:base-8-disk-0/vm-5-disk-2", 5))
	got, err := c.OrphanVolumesForVMID(context.Background(), "n", "z", 5)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"z:base-8-disk-0/vm-5-disk-2", "z:base-9-disk-0/vm-5-disk-1"}
	if g := zvolids(got); !reflect.DeepEqual(g, want) {
		t.Errorf("selected %q; want %q", g, want)
	}
}

// The type gate on the TOKEN entry point is exact too (same look-alikes).
func TestZFSLeakedClone_TokenPathTypeGateIsExact(t *testing.T) {
	rows := zrow("z:vm-5-disk-0", 5) + "," + zrow("z:base-9-disk-0/vm-5-disk-1", 5)
	for _, tc := range []struct {
		typ  string
		want []string
	}{
		{"zfspool", []string{"z:base-9-disk-0/vm-5-disk-1", "z:vm-5-disk-0"}},
		{"zfs", []string{"z:vm-5-disk-0"}}, {"zfspool2", []string{"z:vm-5-disk-0"}}, {"zfspool-x", []string{"z:vm-5-disk-0"}},
		{"ZFSPOOL", []string{"z:vm-5-disk-0"}}, {"Zfspool", []string{"z:vm-5-disk-0"}}, {"zfspool ", []string{"z:vm-5-disk-0"}},
		{" zfspool", []string{"z:vm-5-disk-0"}}, {"zfs-pool", []string{"z:vm-5-disk-0"}},
	} {
		t.Run(fmt.Sprintf("%q", tc.typ), func(t *testing.T) {
			c := zfsFake(t, fmt.Sprintf(`{"storage":"z","type":%q,"shared":0}`, tc.typ), rows)
			got, err := c.OrphanVolumesForVMID(context.Background(), "n", "z", 5)
			if err != nil {
				t.Fatal(err)
			}
			if g := zvolids(got); !reflect.DeepEqual(g, tc.want) {
				t.Errorf("selected %q; want %q", g, tc.want)
			}
		})
	}
}
