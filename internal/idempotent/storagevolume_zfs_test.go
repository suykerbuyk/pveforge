package idempotent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"

	"github.com/suykerbuyk/pveforge/internal/pve"
)

// zfsFreeClient is a REAL *pve.Client (so RawRequest builds and sends the real
// request bytes) with the two methods a test must own: the node name and the
// task wait, which records the UPID instead of polling.
type zfsFreeClient struct {
	*pve.Client
	node  string
	waits []string
}

func (z *zfsFreeClient) Node() string { return z.node }
func (z *zfsFreeClient) WaitForTask(_ context.Context, _, upid string) error {
	z.waits = append(z.waits, upid)
	return nil
}

// AC-A3: a leaked ZFS linked clone is freed by EXACTLY ONE DELETE whose escaped
// path carries the listed compound volid with %2F, never the base row and never
// the decoy clone of another VM. Expected bytes are literals.
func TestVolumeFreeOrphans_ZFSLeakedClone_ExactDeleteBytes(t *testing.T) {
	type seen struct{ method, requestURI, path string }
	var (
		mu   sync.Mutex
		reqs []seen
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reqs = append(reqs, seen{r.Method, r.RequestURI, r.URL.Path})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/nodes/n/storage/z/status":
			_, _ = w.Write([]byte(`{"data":{"storage":"z","type":"zfspool","shared":0}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/nodes/n/storage/z/content":
			_, _ = w.Write([]byte(`{"data":[` +
				`{"volid":"z:base-9-disk-0","vmid":9,"content":"images"},` +
				`{"volid":"z:base-9-disk-0/vm-6-disk-0","vmid":6,"content":"images"},` +
				`{"volid":"z:base-9-disk-0/vm-5-disk-0","vmid":5,"content":"images"}]}`))
		case r.Method == http.MethodDelete:
			_, _ = w.Write([]byte(`{"data":"UPID:n:0001:0002:0003:imgdel:5:root@pam:"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	pc, err := pve.NewClient(pve.ClientConfig{BaseURLOverride: srv.URL, TokenID: "root@pam!pveforge", TokenSecret: "s"})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	zc := &zfsFreeClient{Client: pc, node: "n"}
	op := &VolumeFreeOrphans{Client: zc, Scanner: pc, Storage: "z", VMID: 5, CompleteVMIDs: []int{}}

	cur, err := op.Read(context.Background())
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if cur != `["z:base-9-disk-0/vm-5-disk-0"]` {
		t.Fatalf("Read = %s; want exactly the leaked compound volid", cur)
	}
	if err := op.Apply(context.Background()); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	var deletes []seen
	for _, r := range reqs {
		if r.method != http.MethodGet {
			deletes = append(deletes, r)
		}
	}
	want := []seen{{http.MethodDelete,
		"/nodes/n/storage/z/content/z:base-9-disk-0%2Fvm-5-disk-0",
		"/nodes/n/storage/z/content/z:base-9-disk-0/vm-5-disk-0"}}
	if !reflect.DeepEqual(deletes, want) {
		t.Fatalf("non-GET requests = %+v; want exactly %+v", deletes, want)
	}
	if !reflect.DeepEqual(op.Applied, []string{"z:base-9-disk-0/vm-5-disk-0"}) {
		t.Fatalf("Applied = %q; want the one compound volid verbatim", op.Applied)
	}
	if !reflect.DeepEqual(zc.waits, []string{"UPID:n:0001:0002:0003:imgdel:5:root@pam:"}) {
		t.Fatalf("waits = %q; want the one UPID", zc.waits)
	}
}
