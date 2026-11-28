package harness

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/suykerbuyk/pveforge/internal/harness/outer"
)

// Acceptance (pveforge-harness-golden-reset, P1): the nested cluster is
// whole, read from the nested API through the guard, never from the outer
// cluster's cache. Open's own checks come first (the rosters, the identity
// of the cluster and of every node, a pinned SSH dial); Accept then asks,
// of every node, through that node's own client:
//
//   - its /cluster/status reports the cluster quorate;
//   - its QDevice is connected (GET /cluster/config/qdevice, which is {}
//     when the node runs none);
//   - the shared storage is active on it;
//   - (unless acceptance is asked to skip ZFS, golden/reset --no-zfs) the
//     nested ZFS storage is what X8 built: pvh-zfs is a zfspool, active,
//     enabled and not shared on it, the cluster's storage config names pool
//     pvhpool, and /nodes/<n>/disks/zfs lists pvhpool ONLINE;
//   - its own status reads (GET /nodes/<node>/status).
//
// Await repeats the whole attempt, Open included, until one passes or the
// deadline: a cluster that is still booting fails an attempt, never the run.

// SharedStorage is the NFS storage every nested node must have active.
const SharedStorage = "pvh-shared"

// ZfsStorage and ZfsPool are the nested ZFS storage X8 builds on each node
// (hack/harness/build/zfs.sh): the cluster storage id and the zpool behind it.
const (
	ZfsStorage = "pvh-zfs"
	ZfsPool    = "pvhpool"
)

// qdeviceConnected is the State corosync-qdevice-tool reports for a
// QDevice that is voting (pve-cluster API2/ClusterConfig.pm passes the
// tool's "State" line through).
const qdeviceConnected = "Connected"

// acceptClient is what Accept needs of a node's client.
type acceptClient interface {
	RawRequest(ctx context.Context, method, path string, params url.Values) (json.RawMessage, error)
}

// Accept checks every vetted node; the first failure is returned, naming the
// node and the check.
func (h *Harness) Accept(ctx context.Context) error { return h.AcceptWith(ctx, true) }

// AcceptWith is Accept with the ZFS checks optional: zfs=false is the
// golden/reset --no-zfs mode, for a build made without NODE_ZFS_GIB.
func (h *Harness) AcceptWith(ctx context.Context, zfs bool) error {
	for _, node := range NodeNames {
		c, ok := h.clients[node]
		if !ok {
			return fmt.Errorf("%s: no vetted client", node)
		}
		if err := acceptNode(ctx, node, c, zfs); err != nil {
			return err
		}
	}
	return nil
}

func acceptNode(ctx context.Context, node string, c acceptClient, zfs bool) error {
	get := func(path string) (json.RawMessage, error) {
		raw, err := c.RawRequest(ctx, http.MethodGet, path, nil)
		if err != nil {
			return nil, fmt.Errorf("%s: read %s: %w", node, path, err)
		}
		return raw, nil
	}
	raw, err := get("/cluster/status")
	if err != nil {
		return err
	}
	if err := decodeQuorate(raw); err != nil {
		return fmt.Errorf("%s: /cluster/status: %w", node, err)
	}
	if raw, err = get("/cluster/config/qdevice"); err != nil {
		return err
	}
	if err := decodeQdevice(raw); err != nil {
		return fmt.Errorf("%s: /cluster/config/qdevice: %w", node, err)
	}
	storagePath := "/nodes/" + node + "/storage/" + SharedStorage + "/status"
	if raw, err = get(storagePath); err != nil {
		return err
	}
	if err := decodeActive(raw); err != nil {
		return fmt.Errorf("%s: %s: %w", node, storagePath, err)
	}
	if zfs {
		zfsPath := "/nodes/" + node + "/storage/" + ZfsStorage + "/status"
		if raw, err = get(zfsPath); err != nil {
			return err
		}
		if err := decodeZFSStorage(raw); err != nil {
			return fmt.Errorf("%s: %s: %w", node, zfsPath, err)
		}
		cfgPath := "/storage/" + ZfsStorage
		if raw, err = get(cfgPath); err != nil {
			return err
		}
		if err := decodeZFSStorageConfig(raw); err != nil {
			return fmt.Errorf("%s: %s: %w", node, cfgPath, err)
		}
		poolPath := "/nodes/" + node + "/disks/zfs"
		if raw, err = get(poolPath); err != nil {
			return err
		}
		if err := decodeZFSPools(raw); err != nil {
			return fmt.Errorf("%s: %s: %w", node, poolPath, err)
		}
	}
	nodePath := "/nodes/" + node + "/status"
	if raw, err = get(nodePath); err != nil {
		return err
	}
	if err := decodeNodeUp(raw); err != nil {
		return fmt.Errorf("%s: %s: %w", node, nodePath, err)
	}
	return nil
}

// decodeQuorate: exactly one cluster entry, and it is quorate. The rest of
// the answer's shape is Open's (decodeClusterStatus) to judge.
func decodeQuorate(raw json.RawMessage) error {
	var entries []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil || entries == nil {
		return errors.New("not a JSON array")
	}
	clusters := 0
	for _, e := range entries {
		var typ string
		if e == nil || json.Unmarshal(e["type"], &typ) != nil || typ != "cluster" {
			continue
		}
		clusters++
		var q int
		if json.Unmarshal(e["quorate"], &q) != nil {
			return errors.New("the cluster entry carries no quorate flag")
		}
		if q != 1 {
			return errors.New("the cluster is not quorate")
		}
	}
	if clusters != 1 {
		return fmt.Errorf("%d cluster entries, want exactly 1", clusters)
	}
	return nil
}

// decodeQdevice: an object whose State is Connected. {} means the node runs
// no QDevice, which a two-node harness must have.
func decodeQdevice(raw json.RawMessage) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return errors.New("not a JSON object")
	}
	if len(m) == 0 {
		return errors.New("no QDevice runs on this node")
	}
	var state string
	if json.Unmarshal(m["State"], &state) != nil {
		return errors.New("the QDevice reports no State")
	}
	if state != qdeviceConnected {
		return fmt.Errorf("the QDevice is %q, not %q", state, qdeviceConnected)
	}
	return nil
}

// decodeActive: a storage status object with active 1.
func decodeActive(raw json.RawMessage) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return errors.New("not a JSON object")
	}
	var active int
	if json.Unmarshal(m["active"], &active) != nil || active != 1 {
		return errors.New("the storage is not active")
	}
	return nil
}

// decodeZFSStorage: the nested ZFS storage's status is a zfspool that is
// active, enabled and not shared. `type` is the config's plugin name and
// reads zfspool even when the pool failed to import, so it proves nothing
// alone; active, and the /disks/zfs row, do. shared is omitted by PVE for an
// unshared storage (go-proxmox's omitempty), so absent reads as 0; any other
// value makes free-orphans refuse or scan cluster-wide.
func decodeZFSStorage(raw json.RawMessage) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return errors.New("not a JSON object")
	}
	var typ string
	if json.Unmarshal(m["type"], &typ) != nil || typ != "zfspool" {
		return fmt.Errorf("the storage type is %q, not %q", typ, "zfspool")
	}
	// active, enabled and shared are PVE booleans: 1/0 on 9.3, true/false by the
	// schema. outer.BoolFlag is the one decoding of them (the probe's too);
	// anything else is not a flag and fails closed.
	if active, ok := outer.BoolFlag(m["active"]); !ok || !active {
		return errors.New("the storage is not active")
	}
	if enabled, ok := outer.BoolFlag(m["enabled"]); !ok || !enabled {
		return errors.New("the storage is not enabled")
	}
	if sh, present := m["shared"]; present {
		if shared, ok := outer.BoolFlag(sh); !ok || shared {
			return errors.New("the storage is shared, want shared=0")
		}
	}
	return nil
}

// decodeZFSStorageConfig: the cluster storage config entry names pool
// pvhpool, so the storage is the pool zfs.sh built, not another ONLINE pool.
func decodeZFSStorageConfig(raw json.RawMessage) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return errors.New("not a JSON object")
	}
	var pool string
	if json.Unmarshal(m["pool"], &pool) != nil || pool != ZfsPool {
		return fmt.Errorf("the storage's pool is %q, not %q", pool, ZfsPool)
	}
	return nil
}

// decodeZFSPools: /nodes/<n>/disks/zfs lists the pool pvhpool, ONLINE. A
// missing row fails: an empty list is the pool that never imported.
func decodeZFSPools(raw json.RawMessage) error {
	var rows []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rows); err != nil || rows == nil {
		return errors.New("not a JSON array")
	}
	for _, r := range rows {
		var name string
		if json.Unmarshal(r["name"], &name) != nil || name != ZfsPool {
			continue
		}
		var health string
		if json.Unmarshal(r["health"], &health) != nil || health != "ONLINE" {
			return fmt.Errorf("pool %s health is %q, not ONLINE", ZfsPool, health)
		}
		return nil
	}
	return fmt.Errorf("no pool %s is listed", ZfsPool)
}

// decodeNodeUp: a node status object carrying a positive uptime.
func decodeNodeUp(raw json.RawMessage) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return errors.New("not a JSON object")
	}
	var uptime float64
	if json.Unmarshal(m["uptime"], &uptime) != nil || uptime <= 0 {
		return errors.New("the node reports no uptime")
	}
	return nil
}

// ErrNotAccepted is Await's error when the deadline passed before any
// attempt passed.
var ErrNotAccepted = errors.New("the nested cluster was not accepted before the deadline")

// Await runs attempt until it passes or deadline has passed, waiting every
// between attempts. Each failure is reported to report. It returns nil on
// the first passing attempt, ErrNotAccepted (wrapping the last failure) at
// the deadline, or ctx's error if ctx ends first.
func Await(ctx context.Context, deadline, every time.Duration, attempt func(context.Context) error, report func(n int, err error)) error {
	ctx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()
	for n := 1; ; n++ {
		err := attempt(ctx)
		if err == nil {
			return nil
		}
		report(n, err)
		t := time.NewTimer(every)
		select {
		case <-ctx.Done():
			t.Stop()
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return fmt.Errorf("%w: %d attempts, the last: %w", ErrNotAccepted, n, err)
			}
			return ctx.Err()
		case <-t.C:
		}
	}
}

// AcceptOnce is one whole attempt: Open (every guard check), then Accept.
func AcceptOnce(ctx context.Context) error {
	return acceptOnce(ctx, Open, true)
}

// AcceptOnceNoZFS is AcceptOnce without the ZFS checks (golden/reset
// --no-zfs).
func AcceptOnceNoZFS(ctx context.Context) error {
	return acceptOnce(ctx, Open, false)
}

func acceptOnce(ctx context.Context, open func(context.Context) (*Harness, error), zfs bool) error {
	h, err := open(ctx)
	if err != nil {
		return err
	}
	defer h.Close()
	return h.AcceptWith(ctx, zfs)
}
