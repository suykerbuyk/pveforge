package sourceguard

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// X8: hack/harness/build/zfs.sh builds the nested zpool pvhpool and the
// storage pvh-zfs. Two layers, as for cluster.sh: the script run offline
// against the fake ssh (who is reached, in what order, what the verify
// checks accept), and the remote scripts it sends EXECUTED under bash in a
// sandbox of logging stubs (what the device resolution refuses, and that a
// refusal never reaches zpool create).

const (
	zSerial1 = "pvhzfs690"
	zSerial2 = "pvhzfs691"
	// zByID is the by-id path of the data disk on EVERY node: the drive id PVE
	// gives scsi1. Measured live (live1-report.md): serial=pvhzfs<vmid> is the
	// SCSI unit serial and is NOT part of the by-id name.
	zByID = "/dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_drive-scsi1"
	// zMeasuredUdev is the exact udev property set measured on pvh-n1.
	zMeasuredUdev = "ID_SCSI=1\nID_VENDOR=QEMU\nID_VENDOR_ENC=QEMU\\x20\\x20\\x20\\x20\nID_MODEL=QEMU_HARDDISK\nID_MODEL_ENC=QEMU\\x20HARDDISK\\x20\\x20\\x20\n" +
		"ID_REVISION=2.5+\nID_TYPE=disk\nID_SERIAL=0QEMU_QEMU_HARDDISK_drive-scsi1\nID_SERIAL_SHORT=drive-scsi1\nID_SCSI_SERIAL=pvhzfs690\n" +
		"ID_BUS=scsi\nID_PATH=pci-0000:01:02.0-scsi-0:0:0:1\nID_PATH_TAG=pci-0000_01_02_0-scsi-0_0_0_1\n" +
		"DEVLINKS=/dev/disk/by-path/pci-0000:01:02.0-scsi-0:0:0:1 /dev/disk/by-diskseq/10 /dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_drive-scsi1\n"
)

var (
	zpoolStatusN1 = "  pool: pvhpool\n state: ONLINE\nconfig:\n\n\tNAME                                                          STATE     READ WRITE CKSUM\n" +
		"\tpvhpool                                                       ONLINE       0     0     0\n" +
		"\t  " + zByID + "-part1  ONLINE       0     0     0\n\nerrors: No known data errors\n"
	zpoolStatusN2 = zpoolStatusN1 // the same path on every node
	zStoreCfg     = `{"storage":"pvh-zfs","type":"zfspool","pool":"pvhpool","content":"images,rootdir","nodes":"pvh-n1,pvh-n2"}`
	zStoreStatus  = `{"type":"zfspool","active":1,"enabled":1,"total":85899345920,"used":1048576,"avail":85898297344}`
	zDisks        = `[{"name":"pvhpool","size":85899345920,"alloc":1048576,"free":85898297344,"frag":0,"dedup":1,"health":"ONLINE"}]`
)

// zVPD is a SCSI VPD page 0x80 file as the kernel exposes it: 00 80 00 <L>, then
// L bytes of serial. The measured pvh-n1 file is zVPD("pvhzfs690"): the bytes
// 00 80 00 09 70 76 68 7a 66 73 36 39 30.
func zVPD(serial string) []byte { return append([]byte{0, 0x80, 0, byte(len(serial))}, serial...) }

// zHex is the hex the probe prints for a serial's bytes ("" stays empty).
func zHex(s string) string {
	h := ""
	for _, c := range []byte(s) {
		h += fmt.Sprintf("%02x", c)
	}
	return h
}

// writeVPD writes the fixture vpd_pg80 of the sandbox's /dev/sdb.
func writeVPD(t *testing.T, root string, b []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, "sys/block/sdb/device/vpd_pg80"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// zUnit builds a verify-unit answer: the unit serial as udev and vpd_pg80 read it,
// then the by-id path's resolution (real, mm) and the vdev's (vreal, vmm). The
// defaults are the green ones; a field is omitted by passing "-".
func zHexOrOmit(y string) string {
	if y == "-" {
		return "-"
	}
	return zHex(y)
}

func zUnit(u, y, r, m, vr, vm string) string {
	var b strings.Builder
	for _, kv := range [][2]string{{"udev", u}, {"vpd", zHexOrOmit(y)}, {"real", r}, {"mm", m}, {"vreal", vr}, {"vmm", vm}} {
		if kv[1] != "-" {
			b.WriteString(kv[0] + "=" + kv[1] + "\n")
		}
	}
	return b.String()
}

// zUnitGreen is the green answer for a node whose unit serial is serial.
func zUnitGreen(serial string) string {
	return zUnit(serial, serial, "/dev/sdb", "8:16", "/dev/sdb", "8:16")
}

// nestedZfsWorld is a world in which every step and every check is green.
func nestedZfsWorld() clusterSpec {
	return clusterSpec{
		resp: map[string]string{
			"device-n1": "RESOLVED serial=pvhzfs690\n", "device-n2": "RESOLVED serial=pvhzfs691\n",
			"pool-n1": "", "pool-n2": "", "storage": "",
			"verify-zpool-n1": zpoolStatusN1, "verify-zpool-n2": zpoolStatusN2,
			"verify-unit-n1": zUnitGreen(zSerial1), "verify-unit-n2": zUnitGreen(zSerial2),
			"verify-storage-config": zStoreCfg,
			"verify-storage-n1":     zStoreStatus, "verify-storage-n2": zStoreStatus,
			"verify-disks-n1": zDisks, "verify-disks-n2": zDisks,
		},
		host: map[string]map[string]string{},
		rc:   map[string]string{},
	}
}

func (c clusterSpec) zfsSpec(t *testing.T) probeSpec {
	s := c.spec(t)
	s.script = "build/zfs.sh"
	s.env = map[string]string{}
	return s
}

func (r probeResult) zfsEvidence(t *testing.T, name string) string {
	t.Helper()
	dirs, _ := filepath.Glob(filepath.Join(r.home, ".config/pveforge/harness-evidence/zfs/*"))
	if len(dirs) != 1 {
		t.Fatalf("zfs evidence directories = %q, want exactly one", dirs)
	}
	b, err := os.ReadFile(filepath.Join(dirs[0], name))
	if err != nil {
		t.Fatalf("evidence %s: %v", name, err)
	}
	return string(b)
}

var zfsSteps = []string{
	cN1 + " device-n1", cN2 + " device-n2", cN1 + " pool-n1", cN2 + " pool-n2",
	// Both pools are verified BEFORE the storage is registered.
	cN1 + " verify-zpool-n1", cN2 + " verify-zpool-n2", cN1 + " verify-unit-n1", cN2 + " verify-unit-n2",
	cN1 + " storage",
	cN1 + " verify-storage-config",
	cN1 + " verify-storage-n1", cN1 + " verify-storage-n2", cN1 + " verify-disks-n1", cN2 + " verify-disks-n2",
}

// zfsStepsBeforeStorage is what runs when a pool fails its verify: the run ends
// before the storage step, so no pvesm add is ever sent.
var zfsStepsBeforeStorage = zfsSteps[:8]

// Z1: the green run reaches exactly the two nodes, pinned, in order, with no
// password and no stdin; the storage is added without `shared`; every check
// passes and the evidence is complete.
func TestZfs_Full(t *testing.T) {
	r := runProbe(t, nestedZfsWorld().zfsSpec(t))
	if r.code != 0 {
		t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", r.code, r.stdout, r.stderr)
	}
	calls := sshCalls(t, r)
	equalCalls(t, "steps", steps(calls), zfsSteps)
	cfg := filepath.Join(r.home, ".config/pveforge")
	wantOpts := strings.Join([]string{"-F", "/dev/null", "-i", filepath.Join(cfg, "harness-nested_ed25519"), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + filepath.Join(cfg, "harness-nested.known_hosts"), "-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "ConnectTimeout=15"}, " ")
	byKey := map[string]string{}
	for _, c := range calls {
		if got := strings.Join(c.opts, " "); got != wantOpts {
			t.Errorf("%s %s: options %q", c.dest, c.key, got)
		}
		if !strings.HasPrefix(strings.TrimPrefix(c.cmd, "# key: "+c.key+"\n"), "bash -euo pipefail -c ") {
			t.Errorf("%s %s: runs %q", c.dest, c.key, c.cmd)
		}
		if c.stdin != "" {
			t.Errorf("%s %s: stdin %q", c.dest, c.key, c.stdin)
		}
		byKey[c.dest+" "+c.key] = remoteScript(t, c)
	}
	// Each node's script names its OWN serial (the VMID band's low end is 690).
	if !strings.Contains(byKey[cN1+" pool-n1"], "serial="+zSerial1) || !strings.Contains(byKey[cN2+" pool-n2"], "serial="+zSerial2) {
		t.Errorf("the pool scripts do not carry their own serials:\n%s\n%s", byKey[cN1+" pool-n1"], byKey[cN2+" pool-n2"])
	}
	// The size is NODE_ZFS_GIB, from the site file (the example's 80).
	if !strings.Contains(byKey[cN1+" pool-n1"], "gib=80") {
		t.Errorf("the pool script lacks gib=80:\n%s", byKey[cN1+" pool-n1"])
	}
	for _, w := range []string{"pvesm add zfspool pvh-zfs --pool pvhpool --content images,rootdir --nodes pvh-n1,pvh-n2", "pvesm status --storage pvh-zfs"} {
		if !strings.Contains(byKey[cN1+" storage"], w) {
			t.Errorf("the storage step lacks %q:\n%s", w, byKey[cN1+" storage"])
		}
	}
	// The add never names shared (the existing-stanza check READS it, which is the point).
	for _, l := range strings.Split(byKey[cN1+" storage"], "\n") {
		if strings.HasPrefix(l, "pvesm add") && strings.Contains(l, "shared") {
			t.Errorf("the add names shared, which must be omitted: %s", l)
		}
	}
	// The storage step comes after both pool checks.
	res := r.zfsEvidence(t, "result.txt")
	if strings.Index(res, "PASS pvhpool on pvh-n2") > strings.Index(res, "PASS step storage") {
		t.Errorf("the storage step ran before the pool checks:\n%s", res)
	}
	// 12 steps and checks that are PASS lines: 5 steps + 7 fetches + 7 checks.
	if strings.Contains(res, "RED") || strings.Count(res, "PASS ") != 5+9+11 || !strings.Contains(res, "RESULT phase=zfs fail=0") {
		t.Errorf("result.txt:\n%s", res)
	}
	r.zfsEvidence(t, "MANIFEST.sha256")
	r.zfsEvidence(t, "device-n1.out")
}

// --vmid-low moves both serials, and a bad one is refused before anything is sent.
func TestZfs_VmidLow(t *testing.T) {
	s := nestedZfsWorld().zfsSpec(t)
	s.args = []string{"--vmid-low", "700"}
	r := runProbe(t, s)
	// The verify checks compare against pvhzfs700/701, so the 690-shaped fake answers go red.
	if r.code != 1 {
		t.Fatalf("exit %d, want 1\n%s", r.code, r.stderr)
	}
	byKey := map[string]string{}
	for _, c := range sshCalls(t, r) {
		byKey[c.dest+" "+c.key] = remoteScript(t, c)
	}
	if !strings.Contains(byKey[cN1+" pool-n1"], "serial=pvhzfs700") || !strings.Contains(byKey[cN2+" pool-n2"], "serial=pvhzfs701") {
		t.Errorf("--vmid-low 700 did not reach the serials")
	}
}

// Z2: refused before anything is sent (exit 2, no ssh call).
func TestZfs_Refusals(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(c *clusterSpec, s *probeSpec)
		want string
	}{
		"arguments":          {func(c *clusterSpec, s *probeSpec) { s.args = []string{"--force"} }, "usage: zfs.sh"},
		"vmid not a decade":  {func(c *clusterSpec, s *probeSpec) { s.args = []string{"--vmid-low", "691"} }, "not a decade-aligned VMID"},
		"vmid not a number":  {func(c *clusterSpec, s *probeSpec) { s.args = []string{"--vmid-low", "x"} }, "not a decade-aligned VMID"},
		"vmid missing value": {func(c *clusterSpec, s *probeSpec) { s.args = []string{"--vmid-low"} }, "--vmid-low needs a value"},
		"xtrace":             {func(c *clusterSpec, s *probeSpec) { s.bashArgs = []string{"-x"} }, "include xtrace, verbose, allexport, functrace or errtrace"},
		"BASH_ENV":           {func(c *clusterSpec, s *probeSpec) { s.env["BASH_ENV"] = "/dev/null" }, "BASH_ENV or ENV is set"},
		"no n2 pin": {func(c *clusterSpec, s *probeSpec) { c.known = hostKey("690") + "\n" + hostKey("692") + "\n" },
			"pins no ed25519 host key for 192.0.2.91: run build.sh first"},
		"a loose key": {func(c *clusterSpec, s *probeSpec) {
			prev := s.setup
			s.setup = func(t *testing.T, home string) {
				prev(t, home)
				os.Chmod(filepath.Join(home, ".config/pveforge/harness-nested_ed25519"), 0o644)
			}
		}, "harness-nested_ed25519 has mode 644, want 600"},
		// A build made without the data disk has nothing for zfs.sh to build.
		"NODE_ZFS_GIB is 0": {func(c *clusterSpec, s *probeSpec) {
			prev := s.setup
			s.setup = func(t *testing.T, home string) {
				prev(t, home)
				writeFile(t, filepath.Join(home, ".config/pveforge/harness-build.env"), exampleEnv(t, "NODE_ZFS_GIB=0"), 0o600)
			}
		}, "NODE_ZFS_GIB is 0"},
	} {
		t.Run(name, func(t *testing.T) {
			c := nestedZfsWorld()
			s := c.zfsSpec(t)
			tc.edit(&c, &s)
			if name == "no n2 pin" {
				s = c.zfsSpec(t)
			}
			r := runProbe(t, s)
			if r.code != 2 || !strings.Contains(r.stderr, tc.want) || len(sshCalls(t, r)) != 0 {
				t.Fatalf("exit %d, %d ssh calls, stderr %q, want exit 2 with %q and no call", r.code, len(sshCalls(t, r)), r.stderr, tc.want)
			}
		})
	}
}

// Z3: a red step ends the run, the evidence says so, and no later step runs.
func TestZfs_AStepRedStopsTheRun(t *testing.T) {
	c := nestedZfsWorld()
	c.rc["device-n1"] = "1"
	r := runProbe(t, c.zfsSpec(t))
	if r.code != 1 {
		t.Fatalf("exit %d, want 1\n%s", r.code, r.stderr)
	}
	equalCalls(t, "steps", steps(sshCalls(t, r)), []string{cN1 + " device-n1"})
	if res := r.zfsEvidence(t, "result.txt"); !strings.Contains(res, "RED step device-n1") {
		t.Errorf("result.txt:\n%s", res)
	}
}

// Z4: each verify check fails alone, and the others still run (every check runs).
func TestZfs_EachVerifyCheckFailsAlone(t *testing.T) {
	other := "/dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_drive-scsi2"
	for name, tc := range map[string]struct {
		key, answer, red string
	}{
		"a healthy pool on another device": {"verify-zpool-n1", strings.ReplaceAll(zpoolStatusN1, "drive-scsi1", "drive-scsi2"), "pvhpool on pvh-n1 is ONLINE with no errors"},
		"the system disk's path":           {"verify-zpool-n1", strings.ReplaceAll(zpoolStatusN1, zByID+"-part1", "/dev/sda3"), "pvhpool on pvh-n1 is ONLINE with no errors"},
		"two vdevs":                        {"verify-zpool-n2", zpoolStatusN2 + "\t  " + other + "  ONLINE       0     0     0\n", "pvhpool on pvh-n2 is ONLINE with no errors"},
		"the vdev DEGRADED":                {"verify-zpool-n2", strings.Replace(zpoolStatusN2, "-part1  ONLINE", "-part1  DEGRADED", 1), "pvhpool on pvh-n2 is ONLINE with no errors"},
		"vdev ONLINE, summary DEGRADED":    {"verify-zpool-n1", strings.Replace(zpoolStatusN1, "state: ONLINE", "state: DEGRADED", 1), "pvhpool on pvh-n1 is ONLINE with no errors"},
		"vdev ONLINE, dirty error summary": {"verify-zpool-n2", strings.Replace(zpoolStatusN2, "errors: No known data errors", "errors: 3 data errors, use '-v' for a list", 1), "pvhpool on pvh-n2 is ONLINE with no errors"},
		"no errors line":                   {"verify-zpool-n1", strings.Replace(zpoolStatusN1, "errors: No known data errors\n", "", 1), "pvhpool on pvh-n1 is ONLINE with no errors"},
		"no state line":                    {"verify-zpool-n1", strings.Replace(zpoolStatusN1, " state: ONLINE\n", "", 1), "pvhpool on pvh-n1 is ONLINE with no errors"},
		"no vdev line":                     {"verify-zpool-n1", "  pool: pvhpool\n state: ONLINE\n", "pvhpool on pvh-n1 is ONLINE with no errors"},
		// The vdev path is the same on every node and carries no serial, so the
		// DEVICE behind it is re-proved by its unit serial, read by udev AND vpd_pg80.
		"unit serial: another VM's on both":       {"verify-unit-n1", zUnit("pvhzfs691", "pvhzfs691", "/dev/sdb", "8:16", "/dev/sdb", "8:16"), "the device behind pvh-n1's vdev carries unit serial"},
		"unit serial: udev empty":                 {"verify-unit-n2", zUnit("", "pvhzfs691", "/dev/sdb", "8:16", "/dev/sdb", "8:16"), "the device behind pvh-n2's vdev carries unit serial"},
		"unit serial: vpd empty":                  {"verify-unit-n2", zUnit("pvhzfs691", "", "/dev/sdb", "8:16", "/dev/sdb", "8:16"), "the device behind pvh-n2's vdev carries unit serial"},
		"unit serial: udev wrong":                 {"verify-unit-n1", zUnit("pvhzfs691", "pvhzfs690", "/dev/sdb", "8:16", "/dev/sdb", "8:16"), "the device behind pvh-n1's vdev carries unit serial"},
		"unit serial: vpd wrong":                  {"verify-unit-n1", zUnit("pvhzfs690", "pvhzfs691", "/dev/sdb", "8:16", "/dev/sdb", "8:16"), "the device behind pvh-n1's vdev carries unit serial"},
		"unit serial: no udev line":               {"verify-unit-n1", zUnit("-", "pvhzfs690", "/dev/sdb", "8:16", "/dev/sdb", "8:16"), "the device behind pvh-n1's vdev carries unit serial"},
		"unit serial: vpd is the 8-byte pvhzfs69": {"verify-unit-n1", zUnit("pvhzfs690", "pvhzfs69", "/dev/sdb", "8:16", "/dev/sdb", "8:16"), "the device behind pvh-n1's vdev carries unit serial"},
		"unit serial: vpd has a trailing byte":    {"verify-unit-n1", zUnit("pvhzfs690", "pvhzfs690\n", "/dev/sdb", "8:16", "/dev/sdb", "8:16"), "the device behind pvh-n1's vdev carries unit serial"},
		"unit serial: no vpd line":                {"verify-unit-n2", zUnit("pvhzfs691", "-", "/dev/sdb", "8:16", "/dev/sdb", "8:16"), "the device behind pvh-n2's vdev carries unit serial"},
		// The vdev zpool status shows must be the SAME device as the by-id path, by
		// path AND by major:minor, as the probe on the node resolved them.
		"vdev resolves to another device":    {"verify-unit-n1", zUnit("pvhzfs690", "pvhzfs690", "/dev/sdb", "8:16", "/dev/sdc", "8:16"), "pvh-n1's vdev resolves to the same device"},
		"vdev has another major:minor":       {"verify-unit-n2", zUnit("pvhzfs691", "pvhzfs691", "/dev/sdb", "8:16", "/dev/sdb", "8:32"), "pvh-n2's vdev resolves to the same device"},
		"vdev resolves to nothing":           {"verify-unit-n1", zUnit("pvhzfs690", "pvhzfs690", "/dev/sdb", "8:16", "", "8:16"), "pvh-n1's vdev resolves to the same device"},
		"vdev major:minor empty":             {"verify-unit-n1", zUnit("pvhzfs690", "pvhzfs690", "/dev/sdb", "8:16", "/dev/sdb", ""), "pvh-n1's vdev resolves to the same device"},
		"by-id path resolves to nothing":     {"verify-unit-n2", zUnit("pvhzfs691", "pvhzfs691", "", "8:16", "", "8:16"), "pvh-n2's vdev resolves to the same device"},
		"by-id major:minor empty":            {"verify-unit-n2", zUnit("pvhzfs691", "pvhzfs691", "/dev/sdb", "", "/dev/sdb", ""), "pvh-n2's vdev resolves to the same device"},
		"no real line":                       {"verify-unit-n1", zUnit("pvhzfs690", "pvhzfs690", "-", "8:16", "/dev/sdb", "8:16"), "pvh-n1's vdev resolves to the same device"},
		"no vmm line":                        {"verify-unit-n1", zUnit("pvhzfs690", "pvhzfs690", "/dev/sdb", "8:16", "/dev/sdb", "-"), "pvh-n1's vdev resolves to the same device"},
		"the storage points at another pool": {"verify-storage-config", strings.Replace(zStoreCfg, `"pool":"pvhpool"`, `"pool":"rpool"`, 1), "pvh-zfs: zfspool, pool pvhpool"},
		"the storage without a pool":         {"verify-storage-config", `{"storage":"pvh-zfs","type":"zfspool","nodes":"pvh-n1,pvh-n2"}`, "pvh-zfs: zfspool, pool pvhpool"},
		"the storage shared":                 {"verify-storage-config", strings.Replace(zStoreCfg, `"nodes"`, `"shared":1,"nodes"`, 1), "pvh-zfs: zfspool, pool pvhpool"},
		"the storage on one node only":       {"verify-storage-config", strings.Replace(zStoreCfg, `"pvh-n1,pvh-n2"`, `"pvh-n1"`, 1), "pvh-zfs: zfspool, pool pvhpool"},
		"the storage of type dir":            {"verify-storage-config", strings.Replace(zStoreCfg, `"zfspool"`, `"dir"`, 1), "pvh-zfs: zfspool, pool pvhpool"},
		"status of the wrong type":           {"verify-storage-n1", strings.Replace(zStoreStatus, `"zfspool"`, `"lvmthin"`, 1), "pvh-zfs: zfspool, active, enabled, not shared on pvh-n1"},
		"status inactive":                    {"verify-storage-n2", strings.Replace(zStoreStatus, `"active":1`, `"active":0`, 1), "pvh-zfs: zfspool, active, enabled, not shared on pvh-n2"},
		"status disabled":                    {"verify-storage-n1", strings.Replace(zStoreStatus, `"enabled":1`, `"enabled":0`, 1), "pvh-zfs: zfspool, active, enabled, not shared on pvh-n1"},
		"status shared true":                 {"verify-storage-n1", strings.Replace(zStoreStatus, `"total"`, `"shared":true,"total"`, 1), "pvh-zfs: zfspool, active, enabled, not shared on pvh-n1"},
		"status active false":                {"verify-storage-n2", strings.Replace(zStoreStatus, `"active":1`, `"active":false`, 1), "pvh-zfs: zfspool, active, enabled, not shared on pvh-n2"},
		"status shared":                      {"verify-storage-n2", strings.Replace(zStoreStatus, `"total"`, `"shared":1,"total"`, 1), "pvh-zfs: zfspool, active, enabled, not shared on pvh-n2"},
		"disks list empty":                   {"verify-disks-n1", `[]`, "pvhpool listed ONLINE on pvh-n1"},
		"disks list DEGRADED":                {"verify-disks-n2", strings.Replace(zDisks, "ONLINE", "DEGRADED", 1), "pvhpool listed ONLINE on pvh-n2"},
		"disks list another pool only":       {"verify-disks-n1", strings.Replace(zDisks, `"pvhpool"`, `"rpool"`, 1), "pvhpool listed ONLINE on pvh-n1"},
	} {
		t.Run(name, func(t *testing.T) {
			c := nestedZfsWorld()
			c.resp[tc.key] = tc.answer
			r := runProbe(t, c.zfsSpec(t))
			res := r.zfsEvidence(t, "result.txt")
			// Exactly one RED, the named check; all 12 steps/fetches still ran.
			if r.code != 1 || strings.Count(res, "RED") != 1 || !strings.Contains(res, "RED "+tc.red) || !strings.Contains(res, "RESULT phase=zfs fail=1") {
				t.Fatalf("exit %d; want exactly one RED %q\n%s", r.code, tc.red, res)
			}
			// A pool that fails its verify ends the run BEFORE the storage step:
			// no pvesm add is sent. A storage/disks failure is after the add.
			want := zfsSteps
			beforeStorage := strings.HasPrefix(tc.key, "verify-zpool") || strings.HasPrefix(tc.key, "verify-unit")
			if beforeStorage {
				want = zfsStepsBeforeStorage
			}
			calls := sshCalls(t, r)
			equalCalls(t, "steps", steps(calls), want)
			if beforeStorage {
				for _, c := range calls {
					if c.key == "storage" || strings.Contains(c.cmd, "pvesm add") {
						t.Errorf("a failed pool verify still sent %s", c.key)
					}
				}
				if res := r.zfsEvidence(t, "result.txt"); !strings.Contains(res, "pvh-zfs NOT registered") {
					t.Errorf("result.txt does not say the storage was not registered:\n%s", res)
				}
			}
		})
	}
	// A fetch that fails leaves nothing to check, so its checks go red too.
	t.Run("a failed fetch", func(t *testing.T) {
		c := nestedZfsWorld()
		c.rc["verify-disks-n1"] = "1"
		r := runProbe(t, c.zfsSpec(t))
		res := r.zfsEvidence(t, "result.txt")
		if r.code != 1 || !strings.Contains(res, "RED fetch disks-n1") || !strings.Contains(res, "RED pvhpool listed ONLINE on pvh-n1") {
			t.Fatalf("exit %d\n%s", r.code, res)
		}
	})
}

// ---- The remote scripts, EXECUTED. ----

// zfsStubs: the system tools the device resolution and the pool step use. Each
// logs its argv to $R/calls.log (newRemoteRoot's wrapper) and answers from
// $R/stub/.
var zfsStubs = map[string]string{
	"modprobe": `exit "$(cat "$R/stub/modprobe.rc" 2>/dev/null || echo 0)"`,
	"udevadm":  `cat "$R/stub/udev"`,
	"findmnt":  `[ ! -f "$R/stub/findmnt.rc" ] || exit "$(cat "$R/stub/findmnt.rc")"; cat "$R/stub/rootsrc"`,
	// lsblk -s -n -r -o PATH SRC: the root's ancestors; -o MOUNTPOINTS DEV; -o NAME DEV.
	// Each probe can be made to FAIL (stub/<name>.rc, no output) as well as to
	// print: a probe that fails is not a probe that found nothing. An unexpected
	// option shape fails loudly instead of printing nothing and exiting 0.
	"lsblk": `case "$*" in
*"-o PATH"*) [ ! -f "$R/stub/lsblk-root.rc" ] || exit "$(cat "$R/stub/lsblk-root.rc")"; cat "$R/stub/lsblk-root" ;;
*"-o MOUNTPOINTS"*) [ ! -f "$R/stub/lsblk-mounts.rc" ] || exit "$(cat "$R/stub/lsblk-mounts.rc")"; cat "$R/stub/mountpoints" 2>/dev/null || true ;;
*"-o NAME"*) [ ! -f "$R/stub/lsblk-name.rc" ] || exit "$(cat "$R/stub/lsblk-name.rc")"; cat "$R/stub/lsblk-name" 2>/dev/null || echo sdb ;;
*) echo "lsblk stub: unexpected arguments: $*" >&2; exit 64 ;;
esac`,
	"pvs":      `[ ! -f "$R/stub/pvs.rc" ] || exit "$(cat "$R/stub/pvs.rc")"; cat "$R/stub/pvs" 2>/dev/null || true`,
	"blockdev": `cat "$R/stub/size"`,
	"wipefs":   `[ ! -f "$R/stub/wipefs.rc" ] || exit "$(cat "$R/stub/wipefs.rc")"; cat "$R/stub/wipefs" 2>/dev/null || true`,
	"zfs":      `:`,
	// stat -c %t:%T DEV: the major:minor from stub/mm-<basename>, one line per call
	// (the last repeats); FAIL fails, an empty line prints nothing; default 8:16.
	"stat": `f="$R/stub/mm-${3##*/}"
if [ ! -f "$f" ]; then echo 8:16; exit 0; fi
mapfile -t L <"$f"
line=${L[0]}
if [ "${#L[@]}" -gt 1 ]; then printf '%s\n' "${L[@]:1}" >"$f"; fi
case "$line" in FAIL) exit 1 ;; *) printf '%s\n' "$line" ;; esac`,
	// pvesh get ...: stub/pvesh-out, or its failure.
	"pvesh": `[ ! -f "$R/stub/pvesh.rc" ] || exit "$(cat "$R/stub/pvesh.rc")"; cat "$R/stub/pvesh-out"`,
	// zpool list -H -o name pvhpool: status 0 only when stub/pool exists.
	// zpool status -P pvhpool: stub/zpool-status. zpool create ...: announces itself.
	"zpool": `case "$1" in
list) if [ -f "$R/stub/retarget" ]; then ln -sfn "$R/$(cat "$R/stub/retarget")" "$R/byid/scsi-0QEMU_QEMU_HARDDISK_drive-scsi1"; fi; [ -f "$R/stub/pool" ] ;;
status) [ ! -f "$R/stub/zpool-status.rc" ] || exit "$(cat "$R/stub/zpool-status.rc")"; cat "$R/stub/zpool-status" 2>/dev/null || true ;;
create) echo "ZPOOL-CREATE $*" ;;
esac`,
}

func newZfsRoot(t *testing.T) string {
	t.Helper()
	root := newRemoteRoot(t)
	bin := filepath.Join(root, "bin")
	for _, tool := range []string{"readlink", "sed", "wc", "tr", "perl", "ln", "awk", "cat", "od"} {
		p, err := exec.LookPath(tool)
		if err != nil {
			t.Fatal(err)
		}
		os.Remove(filepath.Join(bin, tool))
		if err := os.Symlink(p, filepath.Join(bin, tool)); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range zfsStubs {
		script := "#!" + filepath.Join(bin, "bash") + "\nprintf '%s\\n' \"" + name + " $*\" >>\"$R/calls.log\"\n" + body + "\n"
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// zfsWorldRoot lays out a green device in the MEASURED shape: the by-id path is
// the DRIVE-ID name (the same on every node) and links to $R/dev/sdb; udev
// reports ID_SCSI_SERIAL, ID_SERIAL and ID_SERIAL_SHORT as in the live
// measurement (zMeasuredUdev with the unit serial substituted); vpd_pg80 is the
// measured byte pattern (00 80 00 09 + the serial); the root is on sda, nothing is mounted, the size is 80 GiB.
func zfsWorldRoot(t *testing.T, serial string) string {
	root := newZfsRoot(t)
	for _, d := range []string{"byid", "dev", "sys/block/sdb/device"} {
		os.MkdirAll(filepath.Join(root, d), 0o700)
	}
	os.WriteFile(filepath.Join(root, "dev", "sdb"), nil, 0o600)
	os.Symlink(filepath.Join(root, "dev", "sdb"), filepath.Join(root, "byid", "scsi-0QEMU_QEMU_HARDDISK_drive-scsi1"))
	stubFile(t, root, "udev", strings.Replace(zMeasuredUdev, "ID_SCSI_SERIAL=pvhzfs690", "ID_SCSI_SERIAL="+serial, 1))
	writeVPD(t, root, zVPD(serial))
	stubFile(t, root, "rootsrc", "/dev/mapper/pve-root\n")
	stubFile(t, root, "lsblk-root", filepath.Join(root, "dev", "sda3")+"\n"+filepath.Join(root, "dev", "sda")+"\n/dev/mapper/pve-root\n")
	stubFile(t, root, "size", "85899345920\n")
	stubFile(t, root, "lsblk-name", "sdb\n")
	return root
}

// The rewrites make the script run in the sandbox: the by-id directory, and
// the one absolute-path write the create step makes.
func zfsRewrites() [][2]string {
	return [][2]string{
		{`[ -b "$dev" ]`, `[ -e "$dev" ]`}, // a test cannot count on a block device
		{zByID, "$R/byid/scsi-0QEMU_QEMU_HARDDISK_drive-scsi1"},
		{"/sys/block/", "$R/sys/block/"},
	}
}

func zfsCreateRewrites() [][2]string {
	return append(zfsRewrites(),
		[2]string{"/etc/modprobe.d", "$R/etc-modprobe.d"},
		[2]string{"/sys/module/zfs/parameters/zfs_arc_max", "$R/arc_max"})
}

func zfsScripts(t *testing.T) map[string]string {
	t.Helper()
	r := runProbe(t, nestedZfsWorld().zfsSpec(t))
	if r.code != 0 {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	m := map[string]string{}
	for _, c := range sshCalls(t, r) {
		m[c.dest+" "+c.key] = remoteScript(t, c)
	}
	return m
}

// Z5: the device resolution REFUSES, never falls back, and a refusal never
// reaches zpool create. Each row changes ONE thing from the green device, so a
// row that passed vacuously (the refusal for some other reason) shows in the
// "green" row's calls.
func TestZfs_PoolScriptRefusals(t *testing.T) {
	script := zfsScripts(t)[cN1+" pool-n1"]
	for name, tc := range map[string]struct {
		edit func(t *testing.T, root string)
		want string // a fragment of the refusal; "" = the green run
	}{
		"green":               {func(t *testing.T, root string) {}, ""},
		"zfs not installed":   {func(t *testing.T, root string) { os.Remove(filepath.Join(root, "bin", "zfs")) }, "zfs is not installed"},
		"zpool not installed": {func(t *testing.T, root string) { os.Remove(filepath.Join(root, "bin", "zpool")) }, "zfs is not installed"},
		"no zpool/zfs module": {func(t *testing.T, root string) { stubFile(t, root, "modprobe.rc", "1") }, "the zfs kernel module does not load"},
		// The by-id path is absent while /dev/sdb exists, carries the right unit
		// serial, and a name with the serial in it exists: the script must not fall
		// back to any of them (the serial matching is not enough without the path).
		"by-id path absent, no fallback": {func(t *testing.T, root string) {
			os.Remove(filepath.Join(root, "byid", "scsi-0QEMU_QEMU_HARDDISK_drive-scsi1"))
			os.Symlink(filepath.Join(root, "dev", "sdb"), filepath.Join(root, "byid", "scsi-0QEMU_QEMU_HARDDISK_"+zSerial1))
		}, "the by-id path is absent"},
		// The by-id path is present, but the device behind it is not THIS node's disk.
		"udev unit serial another VM's": {func(t *testing.T, root string) {
			stubFile(t, root, "udev", strings.Replace(zMeasuredUdev, "ID_SCSI_SERIAL=pvhzfs690", "ID_SCSI_SERIAL=pvhzfs691", 1))
		}, "udev ID_SCSI_SERIAL of"},
		"udev unit serial empty": {func(t *testing.T, root string) {
			stubFile(t, root, "udev", strings.Replace(zMeasuredUdev, "ID_SCSI_SERIAL=pvhzfs690", "ID_SCSI_SERIAL=", 1))
		}, "udev reports no ID_SCSI_SERIAL"},
		"udev unit serial absent": {func(t *testing.T, root string) {
			stubFile(t, root, "udev", strings.Replace(zMeasuredUdev, "ID_SCSI_SERIAL=pvhzfs690\n", "", 1))
		}, "udev reports no ID_SCSI_SERIAL"},
		"udevadm fails": {func(t *testing.T, root string) {
			os.Remove(filepath.Join(root, "bin", "udevadm"))
		}, "udevadm cannot read"},
		"udev and vpd agree on another VM's serial": {func(t *testing.T, root string) {
			stubFile(t, root, "udev", strings.Replace(zMeasuredUdev, "ID_SCSI_SERIAL=pvhzfs690", "ID_SCSI_SERIAL=pvhzfs691", 1))
			writeVPD(t, root, zVPD("pvhzfs691"))
		}, "udev ID_SCSI_SERIAL of"},
		"vpd_pg80 absent": {func(t *testing.T, root string) {
			os.Remove(filepath.Join(root, "sys/block/sdb/device/vpd_pg80"))
		}, "is missing or unreadable|||cannot read the unit serial of"},
		// readable by mode but the READ fails (a directory): the failed read counts.
		"vpd_pg80 read fails": {func(t *testing.T, root string) {
			f := filepath.Join(root, "sys/block/sdb/device/vpd_pg80")
			os.Remove(f)
			os.Mkdir(f, 0o700)
		}, "REFUSED: cannot read /|||cannot read the unit serial of"},
		"vpd_pg80 unreadable": {func(t *testing.T, root string) {
			os.Chmod(filepath.Join(root, "sys/block/sdb/device/vpd_pg80"), 0)
		}, "is missing or unreadable|||cannot read the unit serial of"},
		"vpd_pg80 wrong page code 0x83": {func(t *testing.T, root string) {
			writeVPD(t, root, append([]byte{0, 0x83, 0, 9}, "pvhzfs690"...))
		}, "has page code 131|||cannot read the unit serial of"},
		"vpd_pg80 length 0": {func(t *testing.T, root string) {
			writeVPD(t, root, append([]byte{0, 0x80, 0, 0}, "pvhzfs690"...))
		}, "zero-length serial|||cannot read the unit serial of"},
		"vpd_pg80 header only": {func(t *testing.T, root string) {
			writeVPD(t, root, []byte{0, 0x80, 0, 9})
		}, "is short: 9 serial bytes announced, 0 present|||cannot read the unit serial of"},
		"vpd_pg80 shorter than its header": {func(t *testing.T, root string) {
			writeVPD(t, root, []byte{0, 0x80, 0})
		}, "shorter than its 4-byte header|||cannot read the unit serial of"},
		"vpd_pg80 L larger than the rest": {func(t *testing.T, root string) {
			writeVPD(t, root, append([]byte{0, 0x80, 0, 12}, "pvhzfs690"...))
		}, "is short: 12 serial bytes announced, 9 present|||cannot read the unit serial of"},
		"vpd_pg80 length above 255": {func(t *testing.T, root string) {
			writeVPD(t, root, append([]byte{0, 0x80, 1, 9}, "pvhzfs690"...))
		}, "page length above 255|||cannot read the unit serial of"},
		// L is honoured: 00 80 00 08 + "pvhzfs690" is the 8-byte serial "pvhzfs69", which
		// is NOT the node's serial even though the 9 bytes after the header match it.
		"vpd_pg80 trailing byte beyond L": {func(t *testing.T, root string) {
			writeVPD(t, root, append([]byte{0, 0x80, 0, 8}, "pvhzfs690"...))
		}, "the vpd_pg80 unit serial of"},
		"vpd_pg80 serial with a trailing newline": {func(t *testing.T, root string) {
			writeVPD(t, root, append([]byte{0, 0x80, 0, 10}, "pvhzfs690\n"...))
		}, "the vpd_pg80 unit serial of"},
		"vpd_pg80 another VM's serial": {func(t *testing.T, root string) {
			writeVPD(t, root, zVPD("pvhzfs691"))
		}, "the vpd_pg80 unit serial of"},
		"vpd_pg80 empty file": {func(t *testing.T, root string) {
			writeVPD(t, root, nil)
		}, "shorter than its 4-byte header|||cannot read the unit serial of"},
		// udev and vpd_pg80 DISAGREE (each right in turn): both must equal the serial.
		"udev right, vpd wrong": {func(t *testing.T, root string) {
			writeVPD(t, root, zVPD("other0000"))
		}, "the vpd_pg80 unit serial of"},
		"vpd right, udev wrong": {func(t *testing.T, root string) {
			stubFile(t, root, "udev", strings.Replace(zMeasuredUdev, "ID_SCSI_SERIAL=pvhzfs690", "ID_SCSI_SERIAL=other", 1))
		}, "udev ID_SCSI_SERIAL of"},
		"the installer disk": {func(t *testing.T, root string) {
			stubFile(t, root, "lsblk-root", filepath.Join(root, "dev", "sdb3")+"\n"+filepath.Join(root, "dev", "sdb")+"\n/dev/mapper/pve-root\n")
		}, "is the installer disk"},
		"the installer disk by a partition only": {func(t *testing.T, root string) {
			stubFile(t, root, "lsblk-root", filepath.Join(root, "dev", "sdb2")+"\n/dev/mapper/pve-root\n")
		}, "is the installer disk"},
		"an LVM physical volume": {func(t *testing.T, root string) {
			stubFile(t, root, "pvs", "  "+filepath.Join(root, "dev", "sdb")+"\n")
		}, "holds an LVM physical volume"},
		"a PV on a partition": {func(t *testing.T, root string) {
			stubFile(t, root, "pvs", "  "+filepath.Join(root, "dev", "sdb1")+"\n")
		}, "holds an LVM physical volume"},
		// A probe that FAILS (non-zero, no output), or prints nothing where it must
		// print, is a refusal, never "the disk is clean". One row per probe.
		"findmnt fails":          {func(t *testing.T, root string) { stubFile(t, root, "findmnt.rc", "1") }, "findmnt failed"},
		"findmnt prints nothing": {func(t *testing.T, root string) { stubFile(t, root, "rootsrc", "") }, "findmnt printed no source"},
		"root lsblk fails": {func(t *testing.T, root string) {
			stubFile(t, root, "lsblk-root.rc", "1")
			stubFile(t, root, "lsblk-root", "")
		}, "cannot walk the disks"},
		"root lsblk prints nothing":      {func(t *testing.T, root string) { stubFile(t, root, "lsblk-root", "") }, "printed no devices"},
		"pvs fails":                      {func(t *testing.T, root string) { stubFile(t, root, "pvs.rc", "5") }, "pvs failed or is absent"},
		"pvs is absent":                  {func(t *testing.T, root string) { os.Remove(filepath.Join(root, "bin", "pvs")) }, "pvs failed or is absent"},
		"mount lsblk fails":              {func(t *testing.T, root string) { stubFile(t, root, "lsblk-mounts.rc", "1") }, "cannot read the mount points"},
		"wipefs fails":                   {func(t *testing.T, root string) { stubFile(t, root, "wipefs.rc", "1") }, "wipefs cannot read"},
		"partition lsblk fails":          {func(t *testing.T, root string) { stubFile(t, root, "lsblk-name.rc", "1") }, "cannot list"},
		"partition lsblk prints nothing": {func(t *testing.T, root string) { stubFile(t, root, "lsblk-name", "") }, "lsblk printed nothing for"},
		"existing pool, status fails": {func(t *testing.T, root string) {
			stubFile(t, root, "pool", "")
			stubFile(t, root, "zpool-status.rc", "1")
		}, "zpool status cannot read the existing pvhpool"},
		// TOCTOU: the by-id name is a symlink; it is re-resolved right before the
		// create and must still be the device the checks cleared, by path and by
		// major:minor. The fake zpool list retargets the link AFTER the checks that
		// used the old target (zpool list runs once the device checks are done).
		"by-id link retargeted before the create": {func(t *testing.T, root string) {
			os.WriteFile(filepath.Join(root, "dev", "sdc"), nil, 0o600)
			stubFile(t, root, "retarget", "dev/sdc")
		}, "now resolves to"},
		"by-id link retargeted to nowhere": {func(t *testing.T, root string) {
			stubFile(t, root, "retarget", "nodir/x")
		}, "cannot re-resolve"},
		"same path, new device number":           {func(t *testing.T, root string) { stubFile(t, root, "mm-sdb", "8:16\n8:32\n") }, "is now device 8:32"},
		"stat fails at the re-check":             {func(t *testing.T, root string) { stubFile(t, root, "mm-sdb", "8:16\nFAIL\n") }, "cannot stat"},
		"stat prints nothing at the re-check":    {func(t *testing.T, root string) { stubFile(t, root, "mm-sdb", "8:16\n\n") }, "stat printed no major:minor"},
		"stat fails at the first check":          {func(t *testing.T, root string) { stubFile(t, root, "mm-sdb", "FAIL\n") }, "cannot stat"},
		"stat prints nothing at the first check": {func(t *testing.T, root string) { stubFile(t, root, "mm-sdb", "\n8:16\n") }, "stat printed no major:minor"},
		"mounted":                                {func(t *testing.T, root string) { stubFile(t, root, "mountpoints", "/mnt\n") }, "is mounted"},
		"the wrong size":                         {func(t *testing.T, root string) { stubFile(t, root, "size", "128849018880\n") }, "not 80 GiB"},
		"a signature": {func(t *testing.T, root string) {
			stubFile(t, root, "wipefs", "DEVICE OFFSET TYPE\nsdb 0x200 gpt\n")
		}, "carries a signature"},
		"child partitions": {func(t *testing.T, root string) { stubFile(t, root, "lsblk-name", "sdb\nsdb1\n") }, "has child partitions"},
		"pvhpool on another device": {func(t *testing.T, root string) {
			stubFile(t, root, "pool", "")
			stubFile(t, root, "zpool-status", "\t  /dev/sda3  ONLINE  0 0 0\n")
		}, "pvhpool already exists, on '/dev/sda3'"},
		"pvhpool on two devices": {func(t *testing.T, root string) {
			stubFile(t, root, "pool", "")
			stubFile(t, root, "zpool-status", "\t  "+zByID+"-part1  ONLINE  0 0 0\n\t  /dev/sdc  ONLINE  0 0 0\n")
		}, "pvhpool already exists"},
	} {
		t.Run(name, func(t *testing.T) {
			root := zfsWorldRoot(t, zSerial1)
			tc.edit(t, root)
			r := runRemote(t, root, script, zfsCreateRewrites(), "")
			if tc.want == "" {
				if r.code != 0 || r.called("zpool create -o ashift=12 -O compression=on -O mountpoint=none pvhpool "+filepath.Join(root, "byid", "scsi-0QEMU_QEMU_HARDDISK_drive-scsi1")) != 1 {
					t.Fatalf("the green device: exit %d\n%s\ncalls %q", r.code, r.out, r.calls)
				}
				// RESOLVED is recorded BEFORE the create.
				if i, j := strings.Index(r.out, "RESOLVED serial="+zSerial1), strings.Index(r.out, "ZPOOL-CREATE"); i < 0 || j < 0 || i > j {
					t.Errorf("RESOLVED (%d) must precede zpool create (%d):\n%s", i, j, r.out)
				}
				// The exact measured udev shape is GREEN, and its facts are recorded:
				// the unit serial by udev and by vpd_pg80 (hex), and the (serial-less) ID_SERIAL pair.
				for _, w := range []string{"unit_udev=" + zSerial1, "unit_vpd_hex=" + zHex(zSerial1), "id_serial=0QEMU_QEMU_HARDDISK_drive-scsi1", "id_serial_short=drive-scsi1", "id_path=pci-0000:01:02.0-scsi-0:0:0:1"} {
					if !strings.Contains(r.out, w) {
						t.Errorf("the resolved line lacks %q:\n%s", w, r.out)
					}
				}
				if !strings.Contains(r.out, "have_pool=0") || !strings.Contains(r.out, "real="+filepath.Join(root, "dev", "sdb")) {
					t.Errorf("the resolved line lacks the device facts:\n%s", r.out)
				}
				arc, _ := os.ReadFile(filepath.Join(root, "arc_max"))
				conf, _ := os.ReadFile(filepath.Join(root, "etc-modprobe.d", "pvh-zfs.conf"))
				if strings.TrimSpace(string(arc)) != "2147483648" || string(conf) != "options zfs zfs_arc_max=2147483648\n" {
					t.Errorf("the ARC cap: live %q, file %q", arc, conf)
				}
				return
			}
			// want may hold several required fragments, separated by "|||": the
			// function's own message AND the caller's refusal, so a caller that
			// swallowed the function's failure (and refused later for another reason)
			// is not mistaken for one that honoured it.
			okOut := r.code == 1 && strings.Contains(r.out, "REFUSED: ")
			for _, w := range strings.Split(tc.want, "|||") {
				okOut = okOut && strings.Contains(r.out, w)
			}
			if !okOut {
				t.Fatalf("exit %d, want a refusal containing %q\n%s", r.code, tc.want, r.out)
			}
			if r.called("zpool create") != 0 || strings.Contains(r.out, "ZPOOL-CREATE") {
				t.Errorf("a refused device reached zpool create: %q", r.calls)
			}
			if _, err := os.Stat(filepath.Join(root, "etc-modprobe.d", "pvh-zfs.conf")); err == nil {
				t.Errorf("a refused device still got the ARC cap written")
			}
		})
	}
}

// A rerun: pvhpool already on exactly this device is kept, never created again,
// with or without ZFS's -part1 suffix; the signature on the disk is then its own.
func TestZfs_PoolScriptRerun(t *testing.T) {
	script := zfsScripts(t)[cN1+" pool-n1"]
	for name, vdev := range map[string]string{"whole": "", "part1": "-part1"} {
		t.Run(name, func(t *testing.T) {
			root := zfsWorldRoot(t, zSerial1)
			stubFile(t, root, "pool", "")
			stubFile(t, root, "wipefs", "DEVICE OFFSET TYPE\nsdb 0x200 zfs_member\n") // the pool's own labels: not examined
			stubFile(t, root, "lsblk-name", "sdb\nsdb1\n")
			byid := filepath.Join(root, "byid", "scsi-0QEMU_QEMU_HARDDISK_drive-scsi1")
			stubFile(t, root, "zpool-status", "\t  "+byid+vdev+"  ONLINE  0 0 0\n")
			r := runRemote(t, root, script, zfsCreateRewrites(), "")
			if r.code != 0 || r.called("zpool create") != 0 || !strings.Contains(r.out, "have_pool=1") {
				t.Fatalf("exit %d, creates %d\n%s", r.code, r.called("zpool create"), r.out)
			}
		})
	}
}

// The measuring step is the same resolution without the create: it reports what
// it found and writes nothing (no ARC cap file, no zpool create).
func TestZfs_DeviceStepWritesNothing(t *testing.T) {
	script := zfsScripts(t)[cN1+" device-n1"]
	root := zfsWorldRoot(t, zSerial1)
	r := runRemote(t, root, script, zfsRewrites(), "")
	if r.code != 0 || !strings.Contains(r.out, "RESOLVED serial="+zSerial1) || r.called("zpool create") != 0 {
		t.Fatalf("exit %d\n%s\n%q", r.code, r.out, r.calls)
	}
	if _, err := os.Stat(filepath.Join(root, "etc-modprobe.d")); err == nil {
		t.Error("the measuring step wrote the ARC cap")
	}
}

// The storage step adds pvh-zfs once, with the exact arguments and no shared. On
// a node that already has the name it reads the stanza and accepts only the one
// this step would write: type zfspool, pool pvhpool, shared absent or 0, nodes
// pvh-n1 and pvh-n2. A wrong stanza, or one that cannot be read, is a refusal
// with NO second add and NO exit 0 on the name alone.
func TestZfs_StorageScript(t *testing.T) {
	script := zfsScripts(t)[cN1+" storage"]
	const good = `{"storage":"pvh-zfs","type":"zfspool","pool":"pvhpool","content":"images,rootdir","nodes":"pvh-n1,pvh-n2"}`
	for name, tc := range map[string]struct {
		exists  bool
		stanza  string // pvesh's answer ("" = the call fails)
		code    int
		adds    int
		refusal string
	}{
		"absent":                           {exists: false, code: 0, adds: 1},
		"present and right":                {exists: true, stanza: good, code: 0},
		"present, nodes in other order":    {exists: true, stanza: strings.Replace(good, `"pvh-n1,pvh-n2"`, `"pvh-n2,pvh-n1"`, 1), code: 0},
		"present, shared false":            {exists: true, stanza: strings.Replace(good, `"nodes"`, `"shared":false,"nodes"`, 1), code: 0},
		"present, shared 0":                {exists: true, stanza: strings.Replace(good, `"nodes"`, `"shared":0,"nodes"`, 1), code: 0},
		"present, shared the string 0":     {exists: true, stanza: strings.Replace(good, `"nodes"`, `"shared":"0","nodes"`, 1), code: 1, refusal: "is not a zfspool on pvhpool"},
		"present, shared the empty string": {exists: true, stanza: strings.Replace(good, `"nodes"`, `"shared":"","nodes"`, 1), code: 1, refusal: "is not a zfspool on pvhpool"},
		"present, shared the string false": {exists: true, stanza: strings.Replace(good, `"nodes"`, `"shared":"false","nodes"`, 1), code: 1, refusal: "is not a zfspool on pvhpool"},
		"present, shared null":             {exists: true, stanza: strings.Replace(good, `"nodes"`, `"shared":null,"nodes"`, 1), code: 1, refusal: "is not a zfspool on pvhpool"},
		"present, shared an empty array":   {exists: true, stanza: strings.Replace(good, `"nodes"`, `"shared":[],"nodes"`, 1), code: 1, refusal: "is not a zfspool on pvhpool"},
		"present, shared an empty object":  {exists: true, stanza: strings.Replace(good, `"nodes"`, `"shared":{},"nodes"`, 1), code: 1, refusal: "is not a zfspool on pvhpool"},
		"present, shared 2":                {exists: true, stanza: strings.Replace(good, `"nodes"`, `"shared":2,"nodes"`, 1), code: 1, refusal: "is not a zfspool on pvhpool"},
		"present, shared 0.0":              {exists: true, stanza: strings.Replace(good, `"nodes"`, `"shared":0.0,"nodes"`, 1), code: 0},
		"present but shared 1":             {exists: true, stanza: strings.Replace(good, `"nodes"`, `"shared":1,"nodes"`, 1), code: 1, refusal: "is not a zfspool on pvhpool"},
		"present but shared true":          {exists: true, stanza: strings.Replace(good, `"nodes"`, `"shared":true,"nodes"`, 1), code: 1, refusal: "is not a zfspool on pvhpool"},
		"present on another pool":          {exists: true, stanza: strings.Replace(good, `"pvhpool"`, `"rpool"`, 1), code: 1, refusal: "is not a zfspool on pvhpool"},
		"present without a pool":           {exists: true, stanza: `{"storage":"pvh-zfs","type":"zfspool","nodes":"pvh-n1,pvh-n2"}`, code: 1, refusal: "is not a zfspool on pvhpool"},
		"present of another type":          {exists: true, stanza: strings.Replace(good, `"zfspool"`, `"dir"`, 1), code: 1, refusal: "is not a zfspool on pvhpool"},
		"present on one node only":         {exists: true, stanza: strings.Replace(good, `"pvh-n1,pvh-n2"`, `"pvh-n1"`, 1), code: 1, refusal: "is not a zfspool on pvhpool"},
		"present on three nodes":           {exists: true, stanza: strings.Replace(good, `"pvh-n1,pvh-n2"`, `"pvh-n1,pvh-n2,pvh-n3"`, 1), code: 1, refusal: "is not a zfspool on pvhpool"},
		"present, stanza unreadable":       {exists: true, stanza: "", code: 1, refusal: "its stanza cannot be read"},
		"present, stanza not JSON":         {exists: true, stanza: "not json", code: 1, refusal: "is not a zfspool on pvhpool"},
	} {
		t.Run(name, func(t *testing.T) {
			root := newZfsRoot(t)
			if tc.exists {
				stubFile(t, root, "pvesm.rc", "0")
				if tc.stanza == "" {
					stubFile(t, root, "pvesh.rc", "1")
				}
				stubFile(t, root, "pvesh-out", tc.stanza)
			}
			r := runRemote(t, root, script, nil, "")
			if r.code != tc.code || r.called("pvesm add ") != tc.adds {
				t.Fatalf("exit %d (want %d), adds %d (want %d)\n%s\n%q", r.code, tc.code, r.called("pvesm add "), tc.adds, r.out, r.calls)
			}
			if tc.refusal != "" && !strings.Contains(r.out, tc.refusal) {
				t.Errorf("output lacks %q:\n%s", tc.refusal, r.out)
			}
			if tc.exists && tc.code == 0 && !strings.Contains(r.out, "with the expected stanza") {
				t.Errorf("an accepted stanza was not said to be the expected one:\n%s", r.out)
			}
			if tc.adds == 1 && r.called("pvesm add zfspool pvh-zfs --pool pvhpool --content images,rootdir --nodes pvh-n1,pvh-n2") != 1 {
				t.Errorf("pvesm add: %q", r.calls)
			}
			for _, c := range r.calls {
				if strings.Contains(c, "shared") {
					t.Errorf("a call names shared: %q", c)
				}
			}
		})
	}
}

// awkFailing makes the verify's awk exit non-zero AFTER printing its normal
// answer, when the awk program contains needle: a failed read whose output
// still looks right. The check must be red anyway (a failed awk is never an
// empty-but-fine answer, and never a matching one).
func awkFailing(t *testing.T, s *probeSpec, needle string) {
	t.Helper()
	real, err := exec.LookPath("awk")
	if err != nil {
		t.Fatal(err)
	}
	s.stubs["awk"] = "#!/usr/bin/env bash\n" + real + " \"$@\"\nrc=$?\n" +
		"if [ -f \"$FAKE_PVEFORGE_DIR/awk.fail\" ] && [[ \"$*\" == *\"$(cat \"$FAKE_PVEFORGE_DIR/awk.fail\")\"* ]]; then exit 3; fi\nexit $rc\n"
	prev := s.setup
	s.setup = func(t *testing.T, home string) {
		prev(t, home)
		writeFile(t, filepath.Join(filepath.Dir(home), "fake", "awk.fail"), needle, 0o600)
	}
}

// Z6: each awk the pool verify runs (the vdev rows, the top-level state, the
// error summary) is checked for its exit status. The answer it prints is the
// green fixture's, so only the exit status can turn the check red.
func TestZfs_AFailedAwkInThePoolVerifyIsRed(t *testing.T) {
	for name, needle := range map[string]string{
		"the vdev rows":     `print $1 " " $2`,
		"the state line":    `$1 == "state:"`,
		"the error summary": `$1 == "errors:"`,
	} {
		t.Run(name, func(t *testing.T) {
			// Control: with no failure the same fixtures are green.
			c := nestedZfsWorld()
			s := c.zfsSpec(t)
			awkFailing(t, &s, needle)
			r := runProbe(t, s)
			res := r.zfsEvidence(t, "result.txt")
			if r.code != 1 || strings.Count(res, "RED") != 2 ||
				!strings.Contains(res, "RED pvhpool on pvh-n1 is ONLINE with no errors") || !strings.Contains(res, "RED pvhpool on pvh-n2 is ONLINE with no errors") {
				t.Fatalf("exit %d, want exactly the two pool checks red\n%s", r.code, res)
			}
			equalCalls(t, "steps", steps(sshCalls(t, r)), zfsStepsBeforeStorage)
		})
	}
}

// PVE's schema types active, enabled and shared as boolean (9.3 prints 1/0). The
// verify accepts both spellings: a green run whose storage status answers
// true/true/false, and whose config says shared false, is green. (The same
// fixtures with false, or shared true, are red: TestZfs_EachVerifyCheckFailsAlone.)
func TestZfs_VerifyAcceptsBooleanFlags(t *testing.T) {
	for name, status := range map[string]string{
		"true flags":       `{"type":"zfspool","active":true,"enabled":true,"shared":false}`,
		"true, no shared":  `{"type":"zfspool","active":true,"enabled":true}`,
		"mixed 1 and true": `{"type":"zfspool","active":1,"enabled":true,"shared":0}`,
		"mixed true and 1": `{"type":"zfspool","active":true,"enabled":1,"shared":0}`,
	} {
		t.Run(name, func(t *testing.T) {
			c := nestedZfsWorld()
			c.resp["verify-storage-n1"], c.resp["verify-storage-n2"] = status, status
			c.resp["verify-storage-config"] = strings.Replace(zStoreCfg, `"nodes"`, `"shared":false,"nodes"`, 1)
			r := runProbe(t, c.zfsSpec(t))
			if res := r.zfsEvidence(t, "result.txt"); r.code != 0 || strings.Contains(res, "RED") {
				t.Fatalf("exit %d\n%s", r.code, res)
			}
		})
	}
}

// Z7: each awk of the unit-serial check (the udev line, the vpd line) has its
// exit status checked, like the pool verify's: a failed read that still prints
// the right answer is red.
func TestZfs_AFailedAwkInTheUnitSerialCheckIsRed(t *testing.T) {
	for name, needle := range map[string]string{
		"the udev line": `$1 == "udev"`,
		"the vpd line":  `$1 == "vpd"`,
	} {
		t.Run(name, func(t *testing.T) {
			c := nestedZfsWorld()
			s := c.zfsSpec(t)
			awkFailing(t, &s, needle)
			r := runProbe(t, s)
			res := r.zfsEvidence(t, "result.txt")
			if r.code != 1 || strings.Count(res, "RED") != 2 ||
				!strings.Contains(res, "RED the device behind pvh-n1's vdev carries unit serial") || !strings.Contains(res, "RED the device behind pvh-n2's vdev carries unit serial") {
				t.Fatalf("exit %d, want exactly the two unit-serial checks red\n%s", r.code, res)
			}
			equalCalls(t, "steps", steps(sshCalls(t, r)), zfsStepsBeforeStorage)
		})
	}
}

// The unit-serial probe the verify sends is what it says: it resolves the by-id
// path (not /dev/sdb), reads the serial from udev and from vpd_pg80, and resolves
// the vdev zpool status shows (minus -part1) to a device and a major:minor, each
// with its exit status checked, and prints all of it for the check.
func TestZfs_TheUnitProbeIsExecuted(t *testing.T) {
	script := remoteScriptFor(t, cN1+" verify-unit-n1")
	const byid = "scsi-0QEMU_QEMU_HARDDISK_drive-scsi1"
	for name, tc := range map[string]struct {
		edit func(t *testing.T, root string)
		out  func(root string) string // "" = not compared
		code int
	}{
		"green": {func(t *testing.T, root string) {}, func(root string) string {
			return "udev=pvhzfs690\nvpd=" + zHex("pvhzfs690") + "\nreal=" + root + "/dev/sdb\nmm=8:16\nvreal=" + root + "/dev/sdb\nvmm=8:16\n"
		}, 0},
		"vdev is another link, another device": {func(t *testing.T, root string) {
			os.WriteFile(filepath.Join(root, "dev", "sdc"), nil, 0o600)
			os.Symlink(filepath.Join(root, "dev", "sdc"), filepath.Join(root, "byid", "other"))
			stubFile(t, root, "zpool-status", "\t  "+root+"/byid/other-part1  ONLINE  0 0 0\n")
			stubFile(t, root, "mm-sdc", "8:32\n")
		}, func(root string) string {
			return "udev=pvhzfs690\nvpd=" + zHex("pvhzfs690") + "\nreal=" + root + "/dev/sdb\nmm=8:16\nvreal=" + root + "/dev/sdc\nvmm=8:32\n"
		}, 0},
		"vpd file gone": {func(t *testing.T, root string) { os.Remove(filepath.Join(root, "sys/block/sdb/device/vpd_pg80")) }, nil, 1},
		"vpd read fails": {func(t *testing.T, root string) {
			f := filepath.Join(root, "sys/block/sdb/device/vpd_pg80")
			os.Remove(f)
			os.Mkdir(f, 0o700)
		}, nil, 1},
		"vpd wrong page code": {func(t *testing.T, root string) { writeVPD(t, root, append([]byte{0, 0x83, 0, 9}, "pvhzfs690"...)) }, nil, 1},
		"vpd length 0":        {func(t *testing.T, root string) { writeVPD(t, root, append([]byte{0, 0x80, 0, 0}, "pvhzfs690"...)) }, nil, 1},
		"vpd truncated":       {func(t *testing.T, root string) { writeVPD(t, root, []byte{0, 0x80, 0, 9, 'p'}) }, nil, 1},
		"vpd length 8 of 9": {func(t *testing.T, root string) { writeVPD(t, root, append([]byte{0, 0x80, 0, 8}, "pvhzfs690"...)) }, func(root string) string {
			return "udev=pvhzfs690\nvpd=" + zHex("pvhzfs69") + "\nreal=" + root + "/dev/sdb\nmm=8:16\nvreal=" + root + "/dev/sdb\nvmm=8:16\n"
		}, 0},
		"by-id path gone":    {func(t *testing.T, root string) { os.Remove(filepath.Join(root, "byid", byid)) }, nil, 1},
		"udevadm missing":    {func(t *testing.T, root string) { os.Remove(filepath.Join(root, "bin", "udevadm")) }, nil, 1},
		"zpool status fails": {func(t *testing.T, root string) { stubFile(t, root, "zpool-status.rc", "1") }, nil, 1},
		"vdev path resolves to nothing": {func(t *testing.T, root string) {
			stubFile(t, root, "zpool-status", "\t  "+root+"/nodir/x-part1  ONLINE  0 0 0\n")
		}, nil, 1},
		"stat fails on the by-id device": {func(t *testing.T, root string) { stubFile(t, root, "mm-sdb", "FAIL\n") }, nil, 1},
		"stat fails on the vdev device":  {func(t *testing.T, root string) { stubFile(t, root, "mm-sdb", "8:16\nFAIL\n") }, nil, 1},
	} {
		t.Run(name, func(t *testing.T) {
			root := zfsWorldRoot(t, zSerial1)
			stubFile(t, root, "zpool-status", "\t  "+root+"/byid/"+byid+"-part1  ONLINE  0 0 0\n")
			tc.edit(t, root)
			r := runRemote(t, root, script, [][2]string{{zByID, "$R/byid/" + byid}, {"/sys/block/", "$R/sys/block/"}}, "")
			if r.code != tc.code {
				t.Fatalf("exit %d (want %d)\n%s", r.code, tc.code, r.out)
			}
			if tc.out != nil && r.out != tc.out(root) {
				t.Fatalf("out %q\nwant %q", r.out, tc.out(root))
			}
		})
	}
}

func remoteScriptFor(t *testing.T, key string) string {
	t.Helper()
	m := zfsScripts(t)
	s, ok := m[key]
	if !ok {
		t.Fatalf("no %s script", key)
	}
	return s
}

// Z8: each awk of the same-device check (real, mm, vreal, vmm) has its exit
// status checked: a failed read that still prints the right answer is red.
func TestZfs_AFailedAwkInTheSameDeviceCheckIsRed(t *testing.T) {
	for name, needle := range map[string]string{
		"real":  `$1 == "real"`,
		"mm":    `$1 == "mm"`,
		"vreal": `$1 == "vreal"`,
		"vmm":   `$1 == "vmm"`,
	} {
		t.Run(name, func(t *testing.T) {
			c := nestedZfsWorld()
			s := c.zfsSpec(t)
			awkFailing(t, &s, needle)
			r := runProbe(t, s)
			res := r.zfsEvidence(t, "result.txt")
			if r.code != 1 || strings.Count(res, "RED") != 2 ||
				!strings.Contains(res, "RED pvh-n1's vdev resolves to the same device") || !strings.Contains(res, "RED pvh-n2's vdev resolves to the same device") {
				t.Fatalf("exit %d, want exactly the two same-device checks red\n%s", r.code, res)
			}
			equalCalls(t, "steps", steps(sshCalls(t, r)), zfsStepsBeforeStorage)
		})
	}
}
