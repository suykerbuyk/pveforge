#!/usr/bin/env bash
# hack/harness/build/zfs.sh: the nested ZFS step of the harness build (X8).
# Builds the zpool pvhpool on the extra data disk (scsi1, serial=pvhzfs<vmid>,
# NODE_ZFS_GIB) of pvh-n1 and pvh-n2, and registers the cluster storage
# pvh-zfs on it, over SSH. It never touches the outer cluster and needs no
# secret and no pveforge binary (like cluster.sh):
#
#   hack/harness/build/zfs.sh [--vmid-low N]
#
# --vmid-low is the harness VMID band's low end (default 690, decade-aligned):
# pvh-n1 is N and pvh-n2 is N+1, and each node's data disk carries the serial
# pvhzfs<its VMID>.
#
# Every call uses the nested key ~/.config/pveforge/harness-nested_ed25519,
# BatchMode, StrictHostKeyChecking and only the host keys build.sh pinned; no
# ssh config file is read. Per node, the device is found by the by-id path
# /dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_drive-scsi1 (the drive id PVE gives
# scsi1, the idiom of cluster.sh) and by nothing else: that name does NOT carry
# the serial (measured live: serial=pvhzfs<vmid> is the SCSI unit serial, not
# part of the by-id name), so the serial is the IDENTITY PROOF, not the name.
# The step REFUSES, and never falls back to another name or to /dev/sdb, when:
#   - zpool/zfs is not installed or the zfs module does not load;
#   - the by-id path is absent;
#   - udev's ID_SCSI_SERIAL, or the serial in /sys/block/<dev>/device/vpd_pg80
#     (the SCSI unit-serial VPD page: bytes 00 80 00 <L>, then exactly L bytes of
#     serial; there is NO sysfs "serial" file on these guests), is absent, empty,
#     unreadable, malformed (wrong page code, L = 0, a short read) or not
#     pvhzfs<vmid> (BOTH must equal it);
#   - the device is the installer disk (the root filesystem's disk), is a LVM
#     physical volume, is mounted or holds a mounted child;
#   - its size is not NODE_ZFS_GIB;
#   - it carries any signature (wipefs -n) or child partition, unless pvhpool
#     already sits on exactly that device (a rerun); a pvhpool on any other
#     device is refused.
# The resolved by-id name, real device, the unit serial as udev and vpd_pg80 read it,
# ID_SERIAL / ID_SERIAL_SHORT, size and ID_PATH are printed
# BEFORE zpool create runs, so the evidence holds what was resolved even when
# the create is the thing that fails. Then, per node: the ARC cap
# (/etc/modprobe.d/pvh-zfs.conf, and live), `zpool create` of pvhpool; on n1,
# `pvesm add zfspool pvh-zfs --pool pvhpool --content images,rootdir --nodes
# pvh-n1,pvh-n2`, with `shared` OMITTED (an unshared storage is what
# storage free-orphans needs; --nodes does not make a storage shared). No
# custom import unit and no cachefile setting: PVE imports an exported pool
# itself when the storage activates, and the reboot gate of the X8 plan is the
# check of that, run by the operator, not by this script.
#
# Verify BEFORE the storage is registered (every check runs; a red ends the run
# with no pvesm add): per node, `zpool status -P pvhpool` is ONLINE with "No
# known data errors" and lists exactly one vdev, the drive-id by-id path
# (ZFS's -part1 suffix allowed), ONLINE; the device behind that path carries the
# node's unit serial (udev and vpd_pg80); and the vdev path, minus -part1, resolves
# to the SAME device (path and major:minor) as the by-id path does. After the
# add, through the API: the storage config names pool pvhpool, type zfspool, not
# shared, nodes pvh-n1 and pvh-n2; each node's storage status is zfspool,
# active, enabled, not shared; each node's /disks/zfs lists pvhpool ONLINE.
# Each step is safe to run again. Nothing is removed on failure.
#
# Evidence goes to a new ~/.config/pveforge/harness-evidence/zfs/<stamp>/
# (mode 0700), in the shared form (../evidence.sh): each step's raw output,
# result.txt and MANIFEST.sha256. Exit status: 0 when every step and check
# passed, 1 when one went red, 2 for a refusal before anything was sent.

# lib.sh's own first checks (these scripts do not source lib): a disabled
# builtin would make every refusal below a no-op, and a function inherited
# from the environment (BASH_FUNC_printf%%=...) would run in place of the
# builtin that handles the password. Both are refused before the password is
# read; exit is re-enabled before refusing.
if ! hb_disabled=$(enable -n 2>&1) || [ -n "$hb_disabled" ]; then
	echo "harness-build: refusing: shell builtins are disabled: $hb_disabled" >&2
	enable exit 2>/dev/null
	exit 2
fi
unset hb_disabled
if [ -n "$(declare -F)" ]; then
	echo "harness-build: refusing: shell functions already defined (inherited from the environment)" >&2
	exit 2
fi
# The shell options lib.sh refuses, for the same reasons, before the password
# is read: tracing (x, v) would print it; allexport (a, which SHELLOPTS in
# the environment can turn on) would export it into every program this
# script runs; functrace and errtrace (T, E) would run an inherited DEBUG or
# ERR trap inside functions. So are the other ways the environment can run
# code in this shell.
case "$-" in *x* | *v* | *a* | *T* | *E*)
	echo "harness-build: refusing: shell options \$-=$- include xtrace, verbose, allexport, functrace or errtrace" >&2
	exit 2
	;;
esac
if [ -n "${BASH_XTRACEFD:-}${BASH_ENV:-}${ENV:-}" ]; then
	echo "harness-build: refusing: BASH_XTRACEFD, BASH_ENV or ENV is set" >&2
	exit 2
fi
LC_ALL=C
export LC_ALL
unalias -a
set -euo pipefail
shopt -s inherit_errexit
IFS=$' \t\n'

source "${BASH_SOURCE[0]%/*}/env.sh"
source "${BASH_SOURCE[0]%/*}/../evidence.sh"

vmid_low=690
while [ "$#" -gt 0 ]; do
	case "$1" in
	--vmid-low)
		[ "$#" -ge 2 ] || hb_die 2 "--vmid-low needs a value"
		vmid_low=$2
		shift 2
		;;
	*) hb_die 2 "usage: zfs.sh [--vmid-low N] (site values come from $HB_ENV_FILE)" ;;
	esac
done
[[ $vmid_low =~ ^[1-9][0-9]{1,8}$ ]] && [ $((vmid_low % 10)) -eq 0 ] || hb_die 2 "--vmid-low '$vmid_low' is not a decade-aligned VMID (must end in 0)"

hb_resolve stat mkdir chmod date flock jq ssh rm grep awk
hb_read_env
[ "${HB[NODE_ZFS_GIB]}" != 0 ] || hb_die 2 "NODE_ZFS_GIB is 0 in $HB_ENV_FILE: this build has no nested ZFS data disk, so there is nothing for zfs.sh to build"

readonly CFG=$HOME/.config/pveforge
readonly KEY=$CFG/harness-nested_ed25519
readonly KNOWN=$CFG/harness-nested.known_hosts
readonly N1=${HB[N1_IP]} N2=${HB[N2_IP]}
readonly GIB=${HB[NODE_ZFS_GIB]}
readonly ARC_MAX=2147483648
readonly BYID=/dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_drive-scsi1
readonly SERIAL_N1=pvhzfs$vmid_low SERIAL_N2=pvhzfs$((vmid_low + 1))

# ---- Preflight: local only. ----
exec {lock_fd}>>"$CFG/harness.lock" || hb_die 2 "cannot open $CFG/harness.lock"
"$HB_TOOL_FLOCK" -w 0 "$lock_fd" || hb_die 2 "another harness script holds $CFG/harness.lock"
for f in "$KEY" "$KNOWN"; do
	[ -f "$f" ] && [ ! -L "$f" ] || hb_die 2 "$f does not exist or is not a regular file: run prepare-iso.sh and build.sh first"
	mode=$("$HB_TOOL_STAT" -c %a -- "$f") || hb_die 2 "cannot read the mode of $f"
	[ "$mode" = 600 ] || hb_die 2 "$f has mode $mode, want 600"
done
known=$(<"$KNOWN") || hb_die 2 "cannot read $KNOWN"
for ip in "$N1" "$N2"; do
	line=
	while IFS= read -r l; do
		[ "${l%% *}" != "$ip" ] || line=$l
	done <<<"$known"
	[[ $line =~ ^${ip//./\\.}\ ssh-ed25519\ [A-Za-z0-9+/]+=*$ ]] || hb_die 2 "$KNOWN pins no ed25519 host key for $ip: run build.sh first"
done

stamp=$("$HB_TOOL_DATE" -u +%Y%m%dT%H%M%SZ) || hb_die 2 "cannot read the clock"
"$HB_TOOL_MKDIR" -p -m 700 -- "$CFG/harness-evidence/zfs" || hb_die 2 "cannot create $CFG/harness-evidence/zfs"
# mkdir -m does not tighten a directory that already exists.
"$HB_TOOL_CHMOD" 700 -- "$CFG/harness-evidence/zfs" || hb_die 2 "cannot make $CFG/harness-evidence/zfs private"
harness_evidence_open "$CFG/harness-evidence/zfs/$stamp" zfs
readonly EVID=$HARNESS_EVIDENCE_DIR

# ---- SSH: the two node addresses, by name, and nothing else. ----
readonly SSH_OPTS=(-F /dev/null -i "$KEY" -o IdentitiesOnly=yes -o BatchMode=yes
	-o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$KNOWN" -o GlobalKnownHostsFile=/dev/null
	-o ConnectTimeout=15)
dest() { # n1|n2
	case "$1" in
	n1) printf 'root@%s' "$N1" ;;
	n2) printf 'root@%s' "$N2" ;;
	*) hb_die 2 "no such nested host: $1" ;;
	esac
}
# remote is the command sent for one step: its name, then the script, run by
# bash with errexit, as root.
remote() { # host name script
	printf '# key: %s\nbash -euo pipefail -c %s' "$2" "${3@Q}"
}
rx() { # host name script
	local d
	d=$(dest "$1")
	"$HB_TOOL_SSH" "${SSH_OPTS[@]}" "$d" "$(remote "$@")" </dev/null
}
# step runs one step, its output into the evidence; a red step ends the run.
step() { # host name script
	if rx "$@" >"$EVID/$2.out" 2>&1; then
		harness_evidence_note "PASS step $2 ($1)"
	else
		harness_evidence_note "RED step $2 ($1): see $2.out"
		HARNESS_EVIDENCE_FAIL=1
		harness_evidence_finish
	fi
}

# ---- The device resolution, one script for both the measuring step and the
# creating step, so what is measured is what is created on. @SERIAL@ and @GIB@
# are digits and [a-z0-9], checked above; @BYID@ is a constant (the drive-id
# by-id path, the same on every node). ----
# vpd_hex prints the hex of the unit serial in a SCSI VPD page 0x80 file, and
# refuses (non-zero, a message on stderr) when the file is missing or unreadable,
# is shorter than its 4-byte header, has a page code other than 0x80, a page
# length above 255 or equal to 0, or holds fewer than 4+L bytes. It takes EXACTLY
# the L bytes at offset 4 as the serial: a trailing byte beyond L is not part of
# it. The file is read once (cat | od), which works on sysfs, where a file's
# stat size is not its length; a failed read counts (the pipeline's status).
# hex_of prints the hex of a string, so the two compare as bytes.
read -r -d '' VPD_FN <<'REMOTE' || true
vpd_hex() { # file
	local f=$1 bytes len i hex=
	[ -r "$f" ] || { echo "REFUSED: $f is missing or unreadable" >&2; return 1; }
	bytes=$(cat "$f" | od -An -tu1 -v) || { echo "REFUSED: cannot read $f" >&2; return 1; }
	set -- $bytes
	[ "$#" -ge 4 ] || { echo "REFUSED: $f is shorter than its 4-byte header" >&2; return 1; }
	[ "$2" = 128 ] || { echo "REFUSED: $f has page code $2, not 128 (0x80)" >&2; return 1; }
	[ "$3" = 0 ] || { echo "REFUSED: $f has a page length above 255" >&2; return 1; }
	len=$4
	[ "$len" -gt 0 ] || { echo "REFUSED: $f has a zero-length serial" >&2; return 1; }
	[ "$#" -ge $((4 + len)) ] || { echo "REFUSED: $f is short: $len serial bytes announced, $(($# - 4)) present" >&2; return 1; }
	shift 4
	for ((i = 1; i <= len; i++)); do hex+=$(printf '%02x' "${!i}"); done
	printf '%s' "$hex"
}
hex_of() { # string
	local s=$1 i h=
	for ((i = 0; i < ${#s}; i++)); do h+=$(printf '%02x' "'${s:i:1}"); done
	printf '%s' "$h"
}
REMOTE

read -r -d '' RESOLVE <<'REMOTE' || true
refuse() { echo "REFUSED: $*" >&2; exit 1; }
serial=@SERIAL@
gib=@GIB@
command -v zpool >/dev/null && command -v zfs >/dev/null || refuse "zfs is not installed: zpool and zfs must be on PATH"
modprobe zfs || refuse "the zfs kernel module does not load"
dev=@BYID@
[ -b "$dev" ] || refuse "no block device at $dev: the by-id path is absent, and there is no fallback to another name"
real=$(readlink -f "$dev") || refuse "cannot resolve $dev"
[ -n "$real" ] || refuse "$dev resolves to nothing"
real_mm=$(stat -c '%t:%T' "$real") || refuse "cannot stat $real for its major:minor"
[ -n "$real_mm" ] || refuse "stat printed no major:minor for $real"
props=$(udevadm info --query=property --name="$real") || refuse "udevadm cannot read $real"
unit_udev=$(printf '%s\n' "$props" | sed -n 's/^ID_SCSI_SERIAL=//p')
id_short=$(printf '%s\n' "$props" | sed -n 's/^ID_SERIAL_SHORT=//p')
id_serial=$(printf '%s\n' "$props" | sed -n 's/^ID_SERIAL=//p')
id_path=$(printf '%s\n' "$props" | sed -n 's/^ID_PATH=//p')
# The identity proof: the by-id name is the drive id and says nothing about
# WHICH disk this is, so the unit serial PVE set (serial=pvhzfs<vmid>) must be
# what BOTH udev and the kernel's VPD page 0x80 report for the device behind it.
[ -n "$unit_udev" ] || refuse "udev reports no ID_SCSI_SERIAL for $real"
[ "$unit_udev" = "$serial" ] || refuse "udev ID_SCSI_SERIAL of $real is '$unit_udev', not $serial"
unit_vpd=$(vpd_hex "/sys/block/${real##*/}/device/vpd_pg80") || refuse "cannot read the unit serial of $real from vpd_pg80"
want_hex=$(hex_of "$serial")
[ "$unit_vpd" = "$want_hex" ] || refuse "the vpd_pg80 unit serial of $real is hex '$unit_vpd', not $serial (hex '$want_hex')"
# Each probe's exit status, and the output it must have, is part of the
# refusal: a probe that fails or prints nothing is NOT "the disk is clean".
root_src=$(findmnt -n -o SOURCE /) || refuse "cannot read the root filesystem's source (findmnt failed)"
[ -n "$root_src" ] || refuse "findmnt printed no source for the root filesystem"
root_chain=$(lsblk -s -n -r -o PATH "$root_src") || refuse "lsblk cannot walk the disks under the root filesystem $root_src"
[ -n "$root_chain" ] || refuse "lsblk printed no devices under the root filesystem $root_src"
for p in $root_chain; do
	case "$p" in
	"$real" | "$real"[0-9]* | "$real"p[0-9]*) refuse "$real is the installer disk (the root filesystem is on $p)" ;;
	esac
done
pv_list=$(pvs --noheadings -o pv_name) || refuse "pvs failed or is absent: the LVM physical volumes cannot be read"
for p in $pv_list; do
	case "$p" in
	"$real" | "$real"[0-9]* | "$real"p[0-9]*) refuse "$real holds an LVM physical volume ($p)" ;;
	esac
done
mounts=$(lsblk -n -r -o MOUNTPOINTS "$real") || refuse "lsblk cannot read the mount points of $real"
[ -z "$(printf '%s' "$mounts" | tr -d '[:space:]')" ] || refuse "$real, or a partition of it, is mounted"
size=$(blockdev --getsize64 "$real") || refuse "cannot read the size of $real"
[ "$size" = "$((gib * 1073741824))" ] || refuse "$real is $size bytes, not $gib GiB"
have_pool=0
if zpool list -H -o name pvhpool >/dev/null 2>&1; then
	pool_status=$(zpool status -P pvhpool) || refuse "zpool status cannot read the existing pvhpool"
	vdevs=$(printf '%s\n' "$pool_status" | awk '$1 ~ /^\// { print $1 }') || refuse "cannot read the existing pvhpool's devices"
	[ "$vdevs" = "$dev" ] || [ "$vdevs" = "$dev-part1" ] ||
		refuse "pvhpool already exists, on '$vdevs', not on $dev"
	have_pool=1
else
	signatures=$(wipefs -n "$real") || refuse "wipefs cannot read $real"
	[ -z "$signatures" ] || refuse "$real carries a signature: left alone"
	names=$(lsblk -n -r -o NAME "$real") || refuse "lsblk cannot list $real and its partitions"
	[ -n "$names" ] || refuse "lsblk printed nothing for $real"
	[ "$(printf '%s\n' "$names" | wc -l)" = 1 ] || refuse "$real has child partitions: left alone"
fi
echo "RESOLVED serial=$serial dev=$dev real=$real real_mm=$real_mm unit_udev=$unit_udev unit_vpd_hex=$unit_vpd id_serial=$id_serial id_serial_short=$id_short size=$size id_path=$id_path have_pool=$have_pool"
REMOTE
resolve_for() { # serial
	local s=$VPD_FN$'\n'${RESOLVE//@SERIAL@/$1}
	s=${s//@GIB@/$GIB}
	printf '%s' "${s//@BYID@/$BYID}"
}

read -r -d '' CREATE <<'REMOTE' || true
if [ "$have_pool" = 0 ]; then
	# The by-id name is a symlink that can be retargeted between the checks above
	# and the create. Re-resolve it NOW and require the device the checks cleared:
	# the same path AND the same major:minor. Any difference, a failed stat, or an
	# empty answer refuses. zpool create still takes the by-id path.
	real_now=$(readlink -f "$dev") || refuse "cannot re-resolve $dev just before zpool create"
	[ -n "$real_now" ] || refuse "$dev re-resolves to nothing just before zpool create"
	mm_now=$(stat -c '%t:%T' "$real_now") || refuse "cannot stat $real_now just before zpool create"
	[ -n "$mm_now" ] || refuse "stat printed no major:minor for $real_now just before zpool create"
	[ "$real_now" = "$real" ] || refuse "$dev now resolves to $real_now, not the checked $real: the device changed under the checks"
	[ "$mm_now" = "$real_mm" ] || refuse "$real_now is now device $mm_now, not the checked $real_mm: the device changed under the checks"
	zpool create -o ashift=12 -O compression=on -O mountpoint=none pvhpool "$dev"
fi
# The ARC cap comes AFTER the create: a device that was refused gets no write,
# and the cap is a live module parameter plus a file, needed by neither import
# nor create.
mkdir -p /etc/modprobe.d
printf 'options zfs zfs_arc_max=%s\n' @ARC@ >/etc/modprobe.d/pvh-zfs.conf
echo @ARC@ >/sys/module/zfs/parameters/zfs_arc_max
zpool status -P pvhpool
REMOTE

step n1 device-n1 "$(resolve_for "$SERIAL_N1")"
step n2 device-n2 "$(resolve_for "$SERIAL_N2")"
step n1 pool-n1 "$(resolve_for "$SERIAL_N1")"$'\n'"${CREATE//@ARC@/$ARC_MAX}"
step n2 pool-n2 "$(resolve_for "$SERIAL_N2")"$'\n'"${CREATE//@ARC@/$ARC_MAX}"

# ---- Verify both pools BEFORE the storage is registered: a pool that is not
# the one just built, on the expected device, with a clean status, must never
# get a cluster-wide storage entry. Nothing is removed on failure, so the order
# is the whole protection. Every check runs; a red ends the run before the add.
fetch() { # host name command: the raw answer goes to <name>.out
	rx "$1" "$2" "$3" >"$EVID/$2.out" 2>>"$EVID/checks.out" || {
		"$HB_TOOL_RM" -f -- "$EVID/$2.out"
		return 1
	}
}
ev() { # name
	printf '%s' "$EVID/$1.out"
}
harness_evidence_check "fetch zpool-n1" fetch n1 verify-zpool-n1 'zpool status -P pvhpool'
harness_evidence_check "fetch zpool-n2" fetch n2 verify-zpool-n2 'zpool status -P pvhpool'
# The device behind the vdev's by-id path is re-proved by its unit serial (the
# path is the same on every node and carries no serial): udev and vpd_pg80 both. The
# SAME probe resolves the vdev zpool status shows (minus -part1) and reports its
# path and major:minor beside the by-id path's, so the check can require that
# they are one device.
unit_probe="$VPD_FN
real=\$(readlink -f $BYID) || exit 1
[ -n \"\$real\" ] || exit 1
mm=\$(stat -c '%t:%T' \"\$real\") || exit 1
u=\$(udevadm info --query=property --name=\"\$real\" | sed -n 's/^ID_SCSI_SERIAL=//p') || exit 1
y=\$(vpd_hex \"/sys/block/\${real##*/}/device/vpd_pg80\") || exit 1
st=\$(zpool status -P pvhpool) || exit 1
vdev=\$(printf '%s\n' \"\$st\" | awk '\$1 ~ /^\\// { print \$1 }') || exit 1
vdev=\${vdev%-part1}
vreal=\$(readlink -f \"\$vdev\") || exit 1
[ -n \"\$vreal\" ] || exit 1
vmm=\$(stat -c '%t:%T' \"\$vreal\") || exit 1
printf 'udev=%s\nvpd=%s\nreal=%s\nmm=%s\nvreal=%s\nvmm=%s\n' \"\$u\" \"\$y\" \"\$real\" \"\$mm\" \"\$vreal\" \"\$vmm\"
"
harness_evidence_check "fetch unit-n1" fetch n1 verify-unit-n1 "$unit_probe"
harness_evidence_check "fetch unit-n2" fetch n2 verify-unit-n2 "$unit_probe"
# pool_on_device: pvhpool's top-level state is ONLINE, its error summary is
# "No known data errors", and it has exactly one vdev, the by-id path (ZFS adds
# -part1 when it partitions a whole disk), ONLINE. Each awk's exit
# status is part of the check: a failed read is never an empty-but-fine answer.
pool_on_device() { # n1|n2
	local want=$BYID f rows state errs
	f=$(ev "verify-zpool-$1")
	rows=$("$HB_TOOL_AWK" '$1 ~ /^\/dev\// { print $1 " " $2 }' "$f") || return 1
	state=$("$HB_TOOL_AWK" '$1 == "state:" { print $2 }' "$f") || return 1
	errs=$("$HB_TOOL_AWK" '$1 == "errors:" { sub(/^errors: */, ""); print }' "$f") || return 1
	[ "$state" = ONLINE ] && [ "$errs" = "No known data errors" ] || return 1
	[ "$rows" = "$want ONLINE" ] || [ "$rows" = "$want-part1 ONLINE" ]
}
# hex_of: the hex of a string (the probe prints the serial bytes as hex).
hex_of() { # string
	local s=$1 i h=
	for ((i = 0; i < ${#s}; i++)); do h+=$(printf '%02x' "'${s:i:1}"); done
	printf '%s' "$h"
}
# unit_serial_ok: udev and the VPD page 0x80 BOTH report the node's unit serial for the
# device behind the by-id path; a missing, empty or different one is red.
unit_serial_ok() { # n1|n2 serial
	local f u y
	f=$(ev "verify-unit-$1")
	u=$("$HB_TOOL_AWK" -F= '$1 == "udev" { print $2 }' "$f") || return 1
	y=$("$HB_TOOL_AWK" -F= '$1 == "vpd" { print $2 }' "$f") || return 1
	[ -n "$u" ] && [ -n "$y" ] && [ "$u" = "$2" ] && [ "$y" = "$(hex_of "$2")" ]
}
# same_device: the vdev zpool status shows resolves to the SAME device as the
# by-id path does, by path AND by major:minor, read by the probe on the node.
same_device() { # n1|n2
	local f r m vr vm
	f=$(ev "verify-unit-$1")
	r=$("$HB_TOOL_AWK" -F= '$1 == "real" { print $2 }' "$f") || return 1
	m=$("$HB_TOOL_AWK" -F= '$1 == "mm" { print $2 }' "$f") || return 1
	vr=$("$HB_TOOL_AWK" -F= '$1 == "vreal" { print $2 }' "$f") || return 1
	vm=$("$HB_TOOL_AWK" -F= '$1 == "vmm" { print $2 }' "$f") || return 1
	[ -n "$r" ] && [ -n "$m" ] && [ "$r" = "$vr" ] && [ "$m" = "$vm" ]
}
harness_evidence_check "pvhpool on pvh-n1 is ONLINE with no errors, one ONLINE vdev: the by-id path" pool_on_device n1
harness_evidence_check "pvhpool on pvh-n2 is ONLINE with no errors, one ONLINE vdev: the by-id path" pool_on_device n2
harness_evidence_check "the device behind pvh-n1's vdev carries unit serial $SERIAL_N1 (udev and vpd_pg80)" unit_serial_ok n1 "$SERIAL_N1"
harness_evidence_check "the device behind pvh-n2's vdev carries unit serial $SERIAL_N2 (udev and vpd_pg80)" unit_serial_ok n2 "$SERIAL_N2"
harness_evidence_check "pvh-n1's vdev resolves to the same device as the by-id path (path and major:minor)" same_device n1
harness_evidence_check "pvh-n2's vdev resolves to the same device as the by-id path (path and major:minor)" same_device n2
if [ "$HARNESS_EVIDENCE_FAIL" != 0 ]; then
	harness_evidence_note "pvh-zfs NOT registered: a pool failed its verify (nothing is removed; see the failed checks above)"
	harness_evidence_finish
fi

# ---- The storage: n1 registers it for the cluster; shared is omitted. An
# existing pvh-zfs is accepted only when its stanza is the one this step would
# write; a wrong one is refused, never re-added and never passed on its name. ----
step n1 storage "
if pvesm status --storage pvh-zfs >/dev/null 2>&1; then
	cfg=\$(pvesh get /storage/pvh-zfs --output-format json) || { echo 'REFUSED: pvh-zfs exists and its stanza cannot be read' >&2; exit 1; }
	printf '%s' \"\$cfg\" | perl -MJSON::PP -MB -e '
		local \$/;
		my \$c = decode_json(<STDIN>);
		# shared passes ONLY when absent, the JSON number 0, or the JSON false. null,
		# any string (\"0\", \"\", \"false\"), true, a nonzero number, an array or an
		# object is not an unshared storage: perl would read several of them as false.
		my \$v = \$c->{shared};
		my \$fl = B::svref_2object(\\\$v)->FLAGS;
		my \$sh_ok = !exists \$c->{shared}
			|| (JSON::PP::is_bool(\$v) && !\$v)
			|| (defined \$v && !ref \$v && (\$fl & (B::SVp_IOK | B::SVp_NOK)) && !(\$fl & B::SVp_POK) && \$v == 0);
		exit((((\$c->{type} // \"\") eq \"zfspool\") && ((\$c->{pool} // \"\") eq \"pvhpool\") && \$sh_ok
			&& join(\",\", sort split(/,/, \$c->{nodes} // \"\")) eq \"pvh-n1,pvh-n2\") ? 0 : 1);
	' || { echo 'REFUSED: pvh-zfs exists but is not a zfspool on pvhpool, unshared, nodes pvh-n1,pvh-n2: left alone' >&2; exit 1; }
	echo 'pvh-zfs exists already, with the expected stanza'
	exit 0
fi
pvesm add zfspool pvh-zfs --pool pvhpool --content images,rootdir --nodes pvh-n1,pvh-n2
"

# ---- Verify the storage through the API: every check runs. ----
harness_evidence_check "fetch storage-config" fetch n1 verify-storage-config 'pvesh get /storage/pvh-zfs --output-format json'
harness_evidence_check "fetch storage-n1" fetch n1 verify-storage-n1 'pvesh get /nodes/pvh-n1/storage/pvh-zfs/status --output-format json'
harness_evidence_check "fetch storage-n2" fetch n1 verify-storage-n2 'pvesh get /nodes/pvh-n2/storage/pvh-zfs/status --output-format json'
harness_evidence_check "fetch disks-n1" fetch n1 verify-disks-n1 'pvesh get /nodes/pvh-n1/disks/zfs --output-format json'
harness_evidence_check "fetch disks-n2" fetch n2 verify-disks-n2 'pvesh get /nodes/pvh-n2/disks/zfs --output-format json'
storage_config_ok() {
	"$HB_TOOL_JQ" -e '.type == "zfspool" and .pool == "pvhpool" and ((.shared // 0) == 0) and ((.nodes // "") | split(",") | sort) == ["pvh-n1", "pvh-n2"]' "$(ev verify-storage-config)"
}
# active and enabled are 1 or true (PVE's schema says boolean; 9.3 prints 1).
storage_status_ok() { "$HB_TOOL_JQ" -e '.type == "zfspool" and (.active == 1 or .active == true) and (.enabled == 1 or .enabled == true) and ((.shared // 0) == 0)' "$(ev "verify-storage-$1")"; }
disks_ok() { "$HB_TOOL_JQ" -e 'type == "array" and any(.[]; .name == "pvhpool" and .health == "ONLINE")' "$(ev "verify-disks-$1")"; }
harness_evidence_check "pvh-zfs: zfspool, pool pvhpool, not shared, nodes pvh-n1 and pvh-n2" storage_config_ok
harness_evidence_check "pvh-zfs: zfspool, active, enabled, not shared on pvh-n1" storage_status_ok n1
harness_evidence_check "pvh-zfs: zfspool, active, enabled, not shared on pvh-n2" storage_status_ok n2
harness_evidence_check "pvhpool listed ONLINE on pvh-n1" disks_ok n1
harness_evidence_check "pvhpool listed ONLINE on pvh-n2" disks_ok n2
harness_evidence_finish
