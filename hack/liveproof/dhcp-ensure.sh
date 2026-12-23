#!/usr/bin/env bash
# hack/liveproof/dhcp-ensure.sh: live proof of `network dhcp ensure` against a
# DISPOSABLE standalone PVE node. DESTRUCTIVE: it reconfigures the node's
# network, terminates other root sessions and mints a throwaway credential.
# See README.md beside this file. Nothing here names a lab: every fact about
# the node is an input.
#
# set -e is deliberately off: a failed check must be recorded and the run must
# go on to teardown. Every step that matters tests its own status.
set -u -o pipefail

PROG=${0##*/}
ADDR=${LIVEPROOF_ADDR:-}
NODE=${LIVEPROOF_NODE:-}
FPR=${LIVEPROOF_HOST_KEY_FINGERPRINT:-}
BIN=${LIVEPROOF_BINARY:-}
EVID=${LIVEPROOF_EVIDENCE_DIR:-}
IFACE=${LIVEPROOF_IFACE:-vmbr0}
STATE=${LIVEPROOF_STATE_DIR:-}
MODE=run
DISPOSABLE=no

# Names of everything the script adds to the node. Teardown removes exactly
# these, and the preflight refuses a node where any already exists.
MARK=/root/pveforge-liveproof
RUND=/run/pveforge-liveproof
DROPDIR=/run/systemd/system/networking.service.d
DROPIN=$DROPDIR/zz-pveforge-liveproof.conf
GATE=/etc/network/if-pre-up.d/pveforge-liveproof
WFILE=/etc/network/interfaces.d/pveforge-liveproof-witness
WBR=pvflp0
WPORT=pvflpd0
SENT=pvflps0 # an unconfigured dummy that carries the monitor's sentinels
MONUNIT=pveforge-liveproof-monitor
REVERT_AFTER=245 # 4m5s, the verb's minimum
TIMER_SLACK=5
# Caps the node enforces on itself, by its own uptime, so a hold ends even if
# this script or the connection is gone.
GATE_CAP=$((REVERT_AFTER + 30)) # the gate inside ifupdown2: node unreachable
HOLD_CAP=$((REVERT_AFTER + 180)) # the drop-in's hold: node stays reachable
LOST_AFTER=60                   # unanswered this long, unexpected: give up

OUTAGE_OK=no
CHECKS="L1 L2 L3 L4 L5 L6 L7a L7b L7c L7d T1 TEARDOWN"
declare -A RESULT NOTE
for c in $CHECKS; do RESULT[$c]=VOID; NOTE[$c]="not reached"; done

usage() {
	cat <<EOF
usage: $PROG --address IPV4 --node NAME --host-key-fingerprint SHA256:... \\
         --binary PATH --evidence DIR --i-know-this-node-is-disposable [--iface $IFACE]
         [--state-dir DIR]
       $PROG --teardown-only --address IPV4 --host-key-fingerprint SHA256:... --evidence DIR
       $PROG --plan        print every write, contact nothing
       $PROG --self-test   run the offline analyser tests, contact nothing
Each option also reads LIVEPROOF_ADDR, _NODE, _HOST_KEY_FINGERPRINT, _BINARY,
_EVIDENCE_DIR, _IFACE, _STATE_DIR. The state directory holds the run's
temporary secrets until teardown is verified (default:
\$XDG_STATE_HOME/pveforge-liveproof). The fingerprint is the node's ECDSA host key, read on
its console. Your own SSH key (agent or default identity) must reach root.
EOF
}

say() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*"; }
die() {
	printf '%s: %s\n' "$PROG" "$*" >&2
	exit 2
}

while [ $# -gt 0 ]; do
	case $1 in
	--address) ADDR=${2:?}; shift 2 ;;
	--node) NODE=${2:?}; shift 2 ;;
	--host-key-fingerprint) FPR=${2:?}; shift 2 ;;
	--binary) BIN=${2:?}; shift 2 ;;
	--evidence) EVID=${2:?}; shift 2 ;;
	--state-dir) STATE=${2:?}; shift 2 ;;
	--iface) IFACE=${2:?}; shift 2 ;;
	--i-know-this-node-is-disposable) DISPOSABLE=yes; shift ;;
	--teardown-only) MODE=teardown; shift ;;
	--plan) MODE=plan; shift ;;
	--self-test) MODE=selftest; shift ;;
	-h | --help) usage; exit 0 ;;
	*) usage >&2; die "unknown argument: $1" ;;
	esac
done

# ---------------------------------------------------------------- analysers
# Pure text functions, exercised by --self-test.

# monitor_violations CONVERTED BASELINE_LINKS LOG: print every `ip -ts -o
# monitor link address route` event that deletes anything from, or takes down,
# an interface other than CONVERTED. An interface already not UP+LOWER_UP in
# BASELINE_LINKS (`ip -o link`) is not "taken down" by saying so again, until
# the log shows it up: from then on a down event counts. A
# Deleted event that names no interface is printed too (fail closed).
monitor_violations() {
	awk -v conv="$1" '
	function ifname(line,   s) {
		if (match(line, /(^| )dev [^ \\]+/)) { s = substr(line, RSTART, RLENGTH); sub(/.*dev /, "", s); return s }
		if (match(line, /^(Deleted )?[0-9]+: +[^ :@\\]+/)) { s = substr(line, RSTART, RLENGTH); sub(/.*: +/, "", s); return s }
		return ""
	}
	function isdown(line) {
		if (line !~ /<[^>]*>/) return 0
		if (line ~ / state DOWN/) return 1
		return !(line ~ /[<,]UP[,>]/ && line ~ /[<,]LOWER_UP[,>]/)
	}
	FNR == NR { n = ifname($0); if (n != "" && isdown($0)) wasdown[n] = 1; next }
	{
		line = $0
		sub(/^\[[^]]*\] */, "", line)
		if (line == "") next
		n = ifname(line)
		if (line ~ /^Deleted /) { if (n != conv) print; next }
		if (line !~ /^[0-9]+: / || line !~ /<[^>]*>/) next
		if (!isdown(line)) { delete wasdown[n]; next }
		if (n != conv && !(n in wasdown)) print
	}' "$2" "$3"
}

# ports_of PID FILE: the local port of each connection in `ss -Htnp` output that
# process PID owns. The local address is the first field ending in :port, with
# or without the State column (ss prints it only without a state filter).
ports_of() {
	awk -v p="pid=$1," 'index($0, p) { for (i = 1; i <= NF; i++) if ($i ~ /:[0-9]+$/) { sub(/.*:/, "", $i); print $i; next } }' "$2"
}

# timer_delta RUN LOG: seconds between the revert timer's start and its
# service's start (journalctl -o short-monotonic), "" when either is missing.
timer_delta() {
	awk -v t="pveforge-dhcp-revert-$1.timer" -v s="pveforge-dhcp-revert-$1.service" '
	{ line = $0; sub(/^\[ */, "", line); at = line; sub(/\].*/, "", at) }
	index($0, "Started " t) && a == "" { a = at }
	(index($0, "Started " s) || index($0, "Starting " s)) && b == "" { b = at }
	END { if (a != "" && b != "") printf "%.3f\n", b - a }' "$2"
}

# kv KEY FILE: the value of KEY in `-o kv` output.
kv() { awk -F= -v k="$1" '$1 == k { sub(/^[^=]*=/, ""); print; exit }' "$2"; }

selftest() {
	d=$(mktemp -d) || die "mktemp failed"
	rc=0
	printf '%s\n' '1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536' \
		'4: br9: <NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 1500 state DOWN' >"$d/base"
	printf '%s\n' '[2030-01-01T00:00:01.000001] Deleted 3: br0    inet 192.0.2.5/24 scope global br0' \
		'[2030-01-01T00:00:01.000002] Deleted 192.0.2.0/24 dev br0 proto kernel scope link' \
		'[2030-01-01T00:00:01.000003] 3: br0: <BROADCAST,MULTICAST> mtu 1500 state DOWN group default' \
		'[2030-01-01T00:00:01.000004] 5: br1: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UNKNOWN' \
		'[2030-01-01T00:00:01.000005] 4: br9: <NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 1500 state DOWN' \
		'[2030-01-01T00:00:01.000006] default via 192.0.2.1 dev br0' >"$d/clean"
	out=$(monitor_violations br0 "$d/base" "$d/clean")
	[ -z "$out" ] || { echo "FAIL self-test: clean log reported: $out"; rc=1; }
	for bad in '[x] Deleted 5: br1    inet 198.51.100.1/24 scope global br1' \
		'[x] Deleted 198.51.100.0/24 dev br1 proto kernel' \
		'[x] 5: br1: <BROADCAST,MULTICAST> mtu 1500 state DOWN' \
		'[x] Deleted 5: br1: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500' \
		'[x] 6: port0@if7: <BROADCAST,UP> mtu 1500 state LOWERLAYERDOWN' \
		'[x] Deleted something with no interface'; do
		printf '%s\n' "$bad" >"$d/bad"
		out=$(monitor_violations br0 "$d/base" "$d/bad")
		[ -n "$out" ] || { echo "FAIL self-test: missed: $bad"; rc=1; }
	done
	printf '%s\n' '[  100.000000] h systemd[1]: Started pveforge-dhcp-revert-R.timer - x.' \
		'[  346.200000] h systemd[1]: Started pveforge-dhcp-revert-R.service - x.' >"$d/j"
	out=$(timer_delta R "$d/j")
	[ "$out" = 246.200 ] || { echo "FAIL self-test: timer_delta=$out"; rc=1; }
	printf 'outcome=converted\nplan=a=b\n' >"$d/kv"
	printf '%s\n' '4: br9: <BROADCAST,UP,LOWER_UP> mtu 1500 state UP' \
		'4: br9: <NO-CARRIER,BROADCAST,UP> mtu 1500 state DOWN' >"$d/updown"
	out=$(monitor_violations br0 "$d/base" "$d/updown")
	[ -n "$out" ] || { echo "FAIL self-test: a link that came up and went down was exempt"; rc=1; }
	# Real `ss -Htnp` lines: with a state filter there is no State column.
	for line in '0      0      192.0.2.1:36045 192.0.2.2:22 users:(("perl",pid=3476846,fd=3))' \
		'ESTAB 0      0      192.0.2.1:36045 192.0.2.2:22 users:(("perl",pid=3476846,fd=3))'; do
		printf '%s\n' "$line" >"$d/ss"
		out=$(ports_of 3476846 "$d/ss")
		[ "$out" = 36045 ] || { echo "FAIL self-test: ports_of=$out for: $line"; rc=1; }
		out=$(ports_of 347684 "$d/ss")
		[ -z "$out" ] || { echo "FAIL self-test: ports_of matched another pid"; rc=1; }
	done
	out=$(kv plan "$d/kv")
	[ "$out" = a=b ] || { echo "FAIL self-test: kv=$out"; rc=1; }
	rm -rf "$d"
	[ $rc = 0 ] && echo "self-test PASS"
	return $rc
}

plan() {
	cat <<EOF
Writes this script makes on the node (interface $IFACE):
 requires  $IFACE already on DHCP, so that restoring the start state leaves it there
 local     temporary secrets under --state-dir, removed only after a verified teardown
 setup     $MARK/ (0700): snapshot.tar of interfaces, interfaces.d, hosts,
           resolv.conf, dhclient exit hooks, pveforge-dhcp state and backups;
           root's shadow hash (0600); run ids
           temporary root password; API token root@pam!<run>, ACL / PVEAuditor,
           one authorized_keys line pveforge@<run> (pveforge bootstrap)
           $WFILE ($WBR, port $WPORT, 192.0.2.1/32), systemctl reload networking
           dummy link $SENT (monitor sentinels)
           static stanza for $IFACE, systemctl reload networking
 per step  transient unit $MONUNIT (ip monitor) with $RUND/monitor.*;
           two 198.51.100.x/32 sentinel addresses on $SENT, removed after
           the verb's own writes (network dhcp ensure $IFACE --yes)
           static again between steps: the run's revert.sh --force under systemd-run
 L2        loginctl terminate-session on every root login session but the observer's
 L3 L7b L7c $DROPIN + $RUND/hold.sh, daemon-reload
 L3        ss -K on the verb's own SSH connection
 L7d       $GATE (holds ifupdown2 inside the reload; the node is off the
           network until the revert is refused, about ${REVERT_AFTER}s; the hold ends at most ${GATE_CAP}s in)
Teardown (every exit path): release holds; if a networking job still exists or a
 revert unit is not one this run recorded, write nothing more and keep
 everything. Else stop the recorded units; remove drop-in and gate;
 restore the snapshot; systemctl reload networking; delete the ACL entry, then
 the token; remove the key line by its whole comment; restore root's shadow
 hash; remove $MARK and $RUND.
EOF
}

case $MODE in
plan) plan; exit 0 ;;
selftest) selftest; exit $? ;;
esac

# ---------------------------------------------------------------- inputs
[[ $ADDR =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || die "--address must be an IPv4 literal (the node's name disappears while it is static)"
[[ $FPR =~ ^SHA256:[A-Za-z0-9+/]{43}$ ]] || die "--host-key-fingerprint must be SHA256:<base64>"
[[ $IFACE =~ ^[a-z][a-z0-9]{0,14}$ ]] || die "--iface: not an interface name this script handles"
[ -n "$EVID" ] || die "--evidence is required"
if [ "$MODE" = run ]; then
	[[ $NODE =~ ^[A-Za-z0-9-]+$ ]] || die "--node is required"
	[ -x "$BIN" ] || die "--binary is not executable: $BIN"
	[ "$DISPOSABLE" = yes ] || die "refused: pass --i-know-this-node-is-disposable (the run reconfigures its network and terminates sessions)"
fi
for t in ssh ssh-keyscan ssh-keygen awk openssl ss realpath; do
	command -v "$t" >/dev/null || die "missing local tool: $t"
done
umask 077
mkdir -p "$EVID" || die "cannot create the evidence directory"
EVID=$(cd "$EVID" && pwd -P) || die "cannot enter the evidence directory"
STATE=$(realpath -m "${STATE:-${XDG_STATE_HOME:-$HOME/.local/state}/pveforge-liveproof}") || die "bad --state-dir"
REPO=$(realpath -m "$(dirname "$0")/../..") || die "cannot locate the repository"
case $STATE/ in
"$REPO"/* | "$EVID"/*) die "--state-dir holds secrets: it must be outside the repository and the evidence directory" ;;
esac
mkdir -p "$STATE" && chmod 0700 "$STATE" || die "cannot create the state directory"

# ---------------------------------------------------------------- transport
KH=$EVID/known_hosts
: >"$KH"
KEYTYPE=
ssh-keyscan -T 10 -t ecdsa,ed25519,rsa "$ADDR" 2>/dev/null >"$EVID/keyscan"
while read -r host type key; do
	got=$(printf '%s %s %s\n' "$host" "$type" "$key" | ssh-keygen -lf - -E sha256 2>/dev/null | awk '{ print $2 }')
	if [ "$got" = "$FPR" ]; then
		printf '%s %s %s\n' "$host" "$type" "$key" >"$KH"
		KEYTYPE=$type
	fi
done <"$EVID/keyscan"
[ -n "$KEYTYPE" ] || die "no host key of $ADDR has the given fingerprint"

SSHO=(-F /dev/null -o ControlMaster=no -o ControlPath=none -o StrictHostKeyChecking=yes
	-o "UserKnownHostsFile=$KH" -o GlobalKnownHostsFile=/dev/null -o "HostKeyAlgorithms=$KEYTYPE"
	-o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=5 -o ServerAliveCountMax=4)

# node ARGS... <<script : run the script on the node as root. ARGS must be free
# of spaces and shell metacharacters (every caller passes validated names).
UNREACH=$EVID/unreachable-since
rm -f "$UNREACH"
# ssh_seen RC: ssh's own failure is 255.
ssh_seen() {
	if [ "$1" = 255 ]; then
		[ -e "$UNREACH" ] || date +%s >"$UNREACH"
	else
		rm -f "$UNREACH"
	fi
	return "$1"
}
lost() { [ -e "$UNREACH" ] && [ $(($(date +%s) - $(cat "$UNREACH"))) -ge "$LOST_AFTER" ]; }
by_itself() {
	printf '%s' "On the node by itself: a revert timer armed by the last apply fires ${REVERT_AFTER}s after arming; a reload this script holds is released there at most ${HOLD_CAP}s (drop-in) or ${GATE_CAP}s (gate) after it began; nothing else of this script writes the network. When it answers, run --teardown-only with this --evidence; if it does not, use its console."
}
node() {
	ssh "${SSHO[@]}" "root@$ADDR" bash -s -- "$@"
	ssh_seen $?
}
# nodec CMD : one command, no script on stdin.
nodec() {
	ssh "${SSHO[@]}" "root@$ADDR" "$1" </dev/null
	ssh_seen $?
}

# poll SECONDS DESCRIPTION COMMAND... : bounded wait on an observed condition.
poll() {
	local secs=$1 what=$2
	shift 2
	local end
	end=$((SECONDS + secs))
	while true; do
		"$@" && return 0
		if [ "$OUTAGE_OK" = no ] && lost; then
			say "no answer from the node for ${LOST_AFTER}s while waiting for: $what"
			[ -n "${TORN:-}" ] && return 1
			abort "the node is lost. $(by_itself)"
		fi
		if [ "$SECONDS" -ge "$end" ]; then
			say "TIMEOUT after ${secs}s waiting for: $what"
			return 1
		fi
		sleep 2
	done
}

pass() { RESULT[$1]=PASS; NOTE[$1]=$2; say "PASS $1 $2"; }
fail() { RESULT[$1]=FAIL; NOTE[$1]=$2; say "FAIL $1 $2"; }
void() { RESULT[$1]=VOID; NOTE[$1]=$2; say "VOID $1 $2"; }

# ---------------------------------------------------------------- node probes
# client: "CLIENT pid start cgroup" for the interface's dhclient, else
# "NOCLIENT"; "STRAY pids" when a dhclient for it runs outside the pidfile.
client() {
	node "$IFACE" <<'EOF'
i=$1
p=$(cat "/run/dhclient.$i.pid" 2>/dev/null)
if [[ $p =~ ^[1-9][0-9]*$ ]] && [ "$(readlink "/proc/$p/exe")" = /usr/sbin/dhclient ]; then
	s=$(sed 's/.*) //' "/proc/$p/stat" | awk '{ print $20 }')
	echo "CLIENT $p $s $(sed -n 's/^0:://p' "/proc/$p/cgroup")"
else
	others=$(pgrep -f "dhclient .* $i\$" | tr '\n' ' ')
	if [ -n "$others" ]; then echo "STRAY $others"; else echo NOCLIENT; fi
fi
EOF
}
state() { nodec 'cat /var/lib/pveforge-dhcp/node.state 2>/dev/null; true'; }
execreload() { nodec 'systemctl show networking.service -p ExecReload --value'; }
stanza_method() { node "$IFACE" <<'EOF'
awk -v i="$1" '$1 == "iface" && $2 == i && $3 == "inet" { print $4 }' /etc/network/interfaces
EOF
}
# no_job: true only when the job list was READ and names no networking job.
no_job() { nodec 'j=$(systemctl list-jobs --no-legend) && ! grep -q networking.service <<<"$j"' 2>/dev/null; }
abort() {
	say "ABORT: $*"
	exit 1
}
# record_run ID: remember a verb run of ours; only its units are ever touched.
record_run() {
	[[ $1 =~ ^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}$ ]] || return 0
	grep -qsx "$1" "$EVID/runs" && return 0
	echo "$1" >>"$EVID/runs"
	nodec "echo $1 >>$MARK/runs" >/dev/null 2>&1
}
is_static() {
	[ "$(stanza_method)" = static ] && [ "$(client)" = NOCLIENT ]
}

# go_static: put the interface back to static with the run's own revert.sh.
go_static() {
	poll 180 "no networking job" no_job || return 1
	node "$MARK" <<'EOF' >>"$EVID/static.log" 2>&1
st=$(cat /var/lib/pveforge-dhcp/node.state 2>/dev/null)
case $st in
committed:* | applying:* | reverting:*)
	run=${st#*:}
	run=${run%%:*}
	grep -qx "$run" "$1/runs" || { echo "run $run is not one this script recorded"; exit 1; }
	systemd-run --wait --collect --quiet "/root/pveforge-dhcp/$run/revert.sh" --force || exit 1
	;;
esac
EOF
	poll 60 "a static $IFACE with no client" is_static
}

# ---------------------------------------------------------------- monitor (L5)
mon_log_has() { nodec "grep -q '$1' $RUND/monitor.log" 2>/dev/null; }
mon_start() {
	node "$MONUNIT" "$RUND" "$SENT" <<'EOF' >/dev/null 2>&1 || return 1
ip -o link >"$2/monitor.base"
systemctl reset-failed "$1" 2>/dev/null
systemd-run --quiet --unit="$1" /bin/sh -c "exec ip -ts -o monitor link address route >$2/monitor.log 2>$2/monitor.err"
# Repeat the sentinel until the monitor shows it: then it is listening.
for _ in $(seq 40); do
	ip addr replace 198.51.100.1/32 dev "$3" || exit 1
	grep -q 198.51.100.1/32 "$2/monitor.log" 2>/dev/null && exit 0
	sleep 0.25
done
exit 1
EOF
}
# mon_stop STEP: append the step's violations to l5.violations or a gap to l5.gaps.
mon_stop() {
	local step=$1 opened=$2
	nodec "ip addr add 198.51.100.2/32 dev $SENT" >/dev/null 2>&1
	if [ "$opened" != 0 ] || ! poll 20 "the monitor's closing sentinel" mon_log_has 198.51.100.2/32 ||
		! nodec "systemctl is-active --quiet $MONUNIT && test ! -s $RUND/monitor.err" >/dev/null 2>&1; then
		echo "$step: capture incomplete" >>"$EVID/l5.gaps"
	fi
	nodec "systemctl stop $MONUNIT" >/dev/null 2>&1
	nodec "cat $RUND/monitor.base" >"$EVID/$step.monitor.base" 2>/dev/null
	nodec "cat $RUND/monitor.log" >"$EVID/$step.monitor.log" 2>/dev/null || echo "$step: log unreadable" >>"$EVID/l5.gaps"
	nodec "ip addr del 198.51.100.1/32 dev $SENT; ip addr del 198.51.100.2/32 dev $SENT" >/dev/null 2>&1
	# The sentinels' own removal is after the capture.
	monitor_violations "$IFACE" "$EVID/$step.monitor.base" "$EVID/$step.monitor.log" | sed "s/^/$step: /" >>"$EVID/l5.violations"
	echo "$step" >>"$EVID/l5.steps"
}

# ---------------------------------------------------------------- the verb
pvf() { PVEFORGE_ROSTER_PASSPHRASE=$(cat "$SECRETS/pass") "$BIN" "$@" </dev/null; }
VPID=
verb_start() {
	local step=$1
	shift
	VSTEP=$step
	PVEFORGE_ROSTER_PASSPHRASE=$(cat "$SECRETS/pass") "$BIN" network dhcp ensure "$TARGET" "$IFACE" --yes \
		--roster "$SECRETS/roster.toml" "$@" </dev/null >"$EVID/$step.out" 2>"$EVID/$step.err" &
	VPID=$!
}
verb_gone() { ! kill -0 "$VPID" 2>/dev/null; }
VRC=
verb_wait() {
	local keep=$OUTAGE_OK
	OUTAGE_OK=yes # a local process: the node is not asked
	if ! poll 900 "the verb to exit" verb_gone; then
		kill -KILL "$VPID" 2>/dev/null
	fi
	OUTAGE_OK=$keep
	wait "$VPID"
	VRC=$?
	VPID=
	record_run "$(kv run_id "$EVID/$VSTEP.out")"
}
# convert STEP: a monitored run to completion.
convert() {
	local step=$1 opened
	mon_start
	opened=$?
	verb_start "$step"
	verb_wait
	mon_stop "$step" "$opened"
}

# ---------------------------------------------------------------- holds
hold_install() {
	node "$RUND" "$DROPDIR" "$DROPIN" "$HOLD_CAP" <<'EOF'
cat >"$1/hold.sh" <<'H' || exit 1
#!/bin/sh
up() { cut -d. -f1 /proc/uptime; }
end=$(($(up) + @CAP@))
while [ -e @RUND@/hold ] && [ "$(up)" -lt "$end" ]; do sleep 0.5; done
exec /usr/share/ifupdown2/sbin/start-networking reload
H
sed -i "s|@RUND@|$1|g; s|@CAP@|$4|g" "$1/hold.sh" || exit 1
[ -d "$2" ] || { mkdir "$2" && : >"$1/made-dropdir"; } || exit 1
printf '[Service]\nExecReload=\nExecReload=/bin/sh %s/hold.sh\n' "$1" >"$3" || exit 1
: >"$1/hold" && systemctl daemon-reload
EOF
}
hold_release() { nodec "rm -f $RUND/hold $RUND/gate $RUND/holding" >/dev/null 2>&1; }
hold_remove() {
	hold_release
	poll 180 "no networking job" no_job || abort "a networking job is still there; the drop-in is left in place"
	nodec "rm -f $DROPIN && { [ ! -e $RUND/made-dropdir ] || [ ! -d $DROPDIR ] || rmdir $DROPDIR; } && systemctl daemon-reload" >/dev/null 2>&1 ||
		abort "the drop-in could not be removed"
}
# pending BASE: a reload that started after BASE has not ended, state applying.
pending() {
	local cur
	cur=$(execreload) || return 1
	[ "$cur" != "$1" ] && [[ $cur == *'stop_time=[n/a]'* ]] && [[ $(state) == applying:* ]]
}
reload_done_ok() {
	local cur
	cur=$(execreload) || return 1
	[ "$cur" != "$1" ] && [[ $cur != *'stop_time=[n/a]'* ]] && [[ $cur == *'code=exited ; status=0'* ]]
}
run_of_state() {
	local st
	st=$(state)
	st=${st#*:}
	printf '%s\n' "${st%%:*}"
}
# reload_ended BASE: the reload that started after BASE has a stop time.
reload_ended() {
	local cur
	cur=$(execreload) || return 1
	[ "$cur" != "$1" ] && [[ $cur != *'stop_time=[n/a]'* ]]
}
timer_accuracy() { nodec "systemctl show pveforge-dhcp-revert-$1.timer -p AccuracyUSec --value" 2>/dev/null; }
revert_finished() {
	nodec "journalctl -b -u pveforge-dhcp-revert-$1.service --no-pager | grep -q 'Start' && ! systemctl is-active --quiet pveforge-dhcp-revert-$1.service && test \"\$(systemctl show pveforge-dhcp-revert-$1.service -p ActiveState --value)\" != activating" >/dev/null 2>&1
}
TIMER_BAD=
TIMER_SEEN=0
# timer_check STEP RUN: T1's evidence for one fired revert.
timer_check() {
	local d acc=$3
	[ "$acc" = 1s ] || TIMER_BAD="$TIMER_BAD $1:AccuracyUSec=${acc:-unread}"
	nodec "journalctl -b -o short-monotonic --no-pager -u pveforge-dhcp-revert-$2.timer -u pveforge-dhcp-revert-$2.service" >"$EVID/$1.revert.journal" 2>&1
	d=$(timer_delta "$2" "$EVID/$1.revert.journal")
	TIMER_SEEN=$((TIMER_SEEN + 1))
	if [ -z "$d" ] || ! awk -v d="$d" -v a="$REVERT_AFTER" -v s="$TIMER_SLACK" 'BEGIN { exit !(d >= a - 1 && d <= a + s) }'; then
		TIMER_BAD="$TIMER_BAD $1=${d:-unread}s"
	fi
	say "revert timer $1: fired ${d:-?}s after arming (asked ${REVERT_AFTER}s), accuracy ${acc:-?}"
}

# ---------------------------------------------------------------- credential
SECRETS=
TARGET=
# new_secrets: local files only, before the node is touched.
new_secrets() {
	TARGET=liveproof-$(openssl rand -hex 4) || return 1
	SECRETS=$STATE/$TARGET
	mkdir -m 0700 "$SECRETS" || return 1
	printf 'SECRETS=%s\nTARGET=%s\nADDR=%s\n' "$SECRETS" "$TARGET" "$ADDR" >"$EVID/run.env"
	openssl rand -base64 32 >"$SECRETS/pass" && openssl rand -base64 24 >"$SECRETS/rootpw"
}
mint() {
	# No password change unless the hash that teardown puts back is on disk.
	node "$MARK" <<'EOF' || return 1
set -o pipefail
umask 077
h=$(getent shadow root | cut -d: -f2) || exit 1
[[ $h == '$'* || $h == '!'* || $h == '*'* ]] || { echo "root's shadow hash was not read"; exit 1; }
printf '%s\n' "$h" >"$1/shadow" && [ "$(cat "$1/shadow")" = "$h" ]
EOF
	: >"$SECRETS/password-set" || return 1
	# The password travels on stdin only.
	{ printf 'root:'; cat "$SECRETS/rootpw"; } | ssh "${SSHO[@]}" "root@$ADDR" chpasswd || return 1
	pvf roster init "$SECRETS/roster.toml" >>"$EVID/bootstrap.log" 2>&1 || return 1
	PVEFORGE_PVE_PASSWORD=$(cat "$SECRETS/rootpw") pvf bootstrap "$TARGET" --roster "$SECRETS/roster.toml" \
		--host "$ADDR" --node "$NODE" --insecure-tls --host-key-fingerprint "$FPR" \
		--token-id "$TARGET" --grant /:PVEAuditor::1 >>"$EVID/bootstrap.log" 2>&1
}

# ---------------------------------------------------------------- preflight
preflight() {
	node "$NODE" "$IFACE" "$MARK" "$RUND" "$DROPIN" "$GATE" "$WFILE" "$WBR" "$WPORT" "$SENT" <<'EOF'
node=$1 i=$2 bad=0
no() { echo "preflight: $*"; bad=1; }
command -v pveversion >/dev/null || no "not a PVE node"
[ "$(hostname)" = "$node" ] || no "the node's hostname is not the --node given"
[ ! -e /etc/pve/corosync.conf ] || no "not standalone"
for p in "$3" "$4" "$5" "$6" "$7"; do [ ! -e "$p" ] || no "leftover from an earlier run: $p (use --teardown-only)"; done
ip link show "$8" >/dev/null 2>&1 && no "interface $8 exists"
ip link show "$9" >/dev/null 2>&1 && no "interface $9 exists"
ip link show "${10}" >/dev/null 2>&1 && no "interface ${10} exists"
grep -Eq '^root@pam!liveproof-|[:,]root@pam!liveproof-' /etc/pve/user.cfg && no "a liveproof token or ACL entry is left in user.cfg"
grep -q ' pveforge@liveproof-' /root/.ssh/authorized_keys && no "a liveproof key is left in authorized_keys"
case $(cat /var/lib/pveforge-dhcp/node.state 2>/dev/null) in applying:* | reverting:*) no "a pveforge-dhcp run is unfinished" ;; esac
[ -z "$(systemctl list-units --all 'pveforge-dhcp-revert-*' --no-legend)" ] || no "a pveforge revert unit exists"
[ -z "$(find /etc/systemd/system/networking.service.d /run/systemd/system/networking.service.d -mindepth 1 2>/dev/null)" ] || no "networking.service already has a drop-in"
systemctl is-active --quiet networking || no "networking.service is not active"
if jobs=$(systemctl list-jobs --no-legend); then
	grep -q networking <<<"$jobs" && no "networking.service has a queued job"
else
	no "the job list could not be read"
fi
[ "$(qm list 2>/dev/null | grep -c ' running ')" = 0 ] || no "a guest is running"
[ "$(pct list 2>/dev/null | grep -c ' running ')" = 0 ] || no "a container is running"
awk -v i="$i" '$1 == "iface" && $2 == i && $3 == "inet" && $4 == "dhcp" { f = 1 } END { exit !f }' /etc/network/interfaces || no "$i is not on DHCP: the run restores the start state, and that must be DHCP"
p=$(cat "/run/dhclient.$i.pid" 2>/dev/null)
[[ $p =~ ^[1-9][0-9]*$ ]] && [ "$(readlink "/proc/$p/exe")" = /usr/sbin/dhclient ] || no "no DHCP client is running for $i"
grep -Eq '^[[:space:]]*source[[:space:]]+/etc/network/interfaces\.d/\*' /etc/network/interfaces || no "interfaces does not source interfaces.d/*"
grep -Eq '^[[:space:]]*addon_scripts_support[[:space:]]*=[[:space:]]*1' /etc/network/ifupdown2/ifupdown2.conf || no "ifupdown2 does not run /etc/network scripts"
sshd -T 2>/dev/null | grep -qx 'permitrootlogin yes' || no "sshd does not allow root password login (bootstrap needs it)"
for t in ifreload systemd-run loginctl ss dhclient pgrep qm; do command -v "$t" >/dev/null || no "missing tool $t"; done
# ss -K must work: kill one throwaway loopback connection and see it go.
if command -v perl >/dev/null; then
	perl -MIO::Socket::INET -e '
		my $l = IO::Socket::INET->new(Listen => 1, LocalAddr => "127.0.0.1") or die; my $p = $l->sockport;
		my $c = IO::Socket::INET->new(PeerAddr => "127.0.0.1", PeerPort => $p) or die; my $s = $l->accept or die;
		system("ss -K dst 127.0.0.1 dport = $p >/dev/null 2>&1");
		my $n = `ss -Htn state established dst 127.0.0.1 dport = $p`; exit($n eq "" ? 0 : 1)' || no "ss -K cannot destroy a socket on this kernel"
else
	no "missing tool perl"
fi
exit $bad
EOF
}

# ---------------------------------------------------------------- setup
snapshot() {
	node "$MARK" "$RUND" "$IFACE" "$TARGET" <<'EOF'
umask 077
mkdir -m 0700 "$1" || exit 1
printf '%s\n' "$4" >"$1/owner" && printf '%s\n' "$4" >"$1/target" && printf '%s\n' "$3" >"$1/iface" || exit 1
mkdir -m 0700 "$2" || exit 1
cd / || exit 1
have=() absent=()
for p in etc/network/interfaces etc/network/interfaces.d etc/hosts etc/resolv.conf etc/dhcp/dhclient-exit-hooks.d var/lib/pveforge-dhcp root/pveforge-dhcp; do
	if [ -e "$p" ]; then have+=("$p"); else absent+=("$p"); fi
done
tar -cpf "$1/snapshot.tar" "${have[@]}" || exit 1
printf '%s\n' "${absent[@]}" >"$1/absent"
sha256sum etc/network/interfaces etc/hosts >"$1/sums"
awk -v i="$3" '$1 == "iface" && $2 == i && $3 == "inet" { print $4 }' etc/network/interfaces >"$1/method"
EOF
}
witness_up() {
	node "$WFILE" "$WBR" "$WPORT" "$SENT" <<'EOF'
j=$(systemctl list-jobs --no-legend) && ! grep -q networking.service <<<"$j" || { echo "a networking job exists"; exit 1; }
ip link add "$4" type dummy || exit 1
printf 'auto %s\niface %s inet manual\n\tlink-type dummy\n\nauto %s\niface %s inet static\n\taddress 192.0.2.1/32\n\tbridge-ports %s\n\tbridge-stp off\n\tbridge-fd 0\n' \
	"$3" "$3" "$2" "$2" "$3" >"$1"
systemctl reload networking || exit 1
ip -d link show "$3" | grep -q dummy && ip -o link show "$2" | grep -q LOWER_UP
EOF
}
make_static() {
	node "$IFACE" <<'EOF'
i=$1
[ "$(awk -v i="$i" '$1 == "iface" && $2 == i && $3 == "inet" { print $4 }' /etc/network/interfaces)" = dhcp ] || exit 0
a=$(ip -4 -o addr show dev "$i" | awk '{ print $4; exit }')
g=$(ip -4 route show default dev "$i" | awk '{ print $3; exit }')
[ -n "$a" ] && [ -n "$g" ] || { echo "no address or gateway on $i"; exit 1; }
j=$(systemctl list-jobs --no-legend) && ! grep -q networking.service <<<"$j" || { echo "a networking job exists"; exit 1; }
awk -v i="$i" -v a="$a" -v g="$g" '
	$1 == "iface" && $2 == i && $3 == "inet" && $4 == "dhcp" { print "iface " i " inet static"; print "\taddress " a; print "\tgateway " g; next }
	{ print }' /etc/network/interfaces >/etc/network/interfaces.pvflp &&
	mv /etc/network/interfaces.pvflp /etc/network/interfaces && systemctl reload networking
EOF
}

# ---------------------------------------------------------------- teardown
TORN=
teardown() {
	[ -z "$TORN" ] || return 0
	TORN=1
	say "teardown"
	local rc id
	if [ -n "$VPID" ]; then
		kill -KILL "$VPID" 2>/dev/null
		record_run "$(run_of_state)"
	fi
	[ -z "$SECRETS" ] && [ -f "$EVID/run.env" ] && SECRETS=$(kv SECRETS "$EVID/run.env")
	if ! poll 120 "the node to answer" nodec true; then
		fail TEARDOWN "the node does not answer. $(by_itself) Start state: $MARK/snapshot.tar; $(recovery_secret)"
		return 1
	fi
	# Ids the node may have missed while a connection was down.
	if [ -f "$EVID/runs" ]; then
		while read -r id; do
			nodec "grep -qx '$TARGET' $MARK/owner && { grep -qx $id $MARK/runs 2>/dev/null || echo $id >>$MARK/runs; }" >/dev/null 2>&1
		done <"$EVID/runs"
	fi
	node "$MARK" "$RUND" "$DROPIN" "$GATE" "$WBR" "$WPORT" "$MONUNIT" "$SENT" "$TARGET" <<'EOF' >"$EVID/teardown.log" 2>&1
mark=$1 rund=$2 bad=0
# Every write the script makes comes after this directory exists.
[ -d "$mark" ] || { echo "teardown: no marker: nothing of this script is on the node"; exit 3; }
if [ -z "${9:-}" ] || [ "$(cat "$mark/owner" 2>/dev/null)" != "${9:-}" ]; then
	echo "teardown: $mark belongs to another run: nothing touched"
	exit 4
fi
no() { echo "teardown: $*"; bad=1; }
# refuse: stop here, keeping the marker, the snapshot, the drop-in and the gate.
refuse() {
	echo "teardown: REFUSED: $*"
	echo "teardown: nothing was restored. On the console: look at 'systemctl list-jobs'; when no networking job is left and the cause is dealt with, run --teardown-only. The start state is in $mark/snapshot.tar."
	exit 1
}
idle() { local j; j=$(systemctl list-jobs --no-legend) && ! grep -q networking.service <<<"$j"; }
wait_idle() { for _ in $(seq 180); do idle && return 0; sleep 1; done; return 1; }
rm -f "$rund/hold" "$rund/gate" "$rund/holding" # let a job this script held run to its end
wait_idle || refuse "a networking job did not finish"
units=$(systemctl list-units --all 'pveforge-dhcp-revert-*' --plain --no-legend | awk '{ print $1 }') || refuse "the units could not be listed"
for u in $units; do
	id=${u#pveforge-dhcp-revert-}
	grep -qsx "${id%.*}" "$mark/runs" || refuse "$u is not a unit this script recorded"
done
systemctl stop "$7" 2>/dev/null
for u in $units; do
	systemctl stop "$u" || no "$u not stopped"
	systemctl reset-failed "$u" 2>/dev/null
done
systemctl reset-failed "$7" 2>/dev/null
idle || refuse "a networking job appeared"
rm -f "$3" "$4" || refuse "drop-in or gate not removed"
if [ -e "$rund/made-dropdir" ] && [ -d "${3%/*}" ]; then
	rmdir "${3%/*}" || no "the drop-in directory this run created is not empty"
fi
systemctl daemon-reload || refuse "daemon-reload failed"
# "method" is written last: a partial snapshot is never restored from.
if [ -f "$mark/method" ]; then
	cd / || exit 1
	tar -tf "$mark/snapshot.tar" >/dev/null || refuse "the snapshot is not readable"
	rm -rf etc/network/interfaces.d var/lib/pveforge-dhcp root/pveforge-dhcp
	rm -f etc/dhcp/dhclient-exit-hooks.d/pveforge-hosts
	tar -xpf "$mark/snapshot.tar" || no "snapshot not restored"
	while read -r p; do [ -n "$p" ] && rm -rf "/${p:?}"; done <"$mark/absent"
	# Under PID 1, so a dropped session cannot stop it, and a DHCP client it
	# starts lands in networking.service as at boot.
	systemctl reload networking || no "reload after restore failed"
	if ! wait_idle; then
		echo "teardown: REFUSED: the restoring reload did not finish, or the job list is unreadable"
		echo "teardown: the files are restored; nothing more was changed. On the console: look at 'systemctl list-jobs'; when no networking job is left, run --teardown-only. The marker and snapshot are kept in $mark."
		exit 1
	fi
	ip link del "$5" 2>/dev/null
	ip link del "$6" 2>/dev/null
	ip link del "$8" 2>/dev/null
	sha256sum --quiet -c "$mark/sums" || no "interfaces or hosts differ from the snapshot"
	i=$(cat "$mark/iface")
	up=no
	for _ in $(seq 60); do
		p=$(cat "/run/dhclient.$i.pid" 2>/dev/null)
		[[ $p =~ ^[1-9][0-9]*$ ]] && [ "$(readlink "/proc/$p/exe")" = /usr/sbin/dhclient ] &&
			ip -4 -o addr show dev "$i" | grep -q . && { up=yes; break; }
		sleep 1
	done
	[ $up = yes ] || no "$i is not back on DHCP with an address"
fi
if [ -f "$mark/target" ]; then
	id=$(cat "$mark/target")
	[[ $id =~ ^liveproof-[0-9a-f]{8}$ ]] || { no "bad target id in the marker"; exit 1; }
	# The ACL entry goes BEFORE the token: PVE refuses to delete the entry of a
	# token that no longer exists, and `token remove` leaves it behind.
	if grep -q "root@pam!$id:" /etc/pve/user.cfg; then
		if pveum acl delete / --tokens "root@pam!$id" --roles PVEAuditor; then
			pveum user token remove root@pam "$id" || no "token not removed"
		else
			no "ACL not deleted; the token is kept so it can still be"
		fi
	fi
	grep -q "root@pam!$id\b" /etc/pve/user.cfg && no "the token or its ACL is still in user.cfg"
	f=/root/.ssh/authorized_keys
	if grep -q " pveforge@$id\$" "$f"; then
		(umask 077 && cat "$f" >"$mark/authorized_keys.bak" &&
			awk -v c="pveforge@$id" '!(NF == 3 && $3 == c)' "$mark/authorized_keys.bak" >"$mark/authorized_keys.new" &&
			cat "$mark/authorized_keys.new" >"$f") || no "key line not removed"
	fi
	grep -q " pveforge@$id\$" "$f" && no "the key is still authorized"
fi
if [ -s "$mark/shadow" ]; then
	{ printf 'root:'; cat "$mark/shadow"; } | chpasswd -e || no "root's password hash not restored"
	[ "$(getent shadow root | cut -d: -f2)" = "$(cat "$mark/shadow")" ] || no "root's password hash differs"
fi
if [ $bad = 0 ]; then rm -rf "$mark" "$rund"; fi
exit $bad
EOF
	rc=$?
	case $rc in
	0)
		drop_secrets
		pass TEARDOWN "snapshot restored, DHCP client back, credential removed, read back"
		return 0
		;;
	3)
		# Without a marker nothing proves the password was put back.
		if [ ! -e "$SECRETS/password-set" ]; then
			drop_secrets
			pass TEARDOWN "nothing to remove"
			return 0
		fi
		;;
	4) [ -e "$SECRETS/password-set" ] || drop_secrets ;;
	esac
	cat "$EVID/teardown.log" >&2
	fail TEARDOWN "not verified (see $EVID/teardown.log); re-run with --teardown-only; $(recovery_secret)"
	return 1
}
recovery_secret() {
	if [ -z "$SECRETS" ]; then
		printf 'no run.env: the run secrets are still under %s' "$STATE"
	elif [ -e "$SECRETS/password-set" ]; then
		printf 'the temporary root password is kept in %s' "$SECRETS/rootpw"
	else
		printf 'no root password was changed'
	fi
}
drop_secrets() { [[ $SECRETS == "$STATE"/liveproof-* ]] && rm -rf "$SECRETS"; }

report() {
	local all=0 c
	for c in $CHECKS; do
		[ "${RESULT[$c]}" = PASS ] || all=1
		printf '%s %s - %s\n' "${RESULT[$c]}" "$c" "${NOTE[$c]}"
	done >"$EVID/results.txt"
	cat "$EVID/results.txt"
	return $all
}

if [ "$MODE" = teardown ]; then
	# The marker is torn down only for the run that owns it.
	[ -f "$EVID/run.env" ] || die "--teardown-only needs the --evidence directory of the run being torn down (no run.env there)"
	[ "$(kv ADDR "$EVID/run.env")" = "$ADDR" ] || die "--evidence is from a run against another address"
	TARGET=$(kv TARGET "$EVID/run.env")
	[[ $TARGET =~ ^liveproof-[0-9a-f]{8}$ ]] || die "run.env names no run"
	SECRETS=$(kv SECRETS "$EVID/run.env")
	STATE=$(dirname "$SECRETS")
	teardown
	exit $?
fi

# ---------------------------------------------------------------- the run
finish() {
	trap '' INT TERM HUP
	teardown
	if report; then exit 0; else exit 1; fi
}
"$BIN" version >"$EVID/binary.version" 2>&1 || die "the binary does not run"
nodec true || die "cannot reach root@$ADDR with your SSH key"
if ! preflight >"$EVID/preflight.log" 2>&1; then
	cat "$EVID/preflight.log" >&2
	die "refused before any write"
fi
: >"$EVID/l5.violations"
: >"$EVID/l5.gaps"
: >"$EVID/l5.steps"
: >"$EVID/static.log"
: >"$EVID/runs"
new_secrets || die "cannot create the run's secrets under $STATE"
trap finish EXIT
trap 'exit 130' INT TERM HUP

snapshot || { say "setup: snapshot failed"; exit 1; }
mint || { say "setup: the credential could not be minted (see bootstrap.log)"; exit 1; }
witness_up >"$EVID/witness.log" 2>&1 || { say "setup: the witness bridge did not come up"; exit 1; }
make_static >>"$EVID/static.log" 2>&1 || { say "setup: could not make $IFACE static"; exit 1; }
poll 60 "a static $IFACE with no client" is_static || exit 1

# ---- L1 L4 L7a: one normal conversion from static
say "L1 L4 L7a: convert"
base=$(execreload)
convert c1
o=$EVID/c1.out
if [ "$VRC" = 0 ] && [ "$(kv outcome "$o")" = converted ] && [ "$(kv fence "$o")" = committed ] &&
	[ "$(kv units_left "$o")" = 0 ] && [ "$(kv stable "$o")" = pass ]; then
	pass L7a "exit 0, converted, stable, fence committed, no revert unit left"
else
	fail L7a "exit $VRC, outcome=$(kv outcome "$o"), fence=$(kv fence "$o")"
fi
read -r tag pid start cg <<<"$(client)"
unit_cg=$(nodec 'systemctl show networking.service -p ControlGroup --value')
if [ "$tag" = CLIENT ] && [ -n "$unit_cg" ] && [ "$cg" = "$unit_cg" ]; then
	pass L1 "new client $pid in $cg, the unit's ControlGroup"
else
	fail L1 "client=$tag cgroup=${cg:-none} unit=${unit_cg:-none}"
fi
if reload_done_ok "$base" && [ "$(kv reload_status "$o")" = 0 ]; then
	pass L4 "reload_status 0; the last ExecReload record is newer than before the run and ended 0"
else
	fail L4 "reload_status=$(kv reload_status "$o") record=$(execreload)"
fi

# ---- L6: the second run writes nothing
say "L6: idempotence"
facts() {
	node "$IFACE" <<'EOF'
for f in /etc/network/interfaces /etc/hosts /var/lib/pveforge-dhcp/node.state /etc/dhcp/dhclient-exit-hooks.d/pveforge-hosts; do
	sha256sum "$f"
	stat -c '%y %n' "$f"
done
ls /root/pveforge-dhcp
systemctl show networking.service -p ExecReload --value
cat "/run/dhclient.$1.pid"
EOF
}
facts >"$EVID/l6.before" 2>&1
verb_start l6
verb_wait
facts >"$EVID/l6.after" 2>&1
if [ "$VRC" = 0 ] && [ "$(kv outcome "$EVID/l6.out")" = unchanged ] && cmp -s "$EVID/l6.before" "$EVID/l6.after"; then
	pass L6 "exit 0 unchanged; interfaces, hosts, state and hook (hash, mtime), backup names, ExecReload record and client pid unchanged"
else
	fail L6 "exit $VRC outcome=$(kv outcome "$EVID/l6.out"); compare l6.before and l6.after"
fi

# ---- L2: terminate every other root login session, with an open control
say "L2: loginctl terminate-session"
before=$(client)
if [[ $before != CLIENT* ]]; then
	void L2 "there is no DHCP client to watch ($before)"
else
	ssh "${SSHO[@]}" "root@$ADDR" 'echo CONTROL $$ $(sed -n "s#.*/session-\([0-9a-z]*\)\.scope.*#\1#p" /proc/self/cgroup); exec sleep 600' </dev/null >"$EVID/l2.control" 2>&1 &
	holder=$!
	control_up() { grep -q '^CONTROL [0-9]' "$EVID/l2.control"; }
	if poll 30 "the control session" control_up; then
		read -r _ cpid csid <"$EVID/l2.control"
		[[ $cpid =~ ^[0-9]+$ ]] || cpid=0
		node "$cpid" <<'EOF' >"$EVID/l2.terminate" 2>&1
kill -0 "$1" || { echo "the control was gone before any terminate"; exit 1; }
own=$(sed -n 's#.*/session-\([0-9a-z]*\)\.scope.*#\1#p' /proc/self/cgroup)
[ -n "$own" ] || { echo "own session unknown"; exit 1; }
for s in $(loginctl list-sessions --no-legend | awk '{ print $1 }'); do
	[ "$s" = "$own" ] && continue
	[ "$(loginctl show-session "$s" -p Class --value)" = user ] || continue
	[ "$(loginctl show-session "$s" -p Name --value)" = root ] || continue
	loginctl terminate-session "$s" && echo "terminated $s"
done
EOF
		control_gone() { nodec "! kill -0 $cpid 2>/dev/null" >/dev/null 2>&1; }
		if [ -z "${csid:-}" ] || ! grep -qx "terminated $csid" "$EVID/l2.terminate"; then
			void L2 "the control's own session (${csid:-unknown}) was not shown terminated"
		elif ! poll 30 "the control process to die" control_gone; then
			void L2 "the control survived terminate-session, so the check shows nothing"
		elif [ "$(client)" = "$before" ]; then
			pass L2 "the control's session $csid was terminated and it died; client kept pid and start time"
		else
			fail L2 "control died; client before='$before' after='$(client)'"
		fi
	else
		void L2 "the control session did not open"
	fi
	kill "$holder" 2>/dev/null
	wait "$holder" 2>/dev/null
fi

# ---- L3: the verb's own connection is destroyed while the reload is pending
say "L3: session drop while the reload is pending"
L3_step() {
	go_static || { void L3 "could not return to static"; return; }
	hold_install || { void L3 "the hold drop-in was not installed"; return; }
	local base opened peer ports port
	base=$(execreload)
	mon_start
	opened=$?
	verb_start l3
	if ! poll 90 "the reload to be pending" pending "$base"; then
		hold_release
		verb_wait
		mon_stop l3 "$opened"
		void L3 "the reload was never seen pending (verb exit $VRC)"
		return
	fi
	record_run "$(run_of_state)"
	: >"$EVID/l3.kill"
	# The verb redials and idles between reads: wait until it holds a connection.
	verb_connected() {
		ss -Htnp state established dst "$ADDR" dport = :22 >"$EVID/l3.local" 2>/dev/null
		[ -n "$(ports_of "$VPID" "$EVID/l3.local")" ]
	}
	if poll 30 "a connection owned by the verb" verb_connected; then
		for port in $(ports_of "$VPID" "$EVID/l3.local"); do
			[[ $port =~ ^[0-9]+$ ]] || continue
			node "$port" <<'EOF' >>"$EVID/l3.kill" 2>&1
seen() { ss -Htn state established "( sport = :22 and dport = :$1 )"; }
[ -n "$(seen "$1")" ] || exit 0
echo "before $1"
ss -K state established "( sport = :22 and dport = :$1 )" >/dev/null
[ -n "$(seen "$1")" ] || echo "killed $1"
EOF
		done
	fi
	peer=$(grep -c '^before ' "$EVID/l3.kill")
	ports=$(grep -c '^killed ' "$EVID/l3.kill")
	hold_release
	verb_wait
	mon_stop l3 "$opened"
	if [ "$peer" = 0 ]; then
		void L3 "no connection of the verb process was found on the node (address translation would hide it)"
	elif [ "$ports" != "$peer" ]; then
		void L3 "$peer connection(s) found, $ports shown destroyed"
	elif [ "$VRC" = 0 ] && reload_done_ok "$base" && [ "$(kv outcome "$EVID/l3.out")" = converted ]; then
		pass L3 "$ports connection(s) owned by the verb process destroyed while pending; reload completed; verb exit 0, converted"
	else
		fail L3 "connection destroyed; verb exit $VRC outcome=$(kv outcome "$EVID/l3.out")"
	fi
}
L3_step
hold_remove

# ---- L7b: CLI killed mid-apply; the dead-man restores
say "L7b: SIGKILL the CLI while the reload is pending"
L7b_step() {
	go_static || { void L7b "could not return to static"; return; }
	hold_install || { void L7b "the hold drop-in was not installed"; return; }
	local base run opened acc
	base=$(execreload)
	mon_start
	opened=$?
	verb_start l7b --revert-after "${REVERT_AFTER}s"
	if ! poll 90 "the reload to be pending" pending "$base"; then
		hold_release
		verb_wait
		mon_stop l7b "$opened"
		void L7b "the reload was never seen pending (verb exit $VRC)"
		return
	fi
	run=$(run_of_state)
	record_run "$run"
	acc=$(timer_accuracy "$run")
	kill -KILL "$VPID"
	verb_wait
	hold_release
	if ! poll 120 "the released reload to complete" reload_done_ok "$base" || ! poll 60 "no networking job" no_job; then
		mon_stop l7b "$opened"
		fail L7b "the released reload did not complete"
		return
	fi
	mon_stop l7b "$opened"
	if ! poll $((REVERT_AFTER + 180)) "the dead-man revert to finish" revert_finished "$run"; then
		fail L7b "the dead-man revert did not run to an end"
		return
	fi
	timer_check l7b "$run" "$acc"
	if [[ $(state) == reverted:$run:* ]] && is_static &&
		nodec "test ! -e /etc/dhcp/dhclient-exit-hooks.d/pveforge-hosts && cmp -s /etc/network/interfaces /root/pveforge-dhcp/$run/interfaces && cmp -s /etc/hosts /root/pveforge-dhcp/$run/hosts"; then
		convert l7b-again
		if [ "$VRC" = 0 ]; then
			pass L7b "CLI killed (pending); timer restored the files, removed hook and client; converted again"
		else
			fail L7b "restored, but the next ensure exited $VRC"
		fi
	else
		fail L7b "state=$(state) client=$(client) after the dead-man"
	fi
}
L7b_step
hold_remove

# ---- L7c: reload job running, ifupdown2 not yet started
# past_deadline ID: the verb must give up with exit 3 and the timer armed, the
# revert must fire while the reload is unfinished, and after the reload ends the
# node must still be static with no client.
past_deadline() {
	local id=$1 base run opened st c acc
	base=$(execreload)
	mon_start
	opened=$?
	verb_start "$id" --revert-after "${REVERT_AFTER}s"
	if ! poll 90 "the reload to be pending" pending "$base"; then
		hold_release
		verb_wait
		mon_stop "$id" "$opened"
		void "$id" "the reload was never seen pending (verb exit $VRC)"
		return
	fi
	run=$(run_of_state)
	record_run "$run"
	verb_wait
	acc=$(timer_accuracy "$run")
	if [ "$VRC" != 3 ] || ! nodec "systemctl is-active --quiet pveforge-dhcp-revert-$run.timer"; then
		hold_release
		mon_stop "$id" "$opened"
		fail "$id" "expected exit 3 with the timer armed, got exit $VRC"
		return
	fi
	if ! poll $((REVERT_AFTER + 180)) "the dead-man revert to finish" revert_finished "$run"; then
		hold_release
		mon_stop "$id" "$opened"
		fail "$id" "the dead-man revert did not run to an end"
		return
	fi
	if ! pending_job; then
		hold_release
		mon_stop "$id" "$opened"
		void "$id" "the reload was no longer pending when the revert ran"
		return
	fi
	timer_check "$id" "$run" "$acc"
	hold_release
	if ! poll 180 "the delayed reload to end" reload_ended "$base" || ! poll 60 "no networking job" no_job; then
		mon_stop "$id" "$opened"
		fail "$id" "the delayed reload never completed, so the end state is not known"
		return
	fi
	mon_stop "$id" "$opened"
	st=$(state)
	c=$(client)
	if [[ $st == reverted:$run:* ]] && [ "$(stanza_method)" = static ] && [ "$c" = NOCLIENT ] && no_job; then
		pass "$id" "exit 3, revert fired while pending, node still static with no client"
	else
		fail "$id" "after the delayed reload: state=$st stanza=$(stanza_method) client=$c"
	fi
}
pending_job() { nodec 'systemctl list-jobs --no-legend | grep -q networking.service' 2>/dev/null; }

say "L7c: revert fires before the pending reload has started ifupdown2"
if go_static && hold_install; then
	past_deadline L7c
else
	void L7c "could not set up"
fi
hold_remove

# ---- L7d: the revert fires while ifupdown2 is inside the reload. The gate holds
# it where the interface has no address, so the node is off the network until it
# releases itself: nothing here may need the node in between.
say "L7d: revert fires while ifupdown2 is inside the reload"
gate_install() {
	node "$GATE" "$RUND" "$IFACE" "$GATE_CAP" <<'EOF'
rm -f "$2/gate-reached" "$2/gate-released" "$2/accuracy"
cat >"$1" <<'G' || exit 1
#!/bin/sh
# Holds once, for the converting reload only. Released when the revert unit's
# journal shows its ifreload was refused (the unit merely having started proves
# nothing: revert.sh first waits for node.lock), when the script says so, or at
# the cap.
[ "$IFACE" = @IFACE@ ] && [ "$METHOD" = dhcp ] && [ -e @RUND@/gate ] || exit 0
rm -f @RUND@/gate
: >@RUND@/holding
: >@RUND@/gate-reached
st=$(cat /var/lib/pveforge-dhcp/node.state)
run=${st#*:}
run=${run%%:*}
timeout 5 systemctl show "pveforge-dhcp-revert-$run.timer" -p AccuracyUSec --value >@RUND@/accuracy
up() { cut -d. -f1 /proc/uptime; }
end=$(($(up) + @CAP@))
why=cap
while [ "$(up)" -lt "$end" ]; do
	[ -e @RUND@/holding ] || { why=script; break; }
	if timeout 5 journalctl -q -b -o cat -u "pveforge-dhcp-revert-$run.service" 2>/dev/null | grep -qE 'Another instance of this program is already running|pveforge revert: ifreload -a failed'; then
		why=revert-refused
		break
	fi
	sleep 1
done
rm -f @RUND@/holding
echo "$why" >@RUND@/gate-released
exit 0
G
sed -i "s|@RUND@|$2|g; s|@IFACE@|$3|g; s|@CAP@|$4|g" "$1" &&
	chmod 0755 "$1" && : >"$2/gate"
EOF
}
gate_released() { nodec "test -s $RUND/gate-released" 2>/dev/null; }
L7d_step() {
	go_static || { void L7d "could not return to static"; return; }
	gate_install || { void L7d "the gate was not installed"; return; }
	local base run opened why back st c
	base=$(execreload)
	mon_start
	opened=$?
	say "the node now leaves the network; its hold ends within ${GATE_CAP}s of the reload reaching the gate"
	OUTAGE_OK=yes
	verb_start L7d --revert-after "${REVERT_AFTER}s"
	verb_wait
	poll $((GATE_CAP + 180)) "the node to answer again" nodec true
	back=$?
	OUTAGE_OK=no
	[ "$back" = 0 ] || abort "the node did not come back after L7d. $(by_itself)"
	run=$(kv run_id "$EVID/L7d.out")
	[ -n "$run" ] || run=$(run_of_state)
	record_run "$run"
	if ! nodec "test -e $RUND/gate-reached"; then
		hold_release
		mon_stop L7d "$opened"
		void L7d "the reload never reached the gate inside ifupdown2 (verb exit $VRC)"
		return
	fi
	if ! poll 60 "the gate to have released" gate_released; then
		mon_stop L7d "$opened"
		fail L7d "the node answers but the gate has not released"
		return
	fi
	why=$(nodec "cat $RUND/gate-released")
	if ! poll $((REVERT_AFTER + 180)) "the dead-man revert to finish" revert_finished "$run" ||
		! poll 180 "the held reload to end" reload_ended "$base" || ! poll 60 "no networking job" no_job; then
		mon_stop L7d "$opened"
		fail L7d "after release ($why) the revert or the reload did not finish"
		return
	fi
	timer_check L7d "$run" "$(nodec "cat $RUND/accuracy")"
	mon_stop L7d "$opened"
	st=$(state)
	c=$(client)
	if [ "$why" != revert-refused ]; then
		fail L7d "the gate was released by '$why', not by a refused ifreload of the revert: the overlap was not shown"
	elif [ "$VRC" != 3 ]; then
		fail L7d "expected verb exit 3, got $VRC"
	elif [[ $st == reverted:$run:* ]] && [ "$(stanza_method)" = static ] && [ "$c" = NOCLIENT ] && no_job; then
		pass L7d "revert ran against the in-flight reload; after release the node is static with no client, state reverted"
	else
		fail L7d "after release: state=$st stanza=$(stanza_method) client=$c"
	fi
}
L7d_step
hold_release
poll 180 "no networking job" no_job || abort "a networking job is still there; the gate is left in place"
nodec "rm -f $GATE" >/dev/null 2>&1

# ---- aggregate checks
if [ -s "$EVID/l5.violations" ]; then
	fail L5 "$(grep -c . "$EVID/l5.violations") event(s) on other interfaces: see l5.violations"
elif [ -s "$EVID/l5.gaps" ] || [ "$(grep -c . "$EVID/l5.steps")" -lt 6 ]; then
	void L5 "a converting step was not monitored end to end: see l5.gaps and l5.steps"
else
	pass L5 "no Deleted or down event outside $IFACE over every converting step, witness bridge present"
fi
if [ -n "$TIMER_BAD" ]; then
	fail T1 "outside ${REVERT_AFTER}s +${TIMER_SLACK}s:$TIMER_BAD"
elif [ "$TIMER_SEEN" -lt 3 ]; then
	void T1 "only $TIMER_SEEN of 3 reverts were timed"
else
	pass T1 "$TIMER_SEEN reverts each fired within ${TIMER_SLACK}s of the deadline"
fi
exit 0 # the EXIT trap tears down, reports and sets the status
