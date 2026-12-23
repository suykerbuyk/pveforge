package idempotent

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/suykerbuyk/pveforge/internal/netunit"
	"github.com/suykerbuyk/pveforge/internal/sshexec"
)

// The node-side scripts of `network dhcp ensure`, rendered here and sent as
// `sh -c '<script>'` commands, so a test can render the very same text against
// a temporary tree and run it with the real /bin/sh and flock. Each script's
// first line is a "# pveforge:<kind>" tag: the one thing a fake node routes on.

func q(s string) string { return sshexec.ShellQuote(s) }

// Sha256Hex is a content's sha256, as sha256sum prints it.
func Sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// NodeCommand wraps a script as the one command the session runs.
func NodeCommand(script string) string { return "sh -c " + q(script) }

// The tags a fake node routes on.
const (
	TagFacts   = "# pveforge:facts"
	TagPrep    = "# pveforge:prep"
	TagArm     = "# pveforge:arm"
	TagReserve = "# pveforge:reserve"
	TagRelease = "# pveforge:release"
	TagReload  = "# pveforge:reload"
	TagCommit  = "# pveforge:commit"
	TagRevert  = "# pveforge:revert-now"
	TagPrune   = "# pveforge:prune"
	TagRingDNS = "# pveforge:ring-names"
)

// RevertUnit is the run's transient unit name (timer and service share it).
func RevertUnit(run string) string { return "pveforge-dhcp-revert-" + run }

// FactsScript is the ONE read command the verb's reads go through. Every
// probe is a section "@@begin name ... @@end name rc=N": stderr merged into the
// body and the exit status recorded beside it, never discarded.
//
// The client's facts (pidstart0, exe, cmdline, cgroup, pidstart1) are read for
// ONE pid, validated once (the pidfile's content, a plain positive integer,
// before any path is built from it: an empty pid would make /proc//cgroup the
// kernel's own object). Its start time (field 22 of /proc/<pid>/stat) is read
// BEFORE and AFTER the others, so a facts set whose pid was replaced between
// the probes is detectable (ClientUnit).
func FactsScript(p DHCPPaths, iface string) string {
	return fmt.Sprintf(`%s
%s
s interfaces cat "$INTERFACES"
s hostname hostname
s hostname_f hostname -f
s hosts cat "$HOSTS"
s getent sh -c 'getent hosts "$(hostname -f)"'
s addr ip -4 -o addr show dev "$I"
s link ip -o link show dev "$I"
%s
s lease cat "$LEASEF"
s now date +%%s
s dhclientconf grep -n '^[[:space:]]*send[[:space:]]\{1,\}host-name' "$CONF"
s iscclient dpkg-query -W -f='${Status}' isc-dhcp-client
s hook cat "$HOOK"
s hookstat stat -c '%%a %%U:%%G' "$HOOK"
s hooksyn sh -n "$HOOK"
s state cat "$STATE"
s dirs stat -c '%%a %%U %%F %%n' "$STATEDIR" "$BACKUPROOT"
s backups sh -c 'for d in "$1"/*/; do [ -d "$d" ] || continue; n=${d%%/}; n=${n##*/}; printf "DIR %%s\n" "$n"; if [ -f "$d/manifest" ]; then sed "s/^/M /" "$d/manifest"; else echo NOMANIFEST; fi; done' sh "$BACKUPROOT"
s units systemctl list-units --all 'pveforge-dhcp-revert-*' --plain --no-legend
s svc systemctl is-active pve-cluster pveproxy pvedaemon pvestatd
s pvesh timeout 10 pvesh get /version
s https curl -sk -m 8 -o /dev/null -w '%%{http_code}' https://localhost:8006/
s corosync cat "$COROSYNC"
s corosync_sha sha256sum "$COROSYNC"
s tools sh -c 'for t in systemd-run flock ifreload systemctl sha256sum timeout; do command -v "$t" || echo "MISSING $t"; done'
s ssh sh -c 'echo "$SSH_CONNECTION"'
%s`, TagFacts, factsPrelude(p, iface), factsClientSteps(), factsNetSteps())
}

// factsPrelude is the facts script's variables and its one probe function.
func factsPrelude(p DHCPPaths, iface string) string {
	return fmt.Sprintf(`I=%s; HOOK=%s; STATE=%s; STATEDIR=%s; BACKUPROOT=%s; INTERFACES=%s; HOSTS=%s
CONF=%s; COROSYNC=%s; PIDF=%s/dhclient.$I.pid; LEASEF=%s/dhclient.$I.leases
PROC=%s; NETDEF=%s
STARTT='v=$(cat "$1/$2/stat") || exit 1; v=${v##*) }; set -- $v; shift 19 || exit 1; echo "$1"'
NOCLIENT='echo "no client: the pidfile is absent or not a pid"; exit 1'
s() { n=$1; shift; printf '@@begin %%s\n' "$n"; "$@" 2>&1; rc=$?; printf '\n@@end %%s rc=%%d\n' "$n" "$rc"; }`,
		q(iface), q(p.HookFile()), q(p.State()), q(p.StateDir), q(p.BackupRoot), q(p.Interfaces), q(p.Hosts),
		q(p.DhclientConf), q(p.Corosync), q(p.PidDir), q(p.LeaseDir), q(p.Proc), q(p.NetDefaults))
}

// factsClientSteps are the client's probes: the pidfile, then (for the ONE
// validated pid) its start time, exe, argv, cgroup and its start time again.
func factsClientSteps() string {
	return `s pidfile cat "$PIDF"
pid=$(cat "$PIDF" 2>/dev/null)
case $pid in ""|*[!0-9]*|0*) pid= ;; esac
if [ -n "$pid" ]; then
s pidstart0 sh -c "$STARTT" sh "$PROC" "$pid"
s exe readlink "$PROC/$pid/exe"
s cmdline sh -c 'tr "\0" "\n" < "$1/$2/cmdline"' sh "$PROC" "$pid"
s cgroup cat "$PROC/$pid/cgroup"
s pidstart1 sh -c "$STARTT" sh "$PROC" "$pid"
else
s pidstart0 sh -c "$NOCLIENT"
s exe sh -c "$NOCLIENT"
s cmdline sh -c "$NOCLIENT"
s cgroup sh -c "$NOCLIENT"
s pidstart1 sh -c "$NOCLIENT"
fi`
}

// factsNetSteps are the probes of the unit the reload goes through.
func factsNetSteps() string {
	return `s netunit ` + netunit.ShowCommand() + `
s netjobs ` + netunit.JobsCommand() + `
s selfcgroup cat "$PROC/self/cgroup"
s netdefaults cat "$NETDEF"
s bootid cat "$PROC/sys/kernel/random/boot_id"
s netpkg dpkg-query -W -f='${Version}' ifupdown2
s startnet sha256sum ` + q(netunit.StartNetworking) + `
`
}

// hostsPattern is the sed address that selects the node's own-name lines: a
// line carrying the FQDN or the short name as a whole word. Names are
// validated (ValidDHCPName), so they hold only [a-z0-9.-].
func hostsPattern(fqdn, short string) string {
	esc := func(s string) string { return strings.ReplaceAll(s, ".", `\.`) }
	return `/[[:space:]]\(` + esc(fqdn) + `\|` + esc(short) + `\)\([[:space:]]\|$\)/d`
}

// RenderHook is the pveforge-managed dhclient exit hook (spec-r2 §3.2, with
// the operator's one-interface ruling). It rewrites /etc/hosts' own-name line
// only inside the lock and only when the state file says, for THIS run and THIS
// interface, applying or committed: it decides by that state and never by
// whether any file exists. The names must have passed ValidDHCPName.
func RenderHook(p DHCPPaths, run, iface, fqdn, short string) string {
	return fmt.Sprintf(`%s
pvf_run=%s
pvf_iface=%s
case "$reason" in BOUND|RENEW|REBIND|REBOOT)
  [ "$interface" = "$pvf_iface" ] || return 0
  [ -n "$new_ip_address" ] || return 0
  ( flock -w 10 9 || { logger -p daemon.warning "pveforge-hosts: lock timeout, hosts not rewritten"; exit 0; }
    case "$(cat %s)" in
      "applying:$pvf_run:$pvf_iface"|"committed:$pvf_run:$pvf_iface") ;;
      *) exit 0 ;;
    esac
    sed -i '%s' %s &&
    printf '%%s %s %s\n' "$new_ip_address" >> %s ) 9>>%s
  ;;
esac
`, HookHeader, run, iface, q(p.State()), hostsPattern(fqdn, short), q(p.Hosts), fqdn, short, q(p.Hosts), q(p.Lock()))
}

// HookRun reads the run id out of a hook's text, "" when there is none.
func HookRun(hook string) string {
	for _, l := range strings.Split(hook, "\n") {
		if v, ok := strings.CutPrefix(l, "pvf_run="); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// HookIface reads the interface out of a hook's text.
func HookIface(hook string) string {
	for _, l := range strings.Split(hook, "\n") {
		if v, ok := strings.CutPrefix(l, "pvf_iface="); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// setStateShell is the shell fragment that writes the state file atomically.
func setStateShell(p DHCPPaths) string {
	return fmt.Sprintf(`setstate() { printf '%%s\n' "$1" > %s.tmp && mv -f %s.tmp %s; }`, q(p.State()), q(p.State()), q(p.State()))
}

// RenderRevert is the run's revert.sh: the dead-man timer runs it, and so does
// `revert.sh --force` by hand and the command itself when a check fails. The
// whole body runs under the node-wide lock. Step by step:
//
//  1. a state that is not exactly applying:<run>:<iface> or
//     reverting:<run>:<iface> -> exit 0, nothing done (committed: the command
//     already committed; anything else: a stale unit of a past run, which must
//     not touch a later one). reverting is this run's own revert cut off before
//     it finished (the verb runs this script over SSH under a 30s bound), so the
//     timer resumes it. --force also acts on committed.
//  2. state := reverting (the first change: from here no hook of any run can
//     write /etc/hosts);
//  3. remove the hook; 4. restore hosts, then interfaces; 5. ifreload -a,
//     retried while it fails; 6. state := reverted.
//
// The retry is there because ifupdown2 refuses a second instance ("Another
// instance of this program is already running", exit 1): a revert that fired
// while the apply's own reload held it failed once and the held reload then
// applied DHCP over the restored file (measured live, PVE 9.3.1). With the
// retry the same case leaves the node static (live, hack/liveproof L7d). The lock stays held across the retries, so no
// commit and no new run can start in between; nothing is killed or stopped.
func RenderRevert(p DHCPPaths, run, iface string) string {
	return renderRevert(p, run, iface, revertReloadTries, revertReloadWaitSecs)
}

// revertReloadTries ifreload attempts, revertReloadWaitSecs apart: about an hour.
const (
	revertReloadTries    = 720
	revertReloadWaitSecs = 5
)

// renderRevert is RenderRevert with the retry bound as arguments, for tests.
func renderRevert(p DHCPPaths, run, iface string, tries, waitSecs int) string {
	live := fmt.Sprintf("applying:%s:%s", run, iface)
	com := fmt.Sprintf("committed:%s:%s", run, iface)
	b := p.RunDir(run)
	return fmt.Sprintf(`#!/bin/sh
# pveforge-managed revert v1 run=%s iface=%s
FORCE=0; [ "$1" = "--force" ] && FORCE=1
exec 9>>%s
flock 9 || exit 1
cur=$(cat %s)
%s
if [ "$FORCE" = 1 ]; then
  case "$cur" in %s|%s|%s) ;; *) echo "pveforge revert: state is '$cur': nothing to revert" >&2; exit 0 ;; esac
else
  case "$cur" in %s|%s) ;; *) exit 0 ;; esac
fi
setstate %s || exit 1
rm -f %s || exit 1
cp -p %s %s.pveforge-tmp && mv -f %s.pveforge-tmp %s || exit 1
cp -p %s %s.pveforge-tmp && mv -f %s.pveforge-tmp %s || exit 1
n=0
until ifreload -a; do
  n=$((n+1))
  [ "$n" -lt %d ] || { echo "pveforge revert: ifreload -a still fails after $n attempts: giving up, state left reverting" >&2; exit 1; }
  [ "$n" != 1 ] || echo "pveforge revert: ifreload -a failed: retrying every %ds, up to %d attempts" >&2
  sleep %d 9>&- || exit 1
done
setstate %s || exit 1
`, run, iface, q(p.Lock()), q(p.State()), setStateShell(p), q(live), q(com), q("reverting:"+run+":"+iface), q(live), q("reverting:"+run+":"+iface),
		q("reverting:"+run+":"+iface), q(p.HookFile()),
		q(b+"/hosts"), q(p.Hosts), q(p.Hosts), q(p.Hosts),
		q(b+"/interfaces"), q(p.Interfaces), q(p.Interfaces), q(p.Interfaces),
		tries, waitSecs, tries, waitSecs, q("reverted:"+run+":"+iface))
}

// RenderCommit is the commit: one command under the node-wide lock. Exit 0:
// state is now committed:<run>:<iface>, the revert units are stopped, and the
// output carries the fence facts ("state=..." and the units that remain).
// Exit 10: the state was not applying (the revert won); the output says what
// it was. Exit 11: the lock was not obtained in time.
func RenderCommit(p DHCPPaths, run, iface string, waitSecs int) string {
	live := fmt.Sprintf("applying:%s:%s", run, iface)
	unit := RevertUnit(run)
	return fmt.Sprintf(`%s
exec 9>>%s
flock -w %d 9 || { echo "pveforge commit: the lock was not obtained" >&2; exit 11; }
cur=$(cat %s)
if [ "$cur" != %s ]; then echo "state=$cur"; exit 10; fi
%s
setstate %s || exit 12
systemctl stop %s.timer %s.service
systemctl reset-failed %s.timer %s.service
echo "state=$(cat %s)"
echo "units:"
systemctl list-units --all 'pveforge-dhcp-revert-*' --plain --no-legend
exit 0
`, TagCommit, q(p.Lock()), waitSecs, q(p.State()), q(live), setStateShell(p), q("committed:"+run+":"+iface),
		unit, unit, unit, unit, q(p.State()))
}

// RenderPrep creates the private directories, the run's backup directory, and
// the byte copies of interfaces and hosts. It refuses an existing run
// directory (mkdir without -p) and prints the copies' sha256.
func RenderPrep(p DHCPPaths, run string) string {
	b := p.RunDir(run)
	return fmt.Sprintf(`%s
set -e
umask 077
install -d -m 0700 %s %s
mkdir -m 0700 %s
cp -p %s %s/interfaces
cp -p %s %s/hosts
: >> %s
chmod 0600 %s
sha256sum %s/interfaces %s/hosts
`, TagPrep, q(p.StateDir), q(p.BackupRoot), q(b), q(p.Interfaces), q(b), q(p.Hosts), q(b), q(p.Lock()), q(p.Lock()), q(b), q(b))
}

// RenderArm arms the dead-man timer: it runs the run's revert.sh once,
// revertAfterSecs from now, as the transient unit RevertUnit(run). AccuracySec=1s
// because systemd's default (1min) lets a timer fire up to a minute after the
// reported revert_deadline (measured live: 23s late). With it the timer fired
// 245.0-245.7s after arming a 245s revert (live, hack/liveproof T1).
func RenderArm(p DHCPPaths, run string, revertAfterSecs int) string {
	return fmt.Sprintf("%s\nsystemd-run --on-active=%ds --timer-property=AccuracySec=1s --unit=%s %s\n", TagArm, revertAfterSecs, RevertUnit(run), q(p.RevertScript(run)))
}

// RenderReserve is the FIRST node-side write of a run: an atomic
// check-and-reserve of the node-wide state under node.lock. It re-reads
// node.state and accepts only an absent or empty state, a state of exactly the
// shape reverted:<run-id>:<iface> (the same validators as ParseDHCPState), or
// exactly the state `expect` that Preflight already judged acceptable (so a
// state another process wrote after the preflight read is refused); it then
// creates the backup root and writes applying:<run>:<iface>. The backup root
// is created only AFTER the locked check accepts: a refusal never touches it.
// The state directory (which holds node.lock) must exist before flock, so when
// this invocation had to create it (or the lock file) it says so on a refusal
// with a "created=<dir|lock|dir,lock>" line naming exactly what THIS invocation
// created (mkdir without -p and a noclobber create are atomic, so only the
// creator sees success; an existing directory is verified root-owned 0700); it is
// never removed (another run may hold its lock). Exit 0: reserved. Exit 20: refused, the current state printed as
// "state=<cur>". Exit 11: the lock was not obtained. On 11 and 20 nothing of
// ours was written except what the created= line reports. The phase is `applying`, not a new
// `reserved` one: the hook, revert.sh, e6 and the commit already treat
// applying as the one live pre-commit phase, and a reservation that is not
// yet followed by an armed revert is exactly the crashed-apply leftover the
// verb already reports.
func RenderReserve(p DHCPPaths, run, iface, expect string) string {
	revertedRE := "^reverted:" + strings.TrimSuffix(strings.TrimPrefix(runIDRe.String(), "^"), "$") + ":" + strings.TrimSuffix(strings.TrimPrefix(ifaceRe.String(), "^"), "$") + "$"
	return fmt.Sprintf(`%s
umask 077
made=
if mkdir -m 0700 %s 2>/dev/null; then made=dir; fi
st=$(stat -c '%%a %%U' %s) && [ "$st" = "700 $(id -un)" ] || { echo "pveforge reserve: %s is not a private 0700 directory owned by the user running this (root on a node)" >&2; exit 12; }
if ( set -C; : > %s ) 2>/dev/null; then made="${made:+$made,}lock"; fi
exec 9>>%s
flock -w 10 9 || { echo "created=$made"; echo "pveforge reserve: the lock was not obtained" >&2; exit 11; }
cur=
[ -f %s ] && cur=$(cat %s)
ok=0
[ -z "$cur" ] && ok=1
[ "$cur" = %s ] && ok=1
printf '%%s\n' "$cur" | grep -Eq %s && ok=1
if [ "$ok" = 0 ]; then echo "state=$cur"; echo "created=$made"; exit 20; fi
install -d -m 0700 %s || exit 12
%s
setstate %s || exit 12
echo "state=$(cat %s)"
`, TagReserve, q(p.StateDir), q(p.StateDir), q(p.StateDir), q(p.Lock()), q(p.Lock()), q(p.State()), q(p.State()), q(expect), q(revertedRE),
		q(p.BackupRoot), setStateShell(p), q("applying:"+run+":"+iface), q(p.State()))
}

// RenderRelease gives a reservation back after a failure BEFORE the revert was
// armed: under the lock, applying:<run>:<iface> becomes reverted:<run>:<iface>;
// any other state is left alone.
func RenderRelease(p DHCPPaths, run, iface string) string {
	return fmt.Sprintf(`%s
exec 9>>%s
flock -w 10 9 || exit 11
[ "$(cat %s)" = %s ] || exit 0
%s
setstate %s
`, TagRelease, q(p.Lock()), q(p.State()), q("applying:"+run+":"+iface), setStateShell(p), q("reverted:"+run+":"+iface))
}

// ReloadCommand is the one command the apply sends to make the node take the
// new interfaces file (apply strategy B). `networking.service` is the unit that
// brought the interfaces up at boot, so the DHCP client ifupdown2 starts lands
// in ITS cgroup and not in the SSH session's. --no-block returns once the job
// is queued (it says nothing about the reload's outcome: the completion
// predicate, ReloadJudge, reads that back), so the session dropping when the
// address changes cannot cancel it: the job belongs to the system manager.
// Never `restart` (it runs `ifdown -a`, bouncing every interface and the
// guests' taps), and never a fall back to a detached ifreload (the client
// would live in a session scope again).
const ReloadCommand = netunit.ReloadCommand

// RenderReload is the apply's reload script: the tag a fake node routes on and
// the one command. Its output goes to the journal (SyslogIdentifier=networking),
// not to a file beside the backups.
func RenderReload(p DHCPPaths, run string) string {
	return TagReload + "\n" + ReloadCommand + "\n"
}

// RenderRevertNow runs the run's own revert.sh at once (the command's answer
// to a failed check or a spent budget), then, only if it succeeded, stops the
// timer and service so none remains. A revert that failed, or whose session was
// cut off while it retried, keeps its timer, which resumes it.
func RenderRevertNow(p DHCPPaths, run string) string {
	unit := RevertUnit(run)
	return fmt.Sprintf(`%s
%s
rc=$?
[ "$rc" = 0 ] || exit "$rc"
systemctl stop %s.timer %s.service
systemctl reset-failed %s.timer %s.service
exit 0
`, TagRevert, q(p.RevertScript(run)), unit, unit, unit, unit)
}

// RenderPrune removes the named run directories. The names are validated by
// the caller against the manifest ownership rule; the command rebuilds each
// path from the name and re-checks its shape, never a glob.
func RenderPrune(p DHCPPaths, runs []string) string {
	var sb strings.Builder
	sb.WriteString(TagPrune + "\nset -e\n")
	for _, r := range runs {
		if !ValidRunID(r) {
			continue
		}
		sb.WriteString("rm -r -- " + q(p.RunDir(r)) + "\n")
	}
	return sb.String()
}

// RenderRingNames resolves ring addresses that are names.
func RenderRingNames(names []string) string {
	var sb strings.Builder
	sb.WriteString(TagRingDNS + "\n")
	for _, n := range names {
		sb.WriteString("printf '@@name %s\\n' " + q(n) + "; getent ahostsv4 " + q(n) + "\n")
	}
	return sb.String()
}

// Manifest renders a run's manifest, the file that makes its directory
// pveforge's.
func Manifest(run, iface, fqdn, interfacesSHA, hostsSHA, revertSHA, hookPrevSHA, hookSHA string) string {
	return fmt.Sprintf("command=%s\nrun=%s\niface=%s\nfqdn=%s\ninterfaces_sha256=%s\nhosts_sha256=%s\nrevert_sh_sha256=%s\nhook_prev_sha256=%s\nhook_sha256=%s\n",
		DHCPManifestCommand, run, iface, fqdn, interfacesSHA, hostsSHA, revertSHA, hookPrevSHA, hookSHA)
}

// OwnedBackup reports whether a backup directory is this command's: its name
// is a run id AND its manifest names this command AND a run equal to the
// directory's name. It is the only test that lets a directory be removed.
func OwnedBackup(dir string, manifestLines []string) bool {
	if !ValidRunID(dir) {
		return false
	}
	var cmd, run bool
	for _, l := range manifestLines {
		switch l {
		case "command=" + DHCPManifestCommand:
			cmd = true
		case "run=" + dir:
			run = true
		}
	}
	return cmd && run
}
