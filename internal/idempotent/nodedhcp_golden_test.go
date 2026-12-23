package idempotent

import (
	"strings"
	"testing"
	"time"
)

// AC-A7: the renderers the reload-strategy unit must NOT change, pinned by the
// sha256 of their output for fixed arguments. The hashes were recorded from
// main 80f440f BEFORE the unit's first edit (2026-12-21, by running these same
// calls on the unmodified tree). They are never regenerated: a changed renderer
// is a changed contract, and this test says so by name. RenderArm has since
// gained one property on purpose (AccuracySec=1s): its 80f440f hash is still
// checked, against its output with exactly that argument removed. RenderRevert
// and RenderRevertNow gained the ifreload retry, the resume of this run's own
// reverting state and the keep-the-timer-on-failure line: their 80f440f hashes
// are checked against their output with exactly those deltas undone.
func TestGolden_TheUnchangedRenderersAreByteStableSince80f440f(t *testing.T) {
	p := DefaultDHCPPaths()
	const run = "20261221T120000Z-abc123"
	for _, c := range []struct{ name, got, want string }{
		{"RenderRevert less the retry", undoRevertDelta(t, RenderRevert(p, run, "vmbr0"), run), "afce92199e4c3fb6f5fea99e121821cefb1479e49a1ed52cf50867ff90efda8c"},
		{"RenderCommit", RenderCommit(p, run, "vmbr0", 10), "81b9c8694554aa236035894c596ac78a033eea85e90abcea2cbe48d6285189b4"},
		{"RenderReserve", RenderReserve(p, run, "vmbr0", "reverted:20261220T120000Z-def456:vmbr0"), "69d30aec57bbc8021fdf2a052bc781ffc03d391f81ed1e6c8e581447b18bca8e"},
		{"RenderRelease", RenderRelease(p, run, "vmbr0"), "be10269fc52a9ea929b4254cd28070406b4b3fdf23bccea17d1a880b819da69e"},
		{"RenderPrep", RenderPrep(p, run), "7365c017d47ba70791f652de61b63733f95ac643c298f8d715f5961c265ed729"},
		{"RenderHook", RenderHook(p, run, "vmbr0", "node1.example.net", "node1"), "6749aba15698166b55d1bcad682db800077410b3ca3e1d8f10411f46e73c3123"},
		{"RenderArm less AccuracySec", strings.Replace(RenderArm(p, run, 300), " --timer-property=AccuracySec=1s", "", 1), "4f580224c62d065559b0e34731c379d48247b115ad894ca37cf541f5db47f554"},
		{"RenderRevertNow less the keep-on-failure", undoDelta(t, undoDelta(t, RenderRevertNow(p, run), "[ \"$rc\" = 0 ] || exit \"$rc\"\n", ""), "exit 0\n", "exit $rc\n"), "4bd1a73e1441653dae48695b289d34741bee44f2fd916c3aa8400aec19bbc45a"},
		{"RenderPrune", RenderPrune(p, []string{run, "20261201T120000Z-000001"}), "15f33d0a782c7ba47044c6d7e428ed1cfd5d69126d03933ce5c3ec48d9882788"},
		{"Manifest", Manifest(run, "vmbr0", "node1.example.net", "a", "b", "c", "d", "e"), "cbc42bbf08278e71db98d2a6eca54981a2fdb20abb9efe6fc282168819f3a433"},
	} {
		if got := Sha256Hex([]byte(c.got)); got != c.want {
			t.Errorf("%s changed: sha256 %s, recorded at 80f440f %s", c.name, got, c.want)
		}
	}
}

// MG2: the phase budgets and the minimum --revert-after are unchanged.
func TestGolden_ThePhaseBudgetsAreUnchanged(t *testing.T) {
	for _, c := range []struct {
		name      string
		got, want time.Duration
	}{
		{"DHCPPhaseApply", DHCPPhaseApply, 30 * time.Second},
		{"DHCPPhaseReconnect", DHCPPhaseReconnect, 90 * time.Second},
		{"DHCPPhaseRead", DHCPPhaseRead, 45 * time.Second},
		{"DHCPPhaseStable", DHCPPhaseStable, 10 * time.Second},
		{"DHCPPhaseCommit", DHCPPhaseCommit, 10 * time.Second},
		{"DHCPMargin", DHCPMargin, 60 * time.Second},
		{"DHCPDefaultRevertAfter", DHCPDefaultRevertAfter, 300 * time.Second},
		{"DHCPMinRevertAfter", DHCPMinRevertAfter(), 245 * time.Second},
	} {
		if c.got != c.want {
			t.Errorf("%s = %s, was %s at 80f440f", c.name, c.got, c.want)
		}
	}
}

// The dead-man timer must fire when the reported revert_deadline says: without
// AccuracySec systemd may fire a transient timer up to 1min late (measured
// live: 23s after the deadline). The whole script is literal, so dropping,
// moving or mistyping the property fails here.
func TestRenderArm_TimerAccuracyIsOneSecond(t *testing.T) {
	const run = "20261221T120000Z-abc123"
	const want = "# pveforge:arm\nsystemd-run --on-active=300s --timer-property=AccuracySec=1s --unit=pveforge-dhcp-revert-20261221T120000Z-abc123 '/root/pveforge-dhcp/20261221T120000Z-abc123/revert.sh'\n"
	if got := RenderArm(DefaultDHCPPaths(), run, 300); got != want {
		t.Errorf("RenderArm:\n got %q\nwant %q", got, want)
	}
}

// undoDelta replaces the one occurrence of added with was.
func undoDelta(t *testing.T, script, added, was string) string {
	t.Helper()
	if n := strings.Count(script, added); n != 1 {
		t.Errorf("the delta %q occurs %d times, want 1", added, n)
	}
	return strings.Replace(script, added, was, 1)
}

// undoRevertDelta turns today's revert.sh back into 80f440f's.
func undoRevertDelta(t *testing.T, script, run string) string {
	t.Helper()
	script = undoDelta(t, script, "  case \"$cur\" in 'applying:"+run+":vmbr0'|'reverting:"+run+":vmbr0') ;; *) exit 0 ;; esac\n",
		"  [ \"$cur\" = 'applying:"+run+":vmbr0' ] || exit 0\n")
	return undoDelta(t, script, `n=0
until ifreload -a; do
  n=$((n+1))
  [ "$n" -lt 720 ] || { echo "pveforge revert: ifreload -a still fails after $n attempts: giving up, state left reverting" >&2; exit 1; }
  [ "$n" != 1 ] || echo "pveforge revert: ifreload -a failed: retrying every 5s, up to 720 attempts" >&2
  sleep 5 9>&- || exit 1
done
`, "ifreload -a || exit 1\n")
}
