package main

import (
	"os"
	"strings"
	"testing"
)

// What the 2026-12-22 and 2026-12-23 live runs proved, and what they did not, is stated on
// every surface. Each row is one passage: it is cut from its surface between two
// markers (so a phrase elsewhere in the file cannot satisfy it), its white
// space is collapsed (so re-wrapping is free), and every phrase must be in it.
func TestDocs_LiveProofStatusIsStated(t *testing.T) {
	// L2 terminates a separate control session, never the ensuring one.
	const l2 = "termination of a separate root SSH control session: its process died while the DHCP client kept the same PID and start time (this did not terminate the ensuring session)"
	const orphaned = "Each observed L7d outage also left one observer root SSH session orphaned on the node; the liveproof script does not end that session."
	file := func(rel string) string {
		t.Helper()
		b, err := os.ReadFile("../../" + rel)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	readme, changes, prd := file("README.md"), file("CHANGES.md"), file("docs/prd.md")
	dhcpMan := file("docs/man/pveforge-network-dhcp-ensure.1")
	orphMan := file("docs/man/pveforge-storage-free-orphans.1")
	dhcpLong, orphLong := newNetworkDHCPEnsureCmd().Long, newStorageFreeOrphansCmd().Long

	dhcpFull := []string{
		"Proven live on PVE 9.3.1, on a single standalone node, by hack/liveproof", "cgroup",
		l2, orphaned, "connection is destroyed while the reload is pending",
		"a second run changes nothing", "after the CLI is killed", "while the reload is still queued",
		"holds ifupdown2 (it retries until released)", "within 5s of its deadline",
		"NOT proven: a changed lease address, lease renewal, a cluster member, a reboot during a revert",
		"KillUserProcesses=yes", "a DHCP server that does not answer", "a hung ifreload",
		"real hardware attached to another bridge", "are tested offline only",
		"revert_armed=true means the dead-man revert WAS ARMED during the run, not that it is still armed",
	}
	orphFull := []string{
		"proven live on PVE 9.3.1, on a single standalone node", "file-backed, unshared zfspool",
		"the delete freed only the clone",
		"NOT proven: shared storage or the cluster path on a live cluster", "another PVE minor",
		"a disk-backed or encrypted pool", "refusal to delete a base in use", "guest IO in a surviving clone",
		"leaked by an aborted destroy",
	}

	for _, c := range []struct {
		surface, text, from, to string
		want                    []string
	}{
		{"dhcp Long", dhcpLong, "The report's revert_armed", "Not proven by this verb", dhcpFull},
		{"dhcp man page", dhcpMan, "The report's revert_armed", "Not proven by this verb", dhcpFull},
		{"free-orphans Long", orphLong, "The compound case is", "Needs root SSH", orphFull},
		{"free-orphans man page", orphMan, "The compound case is", "Needs root SSH", orphFull},
		// The intros that frame those bullets must not call proven things unobserved.
		{"README preamble of the unverified list", readme, "## Not yet verified on a live host", "- `network dhcp ensure`.", []string{
			"What this section calls unverified", "not yet on observation", "owed to the nested PVE test harness",
			"what is marked **Proven live** has been observed, on the configuration it names", "only what follows **Not proven** is still owed"}},
		{"README status", readme, "**Status:**", "## Why", []string{
			"two-node PVE 9.2.11 cluster", "single PVE 9.3.1 node", "still owed a live check"}},
		{"prd owed to the harness", prd, "- **Owed to the harness:**", "## 8.", []string{
			"what the README's \"Not yet verified on a live host\" section still names as unverified"}},
		// The dead-man's deadline is a start, not a promise of restoration.
		{"README revert retry", readme, "`--revert-after` is when the revert", "The report's `revert_armed", []string{
			"**starts**", "the running configuration follows only when `ifreload -a` succeeds",
			"retries every 5s, 720 attempts (about an hour)", "`node.lock` held and the state `reverting`",
			"`revert.sh --force` by hand waits for the lock", "keeps its timer, which resumes it"}},
		{"dhcp Long revert retry", dhcpLong, "--revert-after is when the revert", "The report's revert_armed", []string{
			"STARTS", "follows only when ifreload -a succeeds", "retries every 5s, 720 attempts (about an hour)",
			"revert.sh --force by hand waits for the lock"}},
		{"dhcp man revert retry", dhcpMan, "--revert-after is when the revert", "The report's revert_armed", []string{
			"STARTS", "follows only when ifreload -a succeeds", "retries every 5s, 720 attempts (about an hour)",
			"revert.sh --force by hand waits for the lock"}},
		{"CHANGES v0.2.0 breaking", changes, "## v0.2.0 (2026-12-23)", "### Added", []string{
			"### Breaking", "A missing, failing or WRONG roster passphrase", "exits 4, not 1", "30 commands"}},
		{"CHANGES revert retry", changes, "- `--revert-after` is when the dead-man revert starts", "- One managed interface", []string{
			"not when the node is back", "every 5s, 720 attempts (about an hour)", "resumed by the timer",
			"`AccuracySec=1s`", "the revert was armed during the run, not that it still is"}},
		{"prd revert retry", prd, "| `network dhcp ensure` | Bring", "\n", []string{
			"retries a failing `ifreload -a` for about an hour, so `--revert-after` is when it starts"}},
		{"README revert_armed", readme, "The report's `revert_armed", "\n\n", []string{
			"was armed during the run**, not that it is still armed"}},
		{"README dhcp status", readme, "- `network dhcp ensure`. **Proven live**", "- A failed first bootstrap", []string{
			"PVE 9.3.1", "3.3.0-1+pmx12", "single standalone node", "networking.service's own cgroup",
			l2, orphaned, "its connection was destroyed while the reload was pending",
			"a second run changed nothing", "after the CLI was killed mid-apply", "while the reload was still queued",
			"was refused, retried, and left the node static", "within 5s of its deadline",
			"**Not proven:**", "a changed lease address", "a lease renewal", "a cluster member", "a reboot during a revert",
			"`KillUserProcesses=yes`", "a DHCP server that does not answer", "a hung `ifreload`", "the witness bridge was virtual",
			"are tested offline only"}},
		{"README free-orphans status", readme, "- `storage free-orphans` on a ZFS linked clone", "- `storage orphans`:", []string{
			"**Proven live** on PVE 9.3.1, on a single standalone node", "file-backed, unshared `zfspool`",
			"freed only the clone", "**Not proven:** shared storage or the cluster path", "another PVE minor",
			"a disk-backed or encrypted pool", "no base delete was sent", "guest IO in the surviving clone",
			"leaked by an aborted destroy"}},
		{"CHANGES dhcp proof", changes, "- Proven live with `hack/liveproof`", "- **The nested test harness", []string{
			"PVE 9.3.1", "in two runs", l2, orphaned, "the retry",
			"Not proven: a changed lease address", "lease renewal", "a cluster member", "a reboot during a revert",
			"`KillUserProcesses=yes`", "a DHCP server that does not answer", "a hung `ifreload`",
			"real hardware attached to another bridge", "tested offline only"}},
		{"CHANGES free-orphans", changes, "- **`storage free-orphans` now also frees", "- **A harness site file", []string{
			"Proven live on PVE 9.3.1", "Not proven: shared storage or the cluster path", "another PVE minor",
			"a disk-backed or encrypted pool", "the base-in-use refusal", "guest IO", "aborted destroy"}},
		{"prd dhcp row", prd, "| `network dhcp ensure` | Bring", "\n", []string{
			"Proven live on PVE 9.3.1, single standalone node", l2, orphaned,
			"against a queued and a running reload", "not proven: a changed lease", "a cluster member",
			"a reboot during a revert", "`KillUserProcesses=yes`", "a silent DHCP server", "a hung `ifreload`",
			"offline only"}},
		{"prd storage row", prd, "| `storage` (`get`", "\n", []string{
			"proven live on PVE 9.3.1, single standalone node, file-backed unshared pool",
			"not on shared storage, a live cluster, another minor or a disk-backed or encrypted pool"}},
	} {
		_, rest, ok := strings.Cut(c.text, c.from)
		body, _, end := strings.Cut(rest, c.to)
		if !ok || !end {
			t.Errorf("%s: the passage from %q to %q is absent", c.surface, c.from, c.to)
			continue
		}
		body = strings.Join(strings.Fields(c.from+body), " ")
		for _, w := range c.want {
			if !strings.Contains(body, w) {
				t.Errorf("%s: does not say %q", c.surface, w)
			}
		}
	}

	// The claims that are no longer true are gone.
	for name, pair := range map[string][2]string{
		"README": {readme, "These rest on PVE's documentation or source, not yet on observation"},
		"prd":    {prd, "list is the backlog of behaviour that rests"},
	} {
		if strings.Contains(strings.Join(strings.Fields(pair[0]), " "), pair[1]) {
			t.Errorf("%s still says %q", name, pair[1])
		}
	}
	for name, text := range map[string]string{"README": readme, "CHANGES": changes, "prd": prd, "dhcp Long": dhcpLong, "dhcp man page": dhcpMan} {
		for _, stale := range []string{"has not been run live", "not run live", "not re-run live", "the control process survived",
			"logind terminating the ensuring session", "logind terminates the ensuring session", "logind terminating the session"} {
			if strings.Contains(strings.Join(strings.Fields(text), " "), stale) {
				t.Errorf("%s still says %q", name, stale)
			}
		}
	}
	for name, text := range map[string]string{"README": readme, "CHANGES": changes, "free-orphans Long": orphLong, "free-orphans man page": orphMan} {
		for _, stale := range []string{"owed a live run", "KEEP THE VOLUME", "KEEP THE\nVOLUME", "live proof is owed", "proven offline only", "compound case is tested offline only", "Tested offline only"} {
			if strings.Contains(text, stale) {
				t.Errorf("%s still says %q", name, stale)
			}
		}
	}
}
