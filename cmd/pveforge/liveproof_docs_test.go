package main

import (
	"os"
	"strings"
	"testing"
)

// What the 2026-12-22 live runs proved, and what they did not, is stated on
// every surface. Each row is one passage: it is cut from its surface between two
// markers (so a phrase elsewhere in the file cannot satisfy it), its white
// space is collapsed (so re-wrapping is free), and every phrase must be in it.
func TestDocs_LiveProofStatusIsStated(t *testing.T) {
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
		"Proven live on PVE 9.3.1, on a single standalone node", "cgroup",
		"a second run changes nothing", "CLI was killed mid-apply",
		"NOT proven live: survival of the client when logind ends the SSH session",
		"of the run when the session drops", "the revert's retry while a reload is still running",
		"the retry has not been run live",
		"a changed lease, renewal, a cluster member, a reboot during a revert",
		"1s accuracy, which was set after that run and not re-run live",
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
		{"CHANGES revert retry", changes, "- **The `network dhcp ensure` dead-man revert", "- **`vm snapshot create`", []string{
			"every 5s, 720 attempts (about an hour)", "when the revert starts, not when the node is back",
			"resumed by the timer", "the retry has not been run live"}},
		{"prd revert retry", prd, "| `network dhcp ensure` | Bring", "\n", []string{
			"retries a failing `ifreload -a` for about an hour, so `--revert-after` is when it starts"}},
		{"README revert_armed", readme, "The report's `revert_armed", "\n\n", []string{
			"was armed during the run**, not that it is still armed"}},
		{"README dhcp status", readme, "- `network dhcp ensure`. **Proven live**", "- A failed first bootstrap", []string{
			"PVE 9.3.1", "3.3.0-1+pmx12", "single standalone node", "networking.service's own cgroup",
			"a second run changed nothing", "CLI killed mid-apply", "a weak witness",
			"**Not proven:**", "logind ending the SSH session", "`KillUserProcesses=yes`",
			"the session dropping (it never dropped)", "the revert's retry while a reload is still running",
			"the retry has not been run live",
			"a changed lease", "lease renewal", "a cluster member", "a reboot during a revert",
			"1s accuracy, set after that run and not re-run live"}},
		{"README free-orphans status", readme, "- `storage free-orphans` on a ZFS linked clone", "- `storage orphans`:", []string{
			"**Proven live** on PVE 9.3.1, on a single standalone node", "file-backed, unshared `zfspool`",
			"freed only the clone", "**Not proven:** shared storage or the cluster path", "another PVE minor",
			"a disk-backed or encrypted pool", "no base delete was sent", "guest IO in the surviving clone",
			"leaked by an aborted destroy"}},
		{"CHANGES dhcp verb", changes, "- **`pveforge network dhcp ensure <target> <iface>`**", "### Changed", []string{
			"the revert was armed during the run, not that it still is", "`AccuracySec=1s`",
			"that property was not re-run live", "Proven live on PVE 9.3.1", "A changed lease"}},
		{"CHANGES free-orphans", changes, "- **`storage free-orphans` now also frees", "- **`network dhcp ensure` applies", []string{
			"Proven live on PVE 9.3.1", "Not proven: shared storage or the cluster path", "another PVE minor",
			"a disk-backed or encrypted pool", "the base-in-use refusal", "guest IO", "aborted destroy"}},
		{"CHANGES dhcp strategy", changes, "- **`network dhcp ensure` applies", "- **A missing, failing or WRONG", []string{
			"Proven live on PVE 9.3.1", "`reload_status` was 0",
			"Not proven: that it survives logind ending the SSH session", "the session dropping",
			"the revert's retry while a reload is still running"}},
		{"prd dhcp row", prd, "| `network dhcp ensure` | Bring", "\n", []string{
			"Proven live on PVE 9.3.1, single standalone node", "not proven: logind ending the session",
			"the session dropping", "the revert retry while a reload is still running (not run live)", "a changed lease", "a cluster member",
			"a reboot during a revert"}},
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
	for name, text := range map[string]string{"README": readme, "CHANGES": changes, "free-orphans Long": orphLong, "free-orphans man page": orphMan} {
		for _, stale := range []string{"owed a live run", "KEEP THE VOLUME", "KEEP THE\nVOLUME", "live proof is owed", "proven offline only", "tested offline only", "Tested offline only"} {
			if strings.Contains(text, stale) {
				t.Errorf("%s still says %q", name, stale)
			}
		}
	}
}
