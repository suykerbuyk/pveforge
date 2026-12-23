# Changes

Each release has one section, `## <version>`, with the four headings below
(`none` when empty). `make release` refuses a release whose section is missing,
lacks a heading, or says `Breaking: none` while `pveforge schema diff` against
the previous release finds a breaking change. The policy that decides what is
breaking is in [`docs/releasing.md`](docs/releasing.md); what a consumer pins
and diffs is `pveforge version`, `pveforge schema` and the exit-status table in
the README.

## v0.1.0 (2026-11-26)

The first release. Before it, pveforge was distributed only as source, pinned by
commit. Everything below is relative to that source distribution (up to commit
`1bfab5a`).

### Breaking

- **A verb that dispatches a change can now exit 3 or 4; they were exit 1
  before** (a verb gaining a reserved exit status is a breaking change: a
  consumer keyed on `1` sees different behaviour). 3 = a change was dispatched
  and its outcome was not observed; 4 = refused before anything was changed on a
  PVE host or in the roster file (the definition is in the README). The exit
  sets, from `pveforge schema` (`exits`):
  - 3 and 4: `acl enable-vm-destroy`, `acl grant`, `api delete|post|put`,
    `bootstrap`, `group ensure`, `user ensure`, `harness build|golden|probe|reset`,
    `harness vm destroy|shutdown|stop`, `harness vm snapshot create|delete|rollback`,
    `network bridge create|destroy`, `network set`, `storage create`,
    `storage free-orphans`, `storage set-content`, `vm create`, `vm destroy`,
    `vm snapshot create|delete|rollback`;
  - 4 only: `doctor`, `exec` (before the handover; after it the status is the
    child's: the named state `child_status`), `roster import-token|init|pin-tls|rekey`,
    `storage alloc`, `vm set`.
  Of these only `api` writes, `vm destroy`, `doctor` and `acl enable-vm-destroy`
  used 3 or 4 before.
- **`acl enable-vm-destroy` is one command with a prompt**: it prints a plan, asks
  `Proceed? [y/N]` on a terminal (`--yes` answers for scripts; with no terminal and
  no `--yes` it is refused, exit 4), writes, then reports whether `vm destroy`'s
  reads now succeed (`ready`). Its output is a structured kv/json report (it was
  prose). A write that leaves the check not ready exits 1.
- **The exit statuses are one table**: the README table, `pveforge schema`
  (`exitStatuses`) and the code are held to each other by a test.

### Added

- `pveforge version` and `pveforge --version`: the version, commit, commit time,
  clean or dirty, static, Go version, and `release=true` only for a clean build of
  a semver tag with no `replace`. Read from the build information the toolchain
  stamps; no ldflags.
- A static build (`CGO_ENABLED=0`, `-trimpath`) for linux/amd64, reproducible:
  two builds of one tag are byte-identical. The static binary uses Go's own DNS
  resolver, not libc's (no `nsswitch`, mDNS or NIS); a roster host given as an
  IP address is unaffected.
- `pveforge schema` is schema version 2: `schemaVersion`, `contract.pveforge`
  (the build identity), per-flag `required` / `requiredWhen`, structured `args`,
  per-verb `exits` (with the named states `child_status` and
  `unobserved_dispatch`) and `output` (a golden list of what each verb renders),
  the global `exitStatuses`, `env` (every environment variable read, set or
  stripped) and the roster file's `keys`. Every version-1 field is unchanged.
- `pveforge schema diff <old.json> <new.json>`: classifies the change between two
  releases' schemas as breaking or additive (`--fail-on breaking` for a gate).
- `make release`, `make release-candidate` and `make release-verify`: the
  release process (`docs/releasing.md`): artifacts, `SHA256SUMS`, `schema.json`,
  the full licence text of every linked module, every module `NOTICE`, Go's
  licence, and this file's section.

### Fixed

- none

### Contract

- First release: there is no previous schema to diff. The v1 → v2 diff of the
  development tree (`pveforge schema diff` on the schema of `f731f9e` and this
  release) is `incomparable` (the older file lacks the new surfaces) with no
  breaking finding.

## Unreleased

### Breaking

- none

### Added

- **`PVEFORGE_ROSTER_PASSPHRASE_COMMAND`**: a per-roster passphrase source. One
  absolute path to an executable, run with the roster's canonical path as its
  only argument (stdin closed, stderr discarded, 30 s, allow-listed
  environment, its own session with no controlling terminal, so it must be
  non-interactive); it prints the passphrase. Used when
  `PVEFORGE_ROSTER_PASSPHRASE` is not set, ahead of the prompt; a failing helper
  is a refusal, never a prompt. Removed from `exec`'s command's environment.
  Additive in `schema diff`. A failing helper is exit 4 on a command that
  writes and exit 1 on a read command (see Changed below: the first version of
  this entry left a write command's helper failure at exit 1).
- **`pveforge network dhcp ensure <target> <iface>`** (mutating): brings one
  interface of a node to `inet dhcp` with its hostname sent, as root over SSH,
  and proves it by reading the node back. It backs up the interfaces and hosts
  files, arms a dead-man revert that is mutually exclusive with the commit
  (a node-wide `flock` and one state file), installs a dhclient exit hook that
  keeps the node's own-name `/etc/hosts` line on its lease (only while the state
  names its own run and interface live), reloads, and exits 0 only after a
  read-back made after the commit passes. One managed interface per node; a
  corosync ring on the interface is refused without `--allow-ring-on-dhcp` and
  warned about on every run; after a commit there is no automatic rollback and
  the output prints the manual recovery. The report's `revert_armed` means the
  revert was armed during the run, not that it still is. The revert timer is set
  to `AccuracySec=1s`: with systemd's default of 1min it could fire up to a
  minute after the reported `revert_deadline` (measured live: 23s late); that
  property was not re-run live. Proven live on PVE 9.3.1 (single standalone
  node): the normal run, the no-op re-run and the dead-man revert after the CLI
  was killed mid-apply. A changed lease, lease renewal, a cluster member, DNS
  registration and survival of a reboot are not proven; a reboot during a revert
  leaves it half-finished (see the README). Exit 3 and 4 as for the other root-SSH writes.
  New man pages `pveforge-network-dhcp(1)` and `pveforge-network-dhcp-ensure(1)`.

### Changed

- **`storage free-orphans` now also frees a leaked ZFS linked clone's compound
  volid.** On a `zfspool` storage, a linked clone whose VM config is gone is
  listed as `<storage>:base-<T>-disk-N/vm-<vmid>-disk-M`, which the `vm-<vmid>-`
  prefix never matched, so it was never freed. The verb now selects it when the
  storage status reports type `zfspool`, the volume's `vmid` equals the VMID, the
  name has exactly that shape (VM disks, one slash, PVE's name characters) and no
  VM with that ID exists; it never selects or deletes the base. On shared
  storage, if the scanner's own second read of the status fails or has no type,
  the compound volids are skipped with a stderr note and the other candidates
  proceed; on unshared storage a status that cannot be read or has no type is the
  existing fatal refusal (nothing is freed). The
  freed list prints the volid verbatim; the delete sends it with `%2F`. No report
  key, schema or exit code changes. Proven live on PVE 9.3.1 (single standalone
  node, file-backed unshared `zfspool`): only the leaked clone was freed. Not
  proven: shared storage or the cluster path on a live cluster, another PVE
  minor, a disk-backed or encrypted pool, the base-in-use refusal, guest IO in a
  surviving clone, a leak from an aborted destroy (README).

- **`network dhcp ensure` applies the new interface with `systemctl --no-block
  reload networking`, not a detached `setsid -f ifreload -a`.** networking.service
  runs `ifreload -a` itself, so the DHCP client it starts lives in that unit's
  cgroup instead of the SSH session's scope, which the end of the session could
  tear down. The report's `strategy` value is now `systemctl-reload-networking`
  (was `detached-ifreload`). The reload's output is in the node's journal
  (`journalctl -u networking --since <run start>`), no longer in
  `ifreload.log`. A node whose networking.service cannot do this (not active, a
  queued job on it, no reload command, cgroup v1, a delegated or non-oneshot
  unit, the interface in `EXCLUDE_INTERFACES`, extra `ifreload` arguments) is
  now refused before anything is written (exit 4); a node that was converted
  before is not. A reload not seen to complete in the 90 s verify window is exit
  3 with the dead-man revert still armed. The read-back has a ninth check, e9
  (the client's cgroup equals the unit's), judged only on a run that converts;
  it is not a report key. The node's `systemctl show` and `list-jobs` reads are
  pinned to `LC_ALL=C`; supported: systemd >= 247 (`--timestamp=us+utc`) with
  C-locale timestamps, anything else is refused in the plan pass. `reload_status`
  is the unit's record of the LAST reload and is not attributable to the reload
  this run sent when others ran alongside. Proven live on PVE 9.3.1 (single
  standalone node): the client lands in networking.service's cgroup and
  `reload_status` was 0. Not proven: that it survives logind ending the SSH
  session, that the run survives the session dropping, or the revert's retry
  while a reload is still running (see Fixed).

- **A missing, failing or WRONG roster passphrase on a command that writes now
  exits 4, not 1.** The roster passphrase is settled before anything is written,
  so it is a refusal ("refused before anything was written"), as it already was
  for `bootstrap`, `exec`, `roster import-token`, `roster pin-tls` and
  `roster rekey`. It now holds for every other command that writes and resolves
  the passphrase: `vm create|set|destroy`, `vm snapshot create|delete|rollback`,
  `network bridge create|destroy`, `network set`, `network dhcp ensure`,
  `storage set-content|alloc|create|free-orphans`, `user ensure`, `group ensure`,
  `acl grant`, `acl enable-vm-destroy`, `api post|put|delete`, and the ten
  `harness` write commands (`build`, `golden`, `probe`, `reset`,
  `vm destroy|shutdown|stop`, `vm snapshot create|delete|rollback`): 31 commands. A
  script that checks for exit 1 on a missing or wrong passphrase on one of them now
  sees 4. "Missing or failing" is no passphrase source and no terminal, a helper
  that exits nonzero, times out, prints nothing or prints more than one line; "wrong"
  is a roster that exists and a passphrase that does not open it (from the variable,
  the helper or the prompt). Read commands are unchanged (exit 1), and so are a
  corrupt or unreadable roster, a truncated secret and a target that is not in the
  roster (exit 1 on those 31). This is under Changed and not Breaking: no exit status
  is added to any command's set (all 31 already could exit 4) and `pveforge schema
  diff` reports no change. Two limits: age cannot tell a corrupted wrapped-key
  line of a secret from a wrong passphrase, so a roster damaged exactly there reports
  a wrong passphrase (still before any write); and a roster edited by hand so that a
  target's SSH key is sealed under another passphrase than its token is found at the
  first SSH use and still exits 1.

### Fixed

- **The `network dhcp ensure` dead-man revert no longer gives up when the
  apply's own reload is still running.** Measured live (PVE 9.3.1): ifupdown2
  refused `revert.sh`'s `ifreload -a` ("Another instance of this program is
  already running"), the one-shot timer was spent, and the held reload then
  applied DHCP over the restored static file. `revert.sh` now retries a failing
  `ifreload -a` every 5s, 720 attempts (about an hour), with the node lock held
  and the state `reverting`; so `--revert-after` is when the revert starts, not
  when the node is back. A revert cut off part-way (the verb's own abort runs it
  over SSH under a 30s bound) is resumed by the timer, which the verb now stops
  only after a revert that succeeded. Tested with the real script under `sh`
  against a stub `ifreload`; the retry has not been run live.

- **`vm snapshot create` on a stopped guest now exits 0.** It used to take the
  snapshot and then exit 1 ("no vm state captured (vmstate=0)"), because it
  required RAM state of every guest and PVE saves RAM only for a running one.
  vmstate is now required unless the snapshot list the command already reads
  (the `current` entry's `running` field) shows the guest stopped; a missing or
  unclear answer counts as running. A running guest whose snapshot has no
  vmstate still exits 1. The exit set is unchanged, so this is not breaking.
  PVE still refuses a guest configured with amd-sev, intel-tdx or virtiofs when
  a snapshot asks for RAM state, stopped or not.

### Contract

- Additive: `network dhcp ensure` reports two more optional keys,
  `reload_status` (number, the exit status of the completed reload) and
  `client_unit` (string, the client's cgroup path). Its `strategy` value changed
  (see Changed); no key was removed or retyped.
- Additive: a new verb `network dhcp ensure` (mutating; exits 3 and 4), a new
  group `network dhcp`, and the output keys of its report. No existing verb
  gains an exit status, so nothing is breaking. The `network` group's
  description now says it also changes interfaces (it already did).
