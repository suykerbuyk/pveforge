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

## v0.2.0 (2026-12-23)

Everything below is relative to v0.1.0.

### Breaking

- **A missing, failing or WRONG roster passphrase on a command that writes now
  exits 4, not 1.** The roster passphrase is settled before anything is written,
  so it is a refusal ("refused before anything was written"), as it already was
  for `bootstrap`, `exec`, `roster import-token`, `roster pin-tls` and
  `roster rekey`. It now holds for every other command that writes and resolves
  the passphrase: `vm create|set|destroy`, `vm snapshot create|delete|rollback`,
  `network bridge create|destroy`, `network set`,
  `storage set-content|alloc|create|free-orphans`, `user ensure`, `group ensure`,
  `acl grant`, `acl enable-vm-destroy`, `api post|put|delete`, and the ten
  `harness` write commands (`build`, `golden`, `probe`, `reset`,
  `vm destroy|shutdown|stop`, `vm snapshot create|delete|rollback`): 30 commands
  (and the new `network dhcp ensure` behaves the same). A
  script that checks for exit 1 on a missing or wrong passphrase on one of them now
  sees 4. "Missing or failing" is no passphrase source and no terminal, a helper
  that exits nonzero, times out, prints nothing or prints more than one line; "wrong"
  is a roster that exists and a passphrase that does not open it (from the variable,
  the helper or the prompt). Read commands are unchanged (exit 1), and so are a
  corrupt or unreadable roster, a truncated secret and a target that is not in the
  roster (exit 1 on those 30). It is listed as Breaking because a consumer keyed on
  `1` sees different behaviour, although `pveforge schema diff` cannot report it: no
  exit status is added to any command's set (all 30 already could exit 4). Two limits: age cannot tell a corrupted wrapped-key
  line of a secret from a wrong passphrase, so a roster damaged exactly there reports
  a wrong passphrase (still before any write); and a roster edited by hand so that a
  target's SSH key is sealed under another passphrase than its token is found at the
  first SSH use and still exits 1.

### Added

- **`PVEFORGE_ROSTER_PASSPHRASE_COMMAND`**: a per-roster passphrase source. One
  absolute path to an executable, run with the roster's canonical path as its
  only argument (stdin closed, stderr discarded, 30 s, allow-listed
  environment, its own session with no controlling terminal, so it must be
  non-interactive); it prints the passphrase. Used when
  `PVEFORGE_ROSTER_PASSPHRASE` is not set, ahead of the prompt; a failing helper
  is a refusal, never a prompt. Removed from `exec`'s command's environment.
  Additive in `schema diff`. A failing helper is exit 4 on a command that
  writes (see Breaking) and exit 1 on a read command.
- **`pveforge network dhcp ensure <target> <iface>`** (mutating; exits 3 and 4):
  brings one interface of a node to `inet dhcp` with its hostname sent, as root
  over SSH, and proves it by reading the node back. It backs up the interfaces
  and hosts files, arms a dead-man revert that is mutually exclusive with the
  commit (a node-wide `flock` and one state file), installs a dhclient exit hook
  that keeps the node's own-name `/etc/hosts` line on its lease (only while the
  state names its own run and interface live), and exits 0 only after a
  read-back made after the commit passes. New man pages
  `pveforge-network-dhcp(1)` and `pveforge-network-dhcp-ensure(1)`.
  - It applies the change with `systemctl --no-block reload networking`, so
    networking.service runs `ifreload -a` and the DHCP client lives in that
    unit's cgroup, not the SSH session's scope. A node whose unit cannot do that
    (not active, a queued job on it, no reload command, cgroup v1, a delegated
    or non-oneshot unit, the interface in `EXCLUDE_INTERFACES`, extra
    `ifreload` arguments) is refused before anything is written (exit 4). A
    reload not seen to complete in the 90 s verify window is exit 3 with the
    revert still armed. Supported: systemd >= 247 with C-locale timestamps.
    `reload_status` is the unit's record of the LAST reload and is not
    attributable to this run's when others ran alongside.
  - `--revert-after` is when the dead-man revert starts, not when the node is
    back: `revert.sh` retries a failing `ifreload -a` every 5s, 720 attempts
    (about an hour), with the node lock held and the state `reverting`, because
    ifupdown2 refuses a second run while the apply's own reload is still going.
    A revert cut off part-way is resumed by the timer, which the verb stops only
    after a revert that succeeded. The timer is set to `AccuracySec=1s`. The
    report's `revert_armed` means the revert was armed during the run, not that
    it still is.
  - One managed interface per node; a corosync ring on the interface is refused
    without `--allow-ring-on-dhcp` and warned about on every run; after a commit
    there is no automatic rollback and the output prints the manual recovery.
  - Proven live with `hack/liveproof` on one standalone PVE 9.3.1 node, every
    check passing in two runs: the client's cgroup; termination of a separate
    root SSH control session: its process died while the DHCP client kept the
    same PID and start time (this did not terminate the ensuring session); exit
    0 although the run's connection was destroyed while the reload was pending;
    no other interface going down; a no-op second run; and the dead-man revert
    after the CLI was killed, while the reload was queued, and while it held
    ifupdown2 (the retry), each timer firing within 5s of its deadline. Each
    observed L7d outage also left one observer root SSH session orphaned on the
    node; the liveproof script does not end that session.
  - Not proven: a changed lease address, lease renewal, a cluster member, a
    reboot during a revert (it is left half-finished), `KillUserProcesses=yes`,
    a DHCP server that does not answer, a hung `ifreload`, real hardware
    attached to another bridge, DNS registration and survival of a reboot.
    Resuming a cut-off revert and giving up after 720 attempts are tested
    offline only.
- **The nested test harness has ZFS storage**: each nested node gets a data disk
  holding `pvhpool`, registered as the `zfspool` storage `pvh-zfs`, and the
  acceptance checks require it. `harness golden` and `harness reset` gain
  `--no-zfs` for a build made without it.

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

- **A harness site file must now set `NODE_ZFS_GIB`** (`0` for no data disk).
  `harness golden` and `harness reset` require the data disk and the ZFS checks
  unless `--no-zfs` is given.

### Fixed

- **`vm snapshot create` on a stopped guest now exits 0.** It used to take the
  snapshot and then exit 1 ("no vm state captured (vmstate=0)"), because it
  required RAM state of every guest and PVE saves RAM only for a running one.
  vmstate is now required unless the snapshot list the command already reads
  (the `current` entry's `running` field) shows the guest stopped; a missing or
  unclear answer counts as running. A running guest whose snapshot has no
  vmstate still exits 1. The exit set is unchanged, so this is not breaking.
  PVE still refuses a guest configured with amd-sev, intel-tdx or virtiofs when
  a snapshot asks for RAM state, stopped or not.

- **Built with Go 1.27.5** (`go.mod`), for the standard-library advisories
  GO-2026-7038, -7049, -7051 and -7052 that reached pveforge code.

### Contract

`pveforge schema diff` from v0.1.0 reports `additive` (5 additive, 2
informational, no breaking finding); the exit-status change under Breaking is
beyond what it compares.

- Added verbs: `network dhcp` and `network dhcp ensure` (exits 3 and 4), with the
  output keys of its report.
- Added flags: `harness golden --no-zfs`, `harness reset --no-zfs`.
- Added environment variable: `PVEFORGE_ROSTER_PASSPHRASE_COMMAND`.
- Wording only: the descriptions of `network` and `vm snapshot create`.

## v0.3.0 (not yet tagged)

### Breaking
- `pveforge api delete` now refuses a QEMU VM's own path
  (`/nodes/<node>/qemu/<vmid>`, however it is spelled) with exit 4, before
  anything is sent. Use `pveforge vm destroy <target-id> <vmid> --yes`. It needs
  `Sys.Audit` on the node, and does not send `destroy-unreferenced-disks`.
  Snapshot and other sub-paths are unchanged. `pveforge schema diff` cannot
  report this.

### Added
- `harness vm destroy` reports the destroy task's `upid`, also when the task
  ended but the VM is not proven gone (`proof=not-proven`, exit 1).

### Fixed
- none

### Contract
`pveforge schema diff` from v0.2.0 reports `additive` (the `upid` field); the
refusal under Breaking is beyond what it compares.
