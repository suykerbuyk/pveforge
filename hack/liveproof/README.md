# Live proofs

`dhcp-ensure.sh` runs `network dhcp ensure` against a real node and prints one
`PASS`, `FAIL` or `VOID` line per check. It exits 0 only if every line is
`PASS`. It is not part of `make check` or `make gate`.

**Destructive.** Use only a disposable standalone node whose console you can
reach, whose interface is **on DHCP** when you start (otherwise the run is
refused; restoring the start state then leaves it on DHCP): it rewrites the node's network configuration, terminates other root
sessions, sets a temporary root password and mints a token. While the interface
is static the DHCP server may drop the node's DNS name, so the node is given by
address. The node is assumed to get the same address back from DHCP.

```sh
hack/liveproof/dhcp-ensure.sh --address IPV4 --node NAME \
  --host-key-fingerprint SHA256:... --binary PATH --evidence DIR \
  --i-know-this-node-is-disposable
hack/liveproof/dhcp-ensure.sh --plan        # every write, contacts nothing
hack/liveproof/dhcp-ensure.sh --self-test   # offline analyser tests
hack/liveproof/dhcp-ensure.sh --teardown-only --address IPV4 \
  --host-key-fingerprint SHA256:... --evidence DIR
```

| check | what passes it |
|---|---|
| L1 | the new DHCP client is in `networking.service`'s own cgroup |
| L2 | the control process's own session was among those terminated, it died, and the client kept its pid and start time |
| L3 | a connection owned by the verb process is destroyed while the reload is pending; the verb still exits 0 |
| L4 | `reload_status` 0, and the last `ExecReload` record is newer than before the run and ended 0 (another actor's reload would look the same) |
| L5 | no `Deleted` or down event on any other interface during any converting step |
| L6 | a second run exits 0 `unchanged`; interfaces, hosts, state, hook, backup names, `ExecReload` record and client pid are unchanged |
| L7a | a normal run converts, commits and leaves no revert unit |
| L7b | the CLI is killed mid-apply; the dead-man restores; a later run converts |
| L7c | the revert fires while the reload job is pending, before ifupdown2 starts; the node ends static |
| L7d | the revert fires while ifupdown2 is inside the reload; after release the node ends static, no DHCP client, state `reverted` |
| T1 | each revert timer had `AccuracyUSec` 1 s and fired within 5 s of its deadline |

**L7d takes the node off the network for about four to five minutes.** While
ifupdown2 is held the interface has no address. The node ends the hold itself,
once the revert's `ifreload` has been refused, or at a hard cap (the revert
deadline plus 30 s; a cap release is a FAIL). The cap bounds the hold only: how
long the released reload then takes is not bounded by the script. L7d passes
only with a `revert.sh` that
waits for the running reload: seen on a node with one that does not, the revert
failed with "Another instance of this program is already running" and the held
reload then applied DHCP.

**Residual:** each L7d leaves one of the observer's root SSH sessions orphaned
on the node. The script does not end it; terminate it by hand afterwards
(`loginctl list-sessions`, then `loginctl terminate-session`), taking care not to
end your own.

Both runs of 2026-12-23 on one standalone PVE 9.3.1 node passed every check and
the teardown. What that does not cover is listed in the top-level README under
"Not yet verified on a live host".

If the node stops answering unexpectedly, the script gives up after 60 s and
says what the node will still do by itself.

The run needs `addon_scripts_support=1` (the ifupdown2 default), root password
login allowed by sshd (for `bootstrap`), no running guest, and `interfaces`
sourcing `interfaces.d/*`, and `ss` locally.

**Teardown** restores the files recorded at the start and touches only revert
units of runs the script recorded. It writes no network state while a
networking job exists: it then keeps the marker, snapshot, drop-in and gate,
exits non-zero and says how to recover. The temporary secrets stay in
`--state-dir` (default `$XDG_STATE_HOME/pveforge-liveproof`), mode 0600, until
a teardown is verified; `rootpw` there is the console password meanwhile. If
the script itself is killed outright, run `--teardown-only` with the same
`--evidence`: it requires that run's `run.env` and touches only a marker that
run owns.
