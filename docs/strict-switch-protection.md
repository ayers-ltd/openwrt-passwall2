# Strict switch protection (experimental, disabled by default)

This feature protects configured Linux LAN devices during Passwall2 Save & Apply,
restart, stop and the boot delay. It supports Xray-only configurations with
fw4/nftables, without flow offloading or SFE/NSS acceleration. Physical-router
validation has not been performed.

The feature is not a continuous proxy health monitor. Normal direct and blackhole
rules resume after validation. The probes exercise the actual new Xray processes.

## Settings

Basic Settings exposes these options:

* **Strict switch protection**: opt-in; existing behavior is preserved when disabled
  and no protection is already active.
* **Protected LAN devices**: actual Linux devices such as `br-lan`, rather than UCI
  network names. Public business traffic entering these devices is protected,
  including IPv6 and direct rules. Do not select WAN devices.
* **Management bypass networks**: IPv4/IPv6 destinations that remain reachable.
  Include router management, local DNS and required LAN services. Private networks
  are suggested defaults. A bypass is a real policy exception; DNAT/REDIRECT is
  checked against the original destination.
* **Expected exit probes**: `instance|https://host/ip|expected-IP`. For example,
  `*|https://jenkins.vnay.vn/ip|18.162.214.24`. Use `*` for every generated instance,
  or `acl_default` / an ACL instance name. Every instance requires a probe; every
  explicitly named probe must match an instance. Add separate probes for critical
  shunt destinations with different exits. Only configured destinations are
  verified, not every possible routing rule.

An endpoint must return HTTP 200 and a plain IP, optionally followed by CR/LF.
Redirects, TLS failures, wrong exits and oversized responses fail validation.
Prefer reliable HTTPS endpoints; do not put credentials in URLs. Mixed-core nodes
are rejected before stopping the old service.

The package option **Include strict switch protection dependencies** adds
`conntrack`. Missing commands, unsupported backends and active acceleration fail
preflight; the feature never silently falls back to unprotected operation.

## Apply sequence

1. Validate settings, kernel rules and generated Xray candidates without launching
   node helpers, allocating live ports or clearing live address sets. Failure
   leaves the old service in place.
2. Atomically install the independent `inet pw2_switch_guard` table before removing
   existing Passwall rules, then snapshot tracked TCP/UDP flows. Public return traffic, including local
   proxy replies, is also blocked. TCP resets and ICMP errors remain allowed.
3. Stop the old processes and start the new ones. Each protected Xray instance gets
   a unique SOCKS listener bound to `127.0.0.1` for readiness probes.
4. Verify all configured expected exits through those listeners, with a total
   60-second deadline. Reject concurrent UCI changes.
5. After success, flush only the temporary blocking chain. TCP tuple reset rules
   remain to reset an idle old socket on its next packet. A new SYN removes the
   tuple's tombstone, allowing legitimate source-port reuse. Old UDP tuples are
   rejected for 30 seconds after release to encourage QUIC reconnection/TCP fallback; an app that
   insists on reusing the same UDP tuple may need to wait for expiry.

There is no automatic direct-routing timeout or failure cleanup trap. Startup
failure, interrupted apply, manual stop and disabling the main switch while guard
remains enabled keep the block installed. Disabling the guard option alone does
not release a prior failed operation. Retrying apply revalidates the new exits.

TCP tombstones remain until a fresh SYN, explicit recovery or deletion of the
guard table. Each set is bounded to 65,536 elements; overflow keeps protection
active and requires recovery rather than silently dropping protection.

The independent table survives Passwall's PSW2 cleanup and normal `fw4 reload` or
`restart`, which replace the fw4 table. Global `nft flush ruleset`, `fw4 flush`,
manual deletion of the guard table and changes to external acceleration are
outside the guarantee. Protection also excludes traffic bypassing this router,
bridged-only flows that never traverse its IP hooks, NOTRACK flows and configured
management bypasses. Old flows must already be tracked before switching.

## State and explicit recovery

`/tmp/etc/passwall2_switch_guard/` is private (0700) and survives `app.sh stop`.
It holds `status.json` (phase/time/block flag/message/log path), `events.log`, the
validated plan, instance manifest and preflight files. Core candidate files may
contain node credentials. Never publish these private files as ordinary logs.

The LuCI status field is read-only. **Release protection and permit direct routing**
is an explicit recovery action. Its command equivalent is:

```sh
/etc/init.d/passwall2 switch_guard_release
```

This deletes the guard table, including old tuple reset rules, and permits normal
routing. It does not validate the proxy or disable protection for the next apply.
Check management bypasses before any physical-router test.

## Offline verification

```sh
export PW2_TEST_LUA=/usr/bin/lua5.1
export PW2_TEST_TMP=/absolute/task-directory/tests
mkdir -p "$PW2_TEST_TMP"
python3 tests/switch_guard/test_switch_guard.py
sudo env PW2_NETNS_TEST=1 PW2_TEST_LUA="$PW2_TEST_LUA" PW2_TEST_TMP="$PW2_TEST_TMP" \
  unshare --net -- python3 tests/switch_guard/netns_check.py
```

Packet tests use disposable client/router/server namespaces by PID. They never
modify the host's network rules or connect to the production router. They cover
IPv4/IPv6, active and idle TCP, UDP, management bypass, repeated arming, normal fw4
table reload, fresh connections after release and DNAT to a local listener.
Unit tests cover invalid settings, original tuple parsing, instance/probe coverage,
exit/TLS failures, concurrent changes, explicit recovery and lifecycle failure ordering. The Test build workflow runs both before SDK
packaging. Packaging does not replace actual router compatibility and shunt tests.
