# Follow the default egress from a shunt rule

The current upstream shunt table already keeps the destination node, FakeDNS and
preproxy on the same row. This fork adds **Default egress (follow automatically)**
to the preproxy selector, without a separate global preproxy switch or node.

For example, select a Japan node on an AI rule and select this new preproxy option.
The connection goes through the shunt's default egress before reaching Japan. A
later change to the default egress takes effect when the configuration is applied.
The destination website still sees the Japan node's address.

```uci
config nodes 'routing'
        option type 'Xray'
        option protocol '_shunt'
        option default_node 'hongkong'
        option AI 'japan'
        option AI_proxy_tag '_default'
        option fakedns '1'
        option AI_fakedns '1'
```

Both Xray and sing-box reuse the generated default outbound, including its own
chain, balancer or selector. They do not reconstruct the default from a pinned
node ID. If the rule selects the default's own landing node, it reuses that
outbound without creating a self chain. A direct default connects to the rule's
landing node directly; a blocked default blocks the rule. An unavailable default
fails configuration generation instead of silently connecting directly. The
default row itself cannot select this option as its preproxy.

On upgrade, the package migrates legacy `preproxy_enabled`, `main_node` and `main`
rule references to per-rule selectors. It also preserves the old firewall backend
preference and copies legacy rule FakeDNS flags to the current shunt fields.
Repeated migrations leave an already migrated configuration unchanged.

Legacy Shadowsocks Libev nodes are migrated to the installed Shadowsocks Rust
client only after its advertised cipher list has been checked. Unsupported ciphers
abort migration before any configuration change. Node addresses, credentials and
ciphers are preserved; migrating them to current Xray would break legacy CFB
ciphers. Back up the configuration and verify installed core/client compatibility
before upgrading an old installation.

Run the shared routing and migration regression tests with:

```sh
lua5.1 tests/shunt/run.lua "$PWD"
```

The fork's Test build workflow runs these checks and builds the LuCI and language
IPKs from the tested Git revision. Device runtime validation remains separate from
the SDK packaging check.
