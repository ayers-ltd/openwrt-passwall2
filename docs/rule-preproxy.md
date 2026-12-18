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

FakeDNS, destination selection and explicit preproxies use the current upstream
rule table and configuration schema. The fork does not add a second FakeIP
implementation, legacy configuration migration, core compatibility checks or
firewall policy changes. Existing installations should use the current upstream
configuration schema before installing the package.

Run the rule regression tests with:

```sh
lua5.1 tests/shunt/run.lua "$PWD"
```

The Test build workflow validates and builds the LuCI and language IPKs. The
separate offline bundle includes its pinned cores and dependencies. Building an
artifact does not install it on a router.
