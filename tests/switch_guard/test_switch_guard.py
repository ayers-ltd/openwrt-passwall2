"""Offline guard tests. Set PW2_TEST_LUA to a Lua 5.1 executable.

PW2_TEST_TMP selects the directory for all generated fixtures and diagnostics.
Kernel tests run separately in a disposable network namespace; never on a router.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
APP = ROOT / "luci-app-passwall2/root/usr/share/passwall2"
LUA = os.environ.get("PW2_TEST_LUA") or shutil.which("lua5.1")


def lua_value(value):
    if value is None:
        return "nil"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=True)
    if isinstance(value, list):
        return "{" + ",".join(map(lua_value, value)) + "}"
    return "{" + ",".join("[" + lua_value(k) + "]=" + lua_value(v) for k, v in value.items()) + "}"


def run_helper(command, path="", extra="", *, plan=None, config=None, check=True):
    """Substitute LuCI's platform adapters, not the guard implementation."""
    bootstrap = r'''
local fixtures = { ["__plan__"] = PLAN }
local config = CONFIG
local function encode(v)
 if v == nil then return "null" end
 if type(v) == "boolean" or type(v) == "number" then return tostring(v) end
 if type(v) == "string" then
  return '"' .. v:gsub("\\", "\\\\"):gsub('"', '\\"'):gsub("\n", "\\n"):gsub("\t", "\\t") .. '"'
 end
 local a, n = {}, 0
 for k in pairs(v) do n = n + 1 end
 if n > 0 and #v == n then
  for _, x in ipairs(v) do a[#a+1] = encode(x) end
  return "[" .. table.concat(a, ",") .. "]"
 end
 for k, x in pairs(v) do a[#a+1] = encode(k) .. ":" .. encode(x) end
 return "{" .. table.concat(a, ",") .. "}"
end
package.preload["luci.jsonc"] = function() return {
 parse = function(v) return fixtures[v] end, stringify = encode
} end
package.preload["nixio.fs"] = function() return {
 readfile = function(p) local f=io.open(p); if not f then return nil end local s=f:read("*a"); f:close(); return s end,
 access = function(p)
  for _,name in ipairs(config.__modules or {}) do if p=="/sys/module/"..name then return true end end
  local f=io.open(p); if f then f:close(); return true end return false
 end,
 rename = os.rename
} end
local function ip4(s)
 if type(s)~="string" then return false end
 local a,b,c,d = s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
 if not a then return false end
 for _,v in ipairs({a,b,c,d}) do if tonumber(v)>255 then return false end end
 return true
end
local function ip6(s)
 return type(s)=="string" and s:find(":")~=nil and s:match("^[%x:]+$")~=nil
end
package.preload["luci.cbi.datatypes"] = function() return {
 ip4addr=ip4, ip6addr=ip6,
 ipmask4=function(s) local a,b=s:match("^([^/]+)/(%d+)$"); return a and ip4(a) and tonumber(b)<=32 end,
 ipmask6=function(s) local a,b=s:match("^([^/]+)/(%d+)$"); return a and ip6(a) and tonumber(b)<=128 end,
 port=function(s) return s and s:match("^%d+$") and tonumber(s)<=65535 end
} end
package.preload["luci.model.uci"] = function() return { cursor=function() return {
 get_all=function(self,p,s) return config[s] end,
 get=function(self,p,s,k) return config[s] and config[s][k] end,
 foreach=function(self,p,t,f) for _,s in pairs(config) do if s[".type"]==t then f(s) end end end
} end } end
package.preload["luci.sys"] = function() return {
 call=function() return config.__nft_failure and 1 or 0 end,
 exec=function() return config.__flowtables or "" end
} end
package.preload["luci.passwall2.api"] = function() return {
 finded_com=function(name) return name=="sing-box" and "/usr/bin/sing-box" or nil end,
 parseDNS=function(s) return s,53 end,
 get_new_port=function() error("live port allocation during preflight") end,
 set_cache_var=function() error("live cache mutation during preflight") end
} end
package.preload["luci.passwall2.util_xray"] = function() return {
 gen_config=function(v)
  assert(v.no_run==true)
  local api=require "luci.passwall2.api"
  assert(api.TMP_PATH==EXTRA and api.CACHE_PATH==EXTRA)
  assert(api.get_new_port()>30000)
  return "__plan__"
 end
} end
package.preload["luci.passwall2.util_sing-box"] = function() return {
 gen_config=function(v)
  assert(v.no_run==true and v.guard_probe_port)
  return "__plan__"
 end,
 prepare_guard_assets=function() end
} end
arg = {COMMAND, PATH, EXTRA}
dofile(HELPER)
'''
    for key, value in {
        "PLAN": plan or {}, "CONFIG": config or {}, "COMMAND": command,
        "PATH": str(path), "EXTRA": str(extra), "HELPER": str(APP / "switch_guard.lua"),
    }.items():
        # Replace longest identifiers safely, without touching Lua's path variables.
        import re
        bootstrap = re.sub(r"\b" + key + r"\b", lambda _: lua_value(value), bootstrap)
    return subprocess.run([LUA, "-"], input=bootstrap, text=True, capture_output=True, check=check)


def plan():
    return {
        "interfaces": ["lan-test"],
        "bypass4": ["192.168.0.0/16", "172.16.0.0/12"],
        "bypass6": ["fc00::/7", "fe80::/10", "ff00::/8"],
        "nodes": ["root"],
        "probes": [{"flag": "*", "url": "https://example.test/ip", "expected": "198.51.100.9"}],
    }


def config():
    return {
        "@global[0]": {"enabled": "1", "node": "root", "switch_guard": "1",
                       "switch_guard_interfaces": ["lan-test"],
                       "switch_guard_bypass": ["192.168.0.0/16", "fc00::/7"],
                       "switch_guard_probes": ["*|https://example.test/ip|198.51.100.9"]},
        "root": {".name": "root", ".type": "nodes", "type": "Xray", "protocol": "_shunt",
                 "default_node": "leaf"},
        "leaf": {".name": "leaf", ".type": "nodes", "type": "Xray", "protocol": "socks"},
    }


@unittest.skipUnless(LUA, "Lua 5.1 is required")
class HelperTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=os.environ.get("PW2_TEST_TMP"))
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.input = self.path / "plan.json"
        self.input.write_text("__plan__")

    def test_luci_interface_validator_accepts_dynamic_lists(self):
        source = (ROOT/'luci-app-passwall2/luasrc/model/cbi/passwall2/client/global.lua').read_text()
        begin = source.index('o.validate = function(self, value)', source.index('"switch_guard_interfaces"'))
        end = source.index('\n\no = ', begin)
        script = '''o={}; translate=function(v) return v end
'''+source[begin:end]+'''
for _,value in ipairs({'br-lan',{'br-lan'},{'br-lan','eth0.2'}}) do
 assert(o.validate(nil,value)==value)
end
for _,value in ipairs({'lo',{'lo'},{'br-lan;bad'},{123},123}) do
 local result,err=o.validate(nil,value)
 assert(result==nil and err)
end
'''
        subprocess.run([LUA,'-'],input=script,text=True,capture_output=True,check=True)

    def test_settings_and_core_scope(self):
        result = json.loads(run_helper("config", config=config()).stdout)
        self.assertEqual(result["nodes"], ["root"])
        bad = config()
        bad["leaf"]["type"] = "unknown-core"
        self.assertNotEqual(run_helper("config", config=bad, check=False).returncode, 0)

    def test_stop_scope_does_not_require_a_valid_new_core(self):
        stopped = config()
        stopped["@global[0]"]["enabled"] = "0"
        stopped["@global[0]"]["node"] = "missing"
        stopped["@global[0]"]["switch_guard_probes"] = []
        self.assertEqual(run_helper("config", "scope", config=stopped).returncode, 0)
        self.assertNotEqual(run_helper("config", config=stopped, check=False).returncode, 0)

    def test_ss_rust_leaf_requires_complete_settings_without_plugin(self):
        cfg = config()
        cfg['leaf'].update(type='SS-Rust', address='192.168.1.252', port='39081',
                           method='aes-256-cfb', password='fixture-only', plugin='none')
        result = json.loads(run_helper('config', config=cfg).stdout)
        self.assertEqual(result['companions'], [{'type': 'SS-Rust', 'method': 'aes-256-cfb'}])
        for key, value in [('plugin', 'v2ray-plugin'), ('password', ''), ('port', '0'),
                           ('port', '65536'), ('address', ''), ('method', 'aes;echo')]:
            with self.subTest(key=key, value=value):
                bad = {k: dict(v) for k, v in cfg.items()}
                bad['leaf'][key] = value
                self.assertNotEqual(run_helper('config', config=bad, check=False).returncode, 0)

    def test_companion_methods_are_available_for_binary_capability_check(self):
        fixture = plan()
        fixture['companions'] = [{'type': 'SS-Rust', 'method': 'aes-256-cfb'}]
        self.assertEqual(run_helper('companions', self.input, plan=fixture).stdout, 'SS-Rust\taes-256-cfb\n')

    def test_both_main_cores_and_ssr_leaves_are_validated(self):
        cfg = config()
        cfg['root']['type'] = 'sing-box'
        cfg['leaf'].update(type='SSR', address='192.168.1.252', port='443', password='fixture-only',
                           method='aes-256-cfb', protocol='auth_sha1_v4', obfs='tls1.2_ticket_auth')
        result = json.loads(run_helper('config', config=cfg).stdout)
        self.assertEqual(result['core_nodes'], [{'id': 'root', 'type': 'sing-box'}])
        self.assertEqual(result['companions'][0]['type'], 'SSR')
        for key in ('protocol', 'obfs', 'method'):
            bad = {k: dict(v) for k, v in cfg.items()}
            bad['leaf'][key] = 'unsupported'
            self.assertNotEqual(run_helper('config', config=bad, check=False).returncode, 0)

    def test_helper_nodes_as_main_use_the_runtime_default_core(self):
        for kind in ('SS-Rust','SSR'):
            cfg=config()
            cfg['root']={'.name':'root','.type':'nodes','type':kind,'address':'192.168.1.252',
                         'port':'39090','password':'fixture-only','method':'aes-256-cfb',
                         'protocol':'auth_sha1_v4','obfs':'plain'}
            result=json.loads(run_helper('config',config=cfg).stdout)
            self.assertEqual(result['core_nodes'],[{'id':'root','type':'sing-box'}])
            self.assertEqual(result['companions'][0]['type'],kind)

    def test_mixed_main_core_preflight_has_native_check_manifest(self):
        fixture = plan()
        fixture['core_nodes'] = [{'id': 'root', 'type': 'sing-box'}, {'id': 'leaf', 'type': 'Xray'}]
        run_helper('preflight', self.input, self.path, plan=fixture, config=config())
        self.assertEqual((self.path/'checks').read_text(), 'sing-box\tnode_1.json\nXray\tnode_2.json\n')

    def test_acceleration_status_requires_all_checks_to_pass(self):
        result = json.loads(run_helper('acceleration', config=config()).stdout)
        self.assertTrue(result['compatible'])
        for additions in [
            {'@defaults[0]': {'flow_offloading': '1'}},
            {'@defaults[0]': {'flow_offloading_hw': '1'}},
            {'__modules': ['ecm']}, {'__modules': ['shortcut_fe']},
            {'__flowtables': 'table inet fw4 { flowtable ft { } }'}, {'__nft_failure': True},
        ]:
            result = json.loads(run_helper('acceleration', config={**config(), **additions}).stdout)
            self.assertFalse(result['compatible'])

    def test_probe_and_nft_injection_rejected(self):
        for key, value in [
            ("switch_guard_interfaces", ['br-lan"; delete table inet fw4']),
            ("switch_guard_probes", ["*|https://user:password@example.test/ip|198.51.100.9"]),
            ("switch_guard_probes", ["*|file:///etc/config/passwall2|198.51.100.9"]),
            ("switch_guard_bypass", ["192.168.0.0/16; accept", "fc00::/7"]),
        ]:
            with self.subTest(key=key):
                bad = config()
                bad["@global[0]"][key] = value
                self.assertNotEqual(run_helper("config", config=bad, check=False).returncode, 0)

    def test_snapshot_keeps_original_tuple_and_both_families(self):
        self.input.write_text(
            "ipv4 2 tcp 6 400 ESTABLISHED src=192.168.0.2 dst=203.0.113.5 sport=40123 dport=443 "
            "src=127.0.0.1 dst=192.168.0.2 sport=2001 dport=40123 [ASSURED]\n"
            "ipv6 10 udp 17 20 src=fd00::2 dst=2001:db8::5 sport=41234 dport=443 "
            "src=2001:db8::5 dst=fd00::2 sport=443 dport=41234\n")
        result = run_helper("snapshot", self.input).stdout
        self.assertIn("old_tcp4 { 192.168.0.2 . 40123 . 203.0.113.5 . 443 }", result)
        self.assertIn("old_udp6 { fd00::2 . 41234 . 2001:db8::5 . 443 }", result)
        self.assertNotIn("127.0.0.1", result)

    def test_malformed_snapshot_fails(self):
        self.input.write_text("tcp 6 300 src=192.168.0.2 dst=203.0.113.5 sport=443;delete dport=443\n")
        self.assertNotEqual(run_helper("snapshot", self.input, check=False).returncode, 0)

    def test_manifest_must_cover_all_instances_and_probes(self):
        manifest = self.path / "instances"
        manifest.write_text("acl_default\troot\t22001\nacl_other\tother\t22002\n")
        result = run_helper("probes", self.input, manifest, plan=plan()).stdout.splitlines()
        self.assertEqual(len(result), 2)
        self.assertIn("acl_other\t22002\t", result[1])
        for fixture in [
            {**plan(), "nodes": ["missing"]},
            {**plan(), "probes": [{"flag": "nonexistent", "url": "https://example.test/ip", "expected": "198.51.100.9"}]},
        ]:
            self.assertNotEqual(run_helper("probes", self.input, manifest, plan=fixture, check=False).returncode, 0)

    def test_preflight_isolated_and_does_not_run_helpers(self):
        result = run_helper("preflight", self.input, self.path, plan=plan(), config=config())
        self.assertEqual(result.returncode, 0)
        self.assertEqual((self.path / "node_1.json").read_text(), "__plan__")

    def test_status_records_block_and_private_log_path(self):
        (self.path / "blocked").touch()
        run_helper("state", self.path, "failed")
        state = json.loads((self.path / "status.json").read_text())
        self.assertTrue(state["blocked"])
        self.assertEqual(state["phase"], "failed")
        self.assertEqual(state["log_path"], str(self.path / "events.log"))


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=os.environ.get("PW2_TEST_TMP"))
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.app = self.path / "usr/share/passwall2"
        self.app.mkdir(parents=True)
        (self.path / "lock").mkdir()
        (self.app / "utils.sh").write_text(
            'APP_PATH="$FIXTURE/usr/share/passwall2"\nLOCK_PATH="$FIXTURE/lock"\nCONFIG=passwall2\n'
            'config_n_get() { case "$2" in enabled) echo 1;; acl_enable) echo 0;; esac; }\n'
            'log_i18n() { :; }\n')
        (self.app / "switch_guard.sh").write_text(
            'GUARD_DIR="$FIXTURE"\n'
            'guard_enabled() { [ "$MODE" != disabled ]; }\n'
            'guard_preflight() { echo preflight >> "$EVENTS"; [ "$MODE" != preflight_fail ]; }\n'
            'guard_arm() { echo arm >> "$EVENTS"; touch "$FIXTURE/blocked"; }\n'
            'guard_verify() { echo verify >> "$EVENTS"; [ "$MODE" != verify_fail ]; }\n'
            'guard_fail() { echo fail >> "$EVENTS"; return 1; }\n'
            'guard_state() { echo state >> "$EVENTS"; }\n'
            'guard_release() { echo release >> "$EVENTS"; }\n')
        executable = self.app / "app.sh"
        executable.write_text('#!/bin/sh\necho "$1" >> "$EVENTS"\n[ "$MODE" != "$1""_fail" ]\n')
        executable.chmod(0o700)
        binary = self.path / "bin"
        binary.mkdir()
        lua = binary / "lua"
        lua.write_text("#!/bin/sh\nexit 0\n")
        lua.chmod(0o700)
        self.env = {**os.environ, "IPKG_INSTROOT": str(self.path), "FIXTURE": str(self.path),
                    "EVENTS": str(self.path / "events"), "PATH": str(binary) + ":" + os.environ["PATH"]}

    def run_service(self, mode, action="restart"):
        script = ROOT / "luci-app-passwall2/root/etc/init.d/passwall2"
        result = subprocess.run(["busybox", "ash", "-c", '. "$1"; "$2"', "test", str(script), action],
                                env={**self.env, "MODE": mode}, capture_output=True, text=True)
        events = (self.path / "events").read_text().splitlines()
        return result.returncode, events

    def test_preflight_failure_never_stops_old_service(self):
        status, events = self.run_service("preflight_fail")
        self.assertNotEqual(status, 0)
        self.assertEqual(events, ["preflight"])

    def test_block_precedes_stop_and_verification_follows_start(self):
        status, events = self.run_service("success")
        self.assertEqual(status, 0)
        self.assertEqual(events, ["preflight", "arm", "stop", "start", "verify"])

    def test_start_failure_and_probe_failure_never_release(self):
        for mode in ("start_fail", "verify_fail"):
            with self.subTest(mode=mode):
                (self.path / "events").unlink(missing_ok=True)
                status, events = self.run_service(mode)
                self.assertNotEqual(status, 0)
                self.assertNotIn("release", events)
                self.assertTrue((self.path / "blocked").exists())

    def test_manual_stop_keeps_protection(self):
        status, events = self.run_service("success", "stop")
        self.assertEqual(status, 0)
        self.assertEqual(events, ["preflight", "arm", "stop", "state"])


class CoreResolutionTests(unittest.TestCase):
    def test_unconfigured_custom_core_uses_binary_and_rejects_directories(self):
        source=(APP/'utils.sh').read_text()
        start=source.index('first_type() {')
        end=source.index('\n}',start)+2
        script='''config_n_get() { printf '%s\\n' "$CUSTOM"; }
. "$GUARD_SCRIPT"
'''+source[start:end]+'''\nguard_core sh sh_file\n'''
        with tempfile.TemporaryDirectory(dir=os.environ.get('PW2_TEST_TMP')) as directory:
            for custom, success in [('',True),('/bin/sh',True),(directory,False)]:
                with self.subTest(custom=custom):
                    r=subprocess.run(['busybox','ash'],input=script,text=True,capture_output=True,
                        env={**os.environ,'APP_PATH':str(APP),'GUARD_SCRIPT':str(APP/'switch_guard.sh'),'CUSTOM':custom})
                    self.assertEqual(r.returncode==0,success,r.stderr)
                    if success:
                        self.assertTrue(Path(r.stdout.strip()).is_file())


@unittest.skipUnless(LUA, "Lua 5.1 is required")
class ReadinessTests(unittest.TestCase):
    """Exercise the actual shell verifier against failing/succeeding adapters."""
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=os.environ.get("PW2_TEST_TMP"))
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.binary = self.path / "bin"
        self.binary.mkdir()
        for name, body in {
            "lua": (
                "#!" + sys_executable() + "\n"
                "import sys\nsys.path.insert(0," + repr(str(Path(__file__).parent)) + ")\n"
                "from test_switch_guard import run_helper,plan\n"
                "r=run_helper(sys.argv[2],sys.argv[3],sys.argv[4] if len(sys.argv)>4 else '',"
                "plan=plan(),check=False)\n"
                "sys.stdout.write(r.stdout);sys.stderr.write(r.stderr);sys.exit(r.returncode)\n"
            ),
            "curl": (
                "#!" + sys_executable() + "\nimport sys,os,pathlib\n"
                "pathlib.Path(sys.argv[sys.argv.index('--output')+1]).write_text(os.environ['BODY'])\n"
                "print(os.environ.get('HTTP_CODE','200'),end='')\n"
                "sys.exit(int(os.environ.get('CURL_EXIT','0')))\n"
            ),
            "nft": (
                '#!/bin/sh\necho "$*" >> "$GUARD_DIR/nft.events"\n'
                '[ "$NFT_FAIL" != 1 ] || exit 1\n'
                '[ "$*" != "list tables" ] || echo "table inet pw2_switch_guard"\n'
                'exit 0\n'
            ),
            "sleep": "#!/bin/sh\nexit 0\n",
            "date": (
                "#!" + sys_executable() + "\nimport os,pathlib\n"
                "p=pathlib.Path(os.environ['GUARD_DIR'])/'clock'\n"
                "v=int(p.read_text())+20 if p.exists() else 100\np.write_text(str(v));print(v)\n"
            ),
        }.items():
            file = self.binary / name
            file.write_text(body)
            file.chmod(0o700)
        (self.path / "plan.json").write_text("__plan__")
        (self.path / "instances").write_text("acl_default\troot\t22001\n")
        (self.path / "fingerprint").write_text("unchanged\n")
        (self.path / "blocked").touch()
        (self.path / "stale.nft").write_text("add element inet pw2_switch_guard old_udp4 { 192.168.0.2 . 40000 . 203.0.113.5 . 443 }\n")

    def verify(self, **options):
        env = {**os.environ, "APP_PATH": str(APP), "TEST_GUARD_DIR": str(self.path),
               "BODY": "198.51.100.9\n", "PATH": str(self.binary) + ":" + os.environ["PATH"], **options}
        script = (
            '. "$APP_PATH/switch_guard.sh"\nGUARD_DIR="$TEST_GUARD_DIR"; export GUARD_DIR\n'
            'date() { "$TEST_GUARD_DIR/bin/date" "$@"; }\nsleep() { :; }\n'
            'get_cache_var() { echo nftables; }\n'
            'guard_fingerprint() { echo "$FINGERPRINT"; }\n'
            'log_i18n() { :; }\nguard_verify\n'
        )
        env.setdefault("FINGERPRINT", "unchanged")
        return subprocess.run(["busybox", "ash"], input=script, env=env, text=True, capture_output=True)

    def test_success_is_the_only_automatic_release(self):
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.path / "blocked").exists())
        self.assertEqual((self.path / "nft.events").read_text().strip(),
                         "-f " + str(self.path / "release.nft"))
        batch = (self.path / "release.nft").read_text()
        self.assertIn("flush set inet pw2_switch_guard old_udp6", batch)
        self.assertIn("add element inet pw2_switch_guard old_udp4", batch)
        self.assertTrue(batch.endswith("flush chain inet pw2_switch_guard blocked\n"))
        self.assertEqual(json.loads((self.path / "status.json").read_text())["phase"], "ready")

    def test_bad_exit_http_tls_and_concurrent_change_keep_block(self):
        for options in [
            {"BODY": "203.0.113.99"}, {"HTTP_CODE": "302"}, {"CURL_EXIT": "60"},
            {"FINGERPRINT": "concurrently-changed"}, {"NFT_FAIL": "1"},
        ]:
            with self.subTest(options=options):
                for file in ("clock", "nft.events"):
                    (self.path / file).unlink(missing_ok=True)
                result = self.verify(**options)
                self.assertNotEqual(result.returncode, 0)
                self.assertTrue((self.path / "blocked").exists())
                self.assertEqual(json.loads((self.path / "status.json").read_text())["phase"], "failed")

    def test_wrong_instance_does_not_probe_or_release(self):
        (self.path / "instances").write_text("acl_default\twrong-root\t22001\n")
        result = self.verify()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.path / "nft.events").exists())
        self.assertTrue((self.path / "blocked").exists())

    def test_explicit_recovery_requires_successful_kernel_access(self):
        script = (
            '. "$APP_PATH/switch_guard.sh"\nGUARD_DIR="$TEST_GUARD_DIR"; export GUARD_DIR\n'
            'log_i18n() { :; }\nguard_release\n'
        )
        env = {**os.environ, "APP_PATH": str(APP), "TEST_GUARD_DIR": str(self.path),
               "PATH": str(self.binary) + ":" + os.environ["PATH"]}
        failed = subprocess.run(["busybox", "ash"], input=script,
                                env={**env, "NFT_FAIL": "1"}, text=True, capture_output=True)
        self.assertNotEqual(failed.returncode, 0)
        self.assertTrue((self.path / "blocked").exists())
        released = subprocess.run(["busybox", "ash"], input=script, env=env, text=True, capture_output=True)
        self.assertEqual(released.returncode, 0, released.stderr)
        self.assertFalse((self.path / "blocked").exists())
        self.assertIn("delete table inet pw2_switch_guard", (self.path / "nft.events").read_text())


def sys_executable():
    import sys
    return sys.executable


if __name__ == "__main__":
    unittest.main(verbosity=2)
