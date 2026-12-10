-- Configuration, nft batch generation and private state for strict switching.
-- Never emit node credentials. All generated core configurations stay in a 0700 directory.
local json = require "luci.jsonc"
local fs = require "nixio.fs"
local dt = require "luci.cbi.datatypes"
local uci = require "luci.model.uci".cursor()
local command, path, extra = arg[1], arg[2], arg[3]
local global = uci:get_all("passwall2", "@global[0]") or {}

local function die(message)
	io.stderr:write("Switch guard: " .. message .. "\n")
	os.exit(1)
end

local function list(value)
	if type(value) == "table" then return value end
	local result = {}
	for item in tostring(value or ""):gmatch("%S+") do result[#result + 1] = item end
	return result
end

local function read_json(file)
	local data = json.parse(fs.readfile(file) or "")
	if type(data) ~= "table" then die("invalid private state") end
	return data
end

local function write(file, data)
	local handle = assert(io.open(file, "w"))
	handle:write(data)
	handle:close()
end

local function acceleration()
	local sys = require "luci.sys"
	local state = {
		software = uci:get("firewall", "@defaults[0]", "flow_offloading") == "1",
		hardware = uci:get("firewall", "@defaults[0]", "flow_offloading_hw") == "1",
		modules = {}, inspection_ok = false, flowtable = false
	}
	for _, name in ipairs({ "shortcut_fe", "fast_classifier", "ecm" }) do
		if fs.access("/sys/module/" .. name) then state.modules[#state.modules + 1] = name end
	end
	state.inspection_ok = sys.call("nft list flowtables >/dev/null 2>&1") == 0
	if state.inspection_ok then state.flowtable = sys.exec("nft list flowtables 2>/dev/null"):find("flowtable ", 1, true) ~= nil end
	state.compatible = state.inspection_ok and not state.software and not state.hardware and not state.flowtable and #state.modules == 0
	return state
end

local function settings(scope_only)
	local plan = { interfaces = list(global.switch_guard_interfaces), bypass4 = {}, bypass6 = {}, probes = {}, nodes = {}, core_nodes = {}, companions = {} }
	if #plan.interfaces == 0 then die("select at least one LAN device") end
	for _, device in ipairs(plan.interfaces) do
		if #device > 15 or not device:match("^[%w_.:%-]+$") or device == "lo" then die("invalid LAN device") end
	end
	for _, cidr in ipairs(list(global.switch_guard_bypass)) do
		if dt.ip4addr(cidr) or dt.ipmask4(cidr) then
			plan.bypass4[#plan.bypass4 + 1] = cidr
		elseif dt.ip6addr(cidr) or dt.ipmask6(cidr) then
			plan.bypass6[#plan.bypass6 + 1] = cidr
		else
			die("invalid bypass network")
		end
	end
	-- Bypasses are mandatory: management, DHCP and local DNS must remain reachable.
	if #plan.bypass4 == 0 or #plan.bypass6 == 0 then die("configure IPv4 and IPv6 management bypasses") end
	if scope_only then return plan end
	for _, value in ipairs(list(global.switch_guard_probes)) do
		local flag, url, expected = value:match("^([%w_*%-]+)|([^|%s]+)|([^|%s]+)$")
		if not flag or not url:match("^https?://") or url:find("[\"'\\]") or
			url:match("^https?://[^/]*@") or not (dt.ip4addr(expected) or dt.ip6addr(expected)) then
			die("probe format is instance|http(s)://host/ip|expected-IP")
		end
		plan.probes[#plan.probes + 1] = { flag = flag, url = url, expected = expected }
	end
	if #plan.probes == 0 then die("configure at least one expected-exit probe") end
	local seen, root_wrappers = {}, {}
	local function add_node(id)
		if not id or seen[id] then return end
		local node = uci:get_all("passwall2", id)
		if not node or node[".type"] ~= "nodes" or
			(node.type ~= "Xray" and node.type ~= "sing-box" and node.type ~= "SS-Rust" and node.type ~= "SSR") then
			die("unsupported transparent proxy node type")
		end
		if node.type == "SS-Rust" or node.type == "SSR" then
			local api = require "luci.passwall2.api"
			if api.finded_com("sing-box") then root_wrappers[id] = "sing-box"
			elseif api.finded_com("xray") then root_wrappers[id] = "Xray"
			else die("a transparent proxy core is required for SS-Rust/SSR nodes") end
		end
		seen[id] = true
		plan.nodes[#plan.nodes + 1] = id
	end
	if global.enabled == "1" then add_node(global.node) end
	if global.acl_enable == "1" then
		uci:foreach("passwall2", "acl_rule", function(rule)
			if rule.enabled == "1" and rule.mode ~= "0" then
				add_node(rule.mode == "2" and global.node or rule.node)
			end
		end)
	end
	if #plan.nodes == 0 then die("no active transparent proxy instance") end
	-- All four node core types offered by Passwall2 are checked. Helper-backed
	-- SS-Rust/SSR leaves still require end-to-end probes before traffic is released.
	local checked = {}
	local function one_of(value, allowed)
		for item in allowed:gmatch("%S+") do if value == item then return true end end
		return false
	end
	local function walk(id)
		if checked[id] then return end
		checked[id] = true
		local node = uci:get_all("passwall2", id)
		if node.type == "SS-Rust" or node.type == "SSR" then
			if not node.address or node.address == "" or node.address:find("[%s%c]") or
				not dt.port(node.port) or tonumber(node.port) < 1 or
				not node.password or node.password == "" or
				not node.method or not node.method:match("^[%w%-]+$") or
				(node.plugin and node.plugin ~= "" and node.plugin ~= "none") then
				die("SS-Rust/SSR leaves require valid server settings and no external plugin")
			end
			if node.type == "SSR" and (not one_of(node.method,
				"none table rc2-cfb rc4 rc4-md5 rc4-md5-6 aes-128-cfb aes-192-cfb aes-256-cfb aes-128-ctr aes-192-ctr aes-256-ctr bf-cfb camellia-128-cfb camellia-192-cfb camellia-256-cfb cast5-cfb des-cfb idea-cfb seed-cfb salsa20 chacha20 chacha20-ietf") or
				not one_of(node.protocol, "origin verify_simple verify_deflate verify_sha1 auth_simple auth_sha1 auth_sha1_v2 auth_sha1_v4 auth_aes128_md5 auth_aes128_sha1 auth_chain_a auth_chain_b auth_chain_c auth_chain_d auth_chain_e auth_chain_f") or
				not one_of(node.obfs, "plain http_simple http_post random_head tls_simple tls1.0_session_auth tls1.2_ticket_auth")) then
				die("unsupported SSR cipher, protocol or obfuscation")
			end
			plan.companions[#plan.companions + 1] = { type = node.type, method = node.method }
			if root_wrappers[id] then plan.core_nodes[#plan.core_nodes + 1] = { id = id, type = root_wrappers[id] } end
			return
		elseif node.type ~= "Xray" and node.type ~= "sing-box" then
			die("unsupported downstream core")
		end
		plan.core_nodes[#plan.core_nodes + 1] = { id = id, type = node.type }
		for key, value in pairs(node) do
			if key:sub(1, 1) ~= "." then
				for _, candidate in ipairs(list(value)) do
					local child = uci:get_all("passwall2", candidate)
					if child and child[".type"] == "nodes" then walk(candidate) end
				end
			end
		end
	end
	for _, id in ipairs(plan.nodes) do walk(id) end
	return plan
end

local function render(plan)
	local function emit(line) io.write(line, "\n") end
	emit("add table inet pw2_switch_guard")
	emit("add set inet pw2_switch_guard lan_devices { type ifname; }")
	emit("flush set inet pw2_switch_guard lan_devices")
	for _, device in ipairs(plan.interfaces) do
		emit('add element inet pw2_switch_guard lan_devices { "' .. device .. '" }')
	end
	for _, family in ipairs({ "4", "6" }) do
		emit("add set inet pw2_switch_guard bypass" .. family .. " { type ipv" .. family .. "_addr; flags interval; auto-merge; }")
		emit("flush set inet pw2_switch_guard bypass" .. family)
		for _, cidr in ipairs(plan["bypass" .. family]) do
			emit("add element inet pw2_switch_guard bypass" .. family .. " { " .. cidr .. " }")
		end
		for _, proto in ipairs({ "tcp", "udp" }) do
			local options = proto == "udp" and " flags timeout; timeout 30s;" or " flags dynamic;"
			emit("add set inet pw2_switch_guard old_" .. proto .. family .. " { type ipv" .. family ..
				"_addr . inet_service . ipv" .. family .. "_addr . inet_service;" .. options .. " size 65536; }")
		end
	end
	emit("add chain inet pw2_switch_guard blocked")
	emit("flush chain inet pw2_switch_guard blocked")
	emit("add rule inet pw2_switch_guard blocked meta l4proto tcp reject with tcp reset")
	emit("add rule inet pw2_switch_guard blocked meta l4proto udp reject with icmpx type port-unreachable")
	emit("add rule inet pw2_switch_guard blocked counter drop")
	emit("add chain inet pw2_switch_guard stale")
	emit("flush chain inet pw2_switch_guard stale")
	for _, family in ipairs({ "4", "6" }) do
		local ip = family == "4" and "ip" or "ip6"
		for _, proto in ipairs({ "tcp", "udp" }) do
			local tuple = "ct original " .. ip .. " saddr . ct original proto-src . ct original " .. ip .. " daddr . ct original proto-dst"
			local set = "old_" .. proto .. family
			local prefix = "add rule inet pw2_switch_guard stale meta nfproto ipv" .. family .. " meta l4proto " .. proto .. " "
			if proto == "tcp" then
				-- A new handshake may legally reuse an old tuple. Retire its tombstone.
				emit(prefix .. "tcp flags & (syn | ack) == syn delete @" .. set .. " { " .. tuple .. " } return")
			end
			emit(prefix .. tuple .. " @" .. set ..
				(proto == "tcp" and " counter reject with tcp reset" or " counter reject with icmpx type port-unreachable"))
		end
	end
	emit("add chain inet pw2_switch_guard traffic")
	emit("flush chain inet pw2_switch_guard traffic")
	emit("add rule inet pw2_switch_guard traffic ct direction reply return")
	emit("add rule inet pw2_switch_guard traffic meta nfproto ipv4 ct original ip daddr @bypass4 return")
	emit("add rule inet pw2_switch_guard traffic meta nfproto ipv6 ct original ip6 daddr @bypass6 return")
	emit("add rule inet pw2_switch_guard traffic udp sport 68 udp dport 67 return")
	emit("add rule inet pw2_switch_guard traffic udp sport 546 udp dport 547 return")
	emit("add rule inet pw2_switch_guard traffic meta l4proto ipv6-icmp icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } return")
	emit("add rule inet pw2_switch_guard traffic jump stale")
	emit("add rule inet pw2_switch_guard traffic jump blocked")
	-- Cover return traffic too, including local Xray/REDIRECT replies. Router
	-- originated proxy/DNS connections must remain possible on one-arm routers.
	emit("add chain inet pw2_switch_guard returning")
	emit("flush chain inet pw2_switch_guard returning")
	emit("add rule inet pw2_switch_guard returning meta l4proto tcp tcp flags & rst == rst return")
	emit("add rule inet pw2_switch_guard returning meta nfproto ipv4 icmp type destination-unreachable return")
	emit("add rule inet pw2_switch_guard returning meta nfproto ipv6 icmpv6 type destination-unreachable return")
	emit("add rule inet pw2_switch_guard returning meta nfproto ipv4 ct original ip daddr @bypass4 return")
	emit("add rule inet pw2_switch_guard returning meta nfproto ipv6 ct original ip6 daddr @bypass6 return")
	emit("add rule inet pw2_switch_guard returning udp sport 67 udp dport 68 return")
	emit("add rule inet pw2_switch_guard returning udp sport 547 udp dport 546 return")
	emit("add rule inet pw2_switch_guard returning meta l4proto ipv6-icmp icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } return")
	emit("add rule inet pw2_switch_guard returning jump stale")
	emit("add rule inet pw2_switch_guard returning jump blocked")
	emit("add chain inet pw2_switch_guard local_reply")
	emit("flush chain inet pw2_switch_guard local_reply")
	emit("add rule inet pw2_switch_guard local_reply ct direction original return")
	emit("add rule inet pw2_switch_guard local_reply jump returning")
	for _, hook in ipairs({ "input", "forward" }) do
		emit("add chain inet pw2_switch_guard " .. hook .. " { type filter hook " .. hook .. " priority -10; policy accept; }")
		emit("flush chain inet pw2_switch_guard " .. hook)
		emit("add rule inet pw2_switch_guard " .. hook .. " iifname @lan_devices jump traffic")
	end
	emit("add rule inet pw2_switch_guard forward oifname @lan_devices jump returning")
	emit("add chain inet pw2_switch_guard output { type filter hook output priority -10; policy accept; }")
	emit("flush chain inet pw2_switch_guard output")
	emit("add rule inet pw2_switch_guard output oifname @lan_devices jump local_reply")
end

local function snapshot(file)
	local count = 0
	for line in io.lines(file) do
		local proto
		for word in line:gmatch("%S+") do if word == "tcp" or word == "udp" then proto = word; break end end
		if proto then
			local fields = {}
			for key, value in line:gmatch("(%w+)=([^%s]+)") do
				if not fields[key] then fields[key] = value end
			end
			local family = fields.src and fields.src:find(":") and "6" or "4"
			local addr = family == "4" and dt.ip4addr or dt.ip6addr
			if not addr(fields.src) or not addr(fields.dst) or not dt.port(fields.sport) or not dt.port(fields.dport) then
				die("invalid conntrack snapshot")
			end
			count = count + 1
			if count > 65536 then die("too many connections; snapshot refused") end
			io.write("add element inet pw2_switch_guard old_", proto, family, " { ", fields.src, " . ",
				fields.sport, " . ", fields.dst, " . ", fields.dport, " }\n")
		end
	end
end

local function preflight(plan, dir)
	local api = require "luci.passwall2.api"
	api.CACHE_PATH = dir
	api.TMP_PATH = dir
	api.TMP_IFACE_PATH = dir
	-- Offline generation must not allocate live ports, clear sets or start helpers.
	local port = 30000
	api.get_new_port = function() port = port + 1; return port end
	api.set_cache_var = function() end
	local saved_arg = arg
	arg = {}
	local xray = require "luci.passwall2.util_xray"
	local singbox
	for _, node in ipairs(plan.core_nodes or {}) do
		if node.type == "sing-box" then singbox = require "luci.passwall2.util_sing-box"; break end
	end
	arg = saved_arg
	local nodes = plan.core_nodes
	if not nodes then
		nodes = {}
		for _, id in ipairs(plan.nodes) do nodes[#nodes + 1] = { id = id, type = "Xray" } end
	end
	local checks = {}
	for index, node in ipairs(nodes) do
		local id = node.id
		local core = node.type == "sing-box" and singbox or xray
		local dns, dns_port = api.parseDNS(global.remote_dns or "1.1.1.1:53")
		local direct, direct_port = api.parseDNS(global.direct_dns or "223.5.5.5")
		local config = core.gen_config({
			node = id, flag = "guard_check_" .. index, no_run = true,
			redir_port = 29000 + index, tcp_proxy_way = uci:get("passwall2", "@global_forwarding[0]", "tcp_proxy_way") or "redirect",
			guard_probe_port = 26000 + index,
			local_socks_address = "127.0.0.1", local_socks_port = 28000 + index,
			dns_listen_port = 27000 + index, loglevel = node.type == "sing-box" and "warn" or "none",
			direct_dns_udp_server = direct, direct_dns_udp_port = direct_port,
			direct_dns_query_strategy = global.direct_dns_query_strategy or "UseIP",
			remote_dns_tcp_server = dns, remote_dns_tcp_port = dns_port,
			remote_dns_query_strategy = global.remote_dns_query_strategy or "UseIPv4",
			remote_dns_fake = global.remote_fakedns or "0", dns_cache = "1"
		})
		if not config or not json.parse(config) then die("Core preflight generation failed") end
		write(dir .. "/node_" .. index .. ".json", config)
		if node.type == "sing-box" then core.prepare_guard_assets() end
		checks[#checks + 1] = node.type .. "\tnode_" .. index .. ".json"
	end
	write(dir .. "/checks", table.concat(checks, "\n") .. "\n")
end

local function probes(plan, manifest)
	local roots, instances, used = {}, {}, {}
	for line in io.lines(manifest) do
		local flag, node, port = line:match("^([%w_%-]+)\t([%w_%-]+)\t(%d+)$")
		if not flag or not dt.port(port) or instances[flag] then die("invalid readiness manifest") end
		instances[flag], roots[node] = true, true
		local found = false
		for index, probe in ipairs(plan.probes) do
			if probe.flag == "*" or probe.flag == flag then
				io.write(flag, "\t", port, "\t", probe.url, "\t", probe.expected, "\n")
				found, used[index] = true, true
			end
		end
		if not found then die("missing probe for proxy instance " .. flag) end
	end
	for _, node in ipairs(plan.nodes) do if not roots[node] then die("missing proxy instance") end end
	for index in ipairs(plan.probes) do if not used[index] then die("probe does not match an active instance") end end
end

if command == "acceleration" then
	io.write(json.stringify(acceleration()))
elseif command == "enabled" then
	os.exit(global.switch_guard == "1" and 0 or 1)
elseif command == "config" then
	io.write(json.stringify(settings(path == "scope")))
elseif command == "render" then
	render(read_json(path))
elseif command == "interfaces" then
	for _, device in ipairs(read_json(path).interfaces) do print(device) end
elseif command == "companions" then
	for _, node in ipairs(read_json(path).companions or {}) do print(node.type .. "\t" .. node.method) end
elseif command == "snapshot" then
	snapshot(path)
elseif command == "preflight" then
	preflight(read_json(path), extra)
elseif command == "probes" then
	probes(read_json(path), extra)
elseif command == "state" then
	local state = { phase = extra, updated_at = os.time(), blocked = fs.access(path .. "/blocked") and true or false,
		active = fs.access(path .. "/armed") and true or false,
		message = arg[4] or "", log_path = path .. "/events.log" }
	write(path .. "/status.json.new", json.stringify(state))
	assert(fs.rename(path .. "/status.json.new", path .. "/status.json"))
else
	die("unknown command")
end
