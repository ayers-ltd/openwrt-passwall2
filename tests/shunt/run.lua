local root = arg[1] or "."
local shunt = dofile(root .. "/luci-app-passwall2/luasrc/passwall2/shunt.lua")
shunt = package.loaded["luci.passwall2.shunt"]
dofile(root .. "/luci-app-passwall2/luasrc/passwall2/migrate.lua")
local migrate = package.loaded["luci.passwall2.migrate"]

local function copy(value)
	if type(value) ~= "table" then return value end
	local result = {}
	for k, v in pairs(value) do result[k] = copy(v) end
	return result
end
local function equal(a, b)
	assert(type(a) == type(b))
	if type(a) ~= "table" then assert(a == b); return end
	for k, v in pairs(a) do equal(v, b[k]) end
	for k, v in pairs(b) do equal(v, a[k]) end
end
local count = 0
local function test(name, callback)
	callback()
	count = count + 1
	print("PASS " .. name)
end
local function cursor(data)
	local result = { data = copy(data) }
	function result:get(config, id, option)
		local node = self.data[id]
		return node and (option and node[option] or (not option and node[".type"])) or nil
	end
	function result:foreach(config, kind, callback)
		local ids = {}
		for id in pairs(self.data) do ids[#ids + 1] = id end
		table.sort(ids)
		for _, id in ipairs(ids) do
			if self.data[id][".type"] == kind then callback(copy(self.data[id])) end
		end
	end
	function result:set(config, id, key, value) self.data[id][key] = value; return true end
	function result:delete(config, id, key) self.data[id][key] = nil; return true end
	return result
end
local function fixture()
	return {
		["@global[0]"] = { write_ipset_direct = "1" },
		["@global_forwarding[0]"] = { use_nft = "0" },
		ai = { [".name"] = "ai", [".type"] = "shunt_rules", fakedns = "1" },
		closed = { [".name"] = "closed", [".type"] = "shunt_rules" },
		socks = { [".name"] = "socks", [".type"] = "socks" },
		hk = { [".name"] = "hk", [".type"] = "nodes", type = "SS", method = "aes-256-cfb", password = "fixture-only" },
		shunt = { [".name"] = "shunt", [".type"] = "nodes", type = "Xray", protocol = "_shunt",
			preproxy_enabled = "1", main_node = "_default", default_node = "hk",
			ai = "japan", ai_proxy_tag = "main", default_proxy_tag = "main", closed = "nil" }
	}
end

test("follow the effective default chain without rebuilding or mutating it", function()
	local outbound = { tag = "hk -> landing", streamSettings = { sockopt = { dialerProxy = "hk" } } }
	local mode, value = shunt.default_preproxy({default_node = "landing"}, "ai", "japan", outbound.tag, {outbound})
	assert(mode == "chain" and value == outbound)
	equal(outbound, { tag = "hk -> landing", streamSettings = { sockopt = { dialerProxy = "hk" } } })
end)
test("follow a changed default balancer", function()
	for _, id in ipairs({"hk-a", "hk-b"}) do
		local outbound = { tag = id, protocol = "loopback", settings = { inboundTag = "loop-" .. id } }
		local mode, value = shunt.default_preproxy({default_node = id}, "ai", "japan", id, {outbound})
		assert(mode == "chain" and value.settings.inboundTag == "loop-" .. id)
	end
end)
test("same landing node reuses the effective default without a self chain", function()
	local mode, tag = shunt.default_preproxy({default_node = "japan"}, "ai", "japan", "hk -> japan", {})
	assert(mode == "reuse" and tag == "hk -> japan")
end)
test("direct default permits a direct connection to the landing node", function()
	assert(shunt.default_preproxy({default_node = "_direct"}, "ai", "japan", "direct", {}) == "direct")
end)
test("blocked default cannot silently fall back to a direct connection", function()
	local mode, tag = shunt.default_preproxy({default_node = "_blackhole"}, "ai", "japan", "block", {})
	assert(mode == "reuse" and tag == "block")
end)
test("reject recursive or unavailable default egress", function()
	assert(not pcall(shunt.default_preproxy, {}, "default", "japan", "default", {}))
	assert(not pcall(shunt.default_preproxy, {}, "ai", "japan", nil, {}))
	assert(not pcall(shunt.default_preproxy, {default_node = "missing"}, "ai", "japan", "missing", {}))
end)
test("migrate legacy global preproxy and FakeDNS into the rule", function()
	local u = cursor(fixture())
	assert(migrate.legacy_shunts(u, { ["aes-256-cfb"] = true }))
	local n = u.data.shunt
	assert(n.ai_proxy_tag == "_default" and n.ai_fakedns == "1" and n.fakedns == "1")
	assert(n.main_node == nil and n.preproxy_enabled == nil and n.default_proxy_tag == nil and n.closed == nil)
	assert(n.write_ipset_direct == "1" and u.data.hk.type == "SS-Rust")
	assert(u.data.hk.password == "fixture-only" and u.data.hk.method == "aes-256-cfb")
	assert(u.data["@global_forwarding[0]"].prefer_nft == "0")
	local before = copy(u.data)
	assert(not migrate.legacy_shunts(u, {}))
	equal(before, u.data)
end)
test("disabled legacy preproxy remains disabled", function()
	local f = fixture(); f.shunt.preproxy_enabled = "0"
	local u = cursor(f)
	migrate.legacy_shunts(u, { ["aes-256-cfb"] = true })
	assert(u.data.shunt.ai_proxy_tag == nil)
end)
test("explicit proxy, per-rule FakeDNS and nft preferences survive migration", function()
	local f = fixture(); f.shunt.main_node = "fixed-hk"; f.shunt.ai_fakedns = "0"
	f["@global_forwarding[0]"].prefer_nft = "1"
	local u = cursor(f)
	migrate.legacy_shunts(u, { ["aes-256-cfb"] = true })
	assert(u.data.shunt.ai_proxy_tag == "fixed-hk" and u.data.shunt.default_proxy_tag == "fixed-hk")
	assert(u.data.shunt.ai_fakedns == "0" and u.data["@global_forwarding[0]"].prefer_nft == "1")
end)
test("normalize the old local Socks reference", function()
	local f = fixture(); f.shunt.default_node = "Socks_socks"
	local u = cursor(f)
	migrate.legacy_shunts(u, { ["aes-256-cfb"] = true })
	assert(u.data.shunt.default_node == "socks")
end)
test("unsupported legacy ciphers fail before any configuration change", function()
	local f = fixture(); local u = cursor(f)
	assert(not pcall(migrate.legacy_shunts, u, {}))
	equal(u.data, f)
end)
test("migrate the native Shadowsocks method field without replacing a newer selection", function()
	local f = fixture()
	f.japan = { [".name"] = "japan", [".type"] = "nodes", type = "Xray", protocol = "shadowsocks", method = "chacha20-ietf-poly1305" }
	local u = cursor(f)
	migrate.legacy_shunts(u, { ["aes-256-cfb"] = true })
	assert(u.data.japan.ss_method == "chacha20-ietf-poly1305" and u.data.japan.method == nil)
	f.japan.ss_method = "aes-256-gcm"
	u = cursor(f)
	migrate.legacy_shunts(u, { ["aes-256-cfb"] = true })
	assert(u.data.japan.ss_method == "aes-256-gcm")
end)
print(string.format("%d tests passed", count))
