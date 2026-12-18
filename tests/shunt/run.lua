local root = arg[1] or "."
dofile(root .. "/luci-app-passwall2/luasrc/passwall2/shunt.lua")
local shunt = package.loaded["luci.passwall2.shunt"]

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
print(count .. " tests passed")
