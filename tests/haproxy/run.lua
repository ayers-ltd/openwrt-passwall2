local root, output_dir = arg[1] or ".", arg[2]
local real_open = io.open
local cases = {
	{ "2.4.26-1", false },
	{ "2.8.17", false },
	{ "2.9.0", true },
	{ "3.1.9", true },
	{ "unknown", false }
}

for _, case in ipairs(cases) do
	local chunks = {}
	local api = {
		appname = "passwall2", fs = { mkdir = function() end },
		log = function() end, is_ip = function() return true end,
		trim = function(s) return s:match("^%s*(.-)%s*$") end,
		get_args = function() return { ["-path"] = output_dir or "/tmp", ["-conf"] = "fixture.cfg" } end,
		i18n = { translate = function(s) return s end, translatef = string.format },
		sys = { exec = function(command)
			if command:find("haproxy -v", 1, true) then return "HAProxy version " .. case[1] .. "\n" end
			return "1"
		end }
	}
	function api.uci_get_c(id, key)
		if not key then return { address = "127.0.0.1", port = "9" } end
		if key == "console_port" then return "1188" end
		if key == "bind_local" then return "1" end
	end
	function api.uci_foreach_c(kind, callback)
		callback({ enabled = "1", lbss = "fixture", haproxy_port = "1189", lbweight = "1", export = "0" })
	end
	package.loaded["luci.passwall2.api"] = api
	io.open = function()
		return { write = function(_, s) chunks[#chunks + 1] = s end, close = function() end }
	end
	local ok, err = pcall(dofile, root .. "/luci-app-passwall2/root/usr/share/passwall2/haproxy.lua")
	io.open = real_open
	assert(ok, err)
	local config = table.concat(chunks)
	assert((config:find("tune.max-checks-per-thread 5", 1, true) ~= nil) == case[2])
	assert(not config:find("{{", 1, true))
	assert(config:find("server M1-127.0.0.1:9 127.0.0.1:9 weight 1", 1, true))
	assert(config:find("inter 60s fastinter 15s downinter 90s", 1, true))
	if output_dir then
		local file = assert(real_open(output_dir .. "/haproxy-" .. case[1] .. ".cfg", "w"))
		file:write(config)
		file:close()
	end
	print("PASS generate balancer for HAProxy " .. case[1])
end
print("5 HAProxy configuration tests passed")
