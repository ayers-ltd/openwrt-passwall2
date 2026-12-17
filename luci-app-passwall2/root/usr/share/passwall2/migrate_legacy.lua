local migrate = require "luci.passwall2.migrate"
local uci = require "uci".cursor(arg[1], arg[2])
local methods = {}
local needs_ss = false
uci:foreach("passwall2", "nodes", function(node)
	if node.type == "SS" then needs_ss = true end
end)
if needs_ss then
	local help = io.popen("/usr/bin/sslocal --help 2>/dev/null")
	if help then
		for word in help:read("*a"):gmatch("[%w][%w%-]*") do methods[word] = true end
		help:close()
	end
end
if migrate.legacy_shunts(uci, methods) then assert(uci:commit("passwall2")) end
