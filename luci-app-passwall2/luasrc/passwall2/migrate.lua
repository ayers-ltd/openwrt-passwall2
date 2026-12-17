module("luci.passwall2.migrate", package.seeall)

-- The caller supplies an isolated native UCI cursor and commits only on success.
function legacy_shunts(uci, ss_rust_methods)
	local config = "passwall2"
	local rules, nodes = {}, {}
	uci:foreach(config, "shunt_rules", function(rule) rules[#rules + 1] = rule end)
	uci:foreach(config, "nodes", function(node) nodes[#nodes + 1] = node end)
	-- Validate before changing anything: current Xray no longer accepts CFB ciphers.
	for _, node in ipairs(nodes) do
		if node.type == "SS" then
			assert(ss_rust_methods and ss_rust_methods[node.method],
				"The installed Shadowsocks Rust client does not support a legacy SS cipher")
		end
	end
	local changed = false
	local function set(id, key, value)
		if uci:get(config, id, key) ~= value then
			assert(uci:set(config, id, key, value))
			changed = true
		end
	end
	local function delete(id, key)
		if uci:get(config, id, key) ~= nil then
			assert(uci:delete(config, id, key))
			changed = true
		end
	end
	for _, node in ipairs(nodes) do
		local id = node[".name"]
		if (node.type == "Xray" or node.type == "sing-box") and node.protocol == "shadowsocks" and node.method then
			if not node.ss_method then set(id, "ss_method", node.method) end
			delete(id, "method")
		end
		if node.type == "SS" then
			set(id, "type", "SS-Rust")
			if node.plugin and node.plugin ~= "" and node.plugin ~= "none" then
				set(id, "plugin_enabled", "1")
			end
		end
		if node.protocol == "_shunt" then
			local legacy = node.preproxy_enabled ~= nil or node.main_node ~= nil
			local options = { "default_node", "default_proxy_tag" }
			for _, rule in ipairs(rules) do
				options[#options + 1] = rule[".name"]
				options[#options + 1] = rule[".name"] .. "_proxy_tag"
				if rule.fakedns == "1" and node[rule[".name"]]
					and node[rule[".name"]] ~= "nil" and node[rule[".name"]] ~= "_direct"
					and node[rule[".name"] .. "_fakedns"] == nil then
					set(id, "fakedns", "1")
					set(id, rule[".name"] .. "_fakedns", "1")
				end
			end
			for _, key in ipairs(options) do
				local value = node[key]
				if legacy and key:match("_proxy_tag$") and value == "main" then
					value = node.preproxy_enabled == "1" and node.main_node or nil
					if key == "default_proxy_tag" and value == "_default" then value = nil end
				end
				if value == "nil" then value = nil end
				if value and value:sub(1, 6) == "Socks_" then
					local socks = value:sub(7)
					if uci:get(config, socks) == "socks" then value = socks end
				end
				if value then set(id, key, value) else delete(id, key) end
			end
			if legacy then
				if node.write_ipset_direct == nil then
					set(id, "write_ipset_direct", uci:get(config, "@global[0]", "write_ipset_direct") or "1")
				end
				delete(id, "preproxy_enabled")
				delete(id, "main_node")
			end
		end
	end
	local old_nft = uci:get(config, "@global_forwarding[0]", "use_nft")
	if old_nft ~= nil then
		if uci:get(config, "@global_forwarding[0]", "prefer_nft") == nil then
			set("@global_forwarding[0]", "prefer_nft", old_nft)
		end
		delete("@global_forwarding[0]", "use_nft")
	end
	return changed
end
