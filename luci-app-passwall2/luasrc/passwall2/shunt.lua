module("luci.passwall2.shunt", package.seeall)

-- Follow the generated default outbound, including its own chain or balancer.
-- Returning the default node ID alone would discard that node's shunt preproxy.
function default_preproxy(node, rule_name, target_id, default_tag, outbounds)
	assert(rule_name ~= "default", "The default rule cannot use itself as a pre-proxy")
	assert(default_tag, "The default outbound is unavailable")
	if target_id == node.default_node or node.default_node == "_blackhole" then
		return "reuse", default_tag
	end
	if not node.default_node or node.default_node == "_direct" then
		return "direct"
	end
	for _, outbound in ipairs(outbounds) do
		if outbound.tag == default_tag then
			return "chain", outbound
		end
	end
	error("The default outbound is unavailable")
end
