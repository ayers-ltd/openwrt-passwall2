#!/bin/sh
# Strict switching is opt-in. Keep this directory outside app.sh's cleanup tree.
GUARD_DIR=/tmp/etc/passwall2_switch_guard
GUARD_LUA="$APP_PATH/switch_guard.lua"

guard_enabled() {
	[ "$(config_n_get @global[0] switch_guard 0)" = "1" ]
}

guard_state() (
	umask 077
	mkdir -p "$GUARD_DIR" || return 1
	chmod 700 "$GUARD_DIR" || return 1
	printf '%s %s %s\n' "$(date +%s)" "$1" "$2" >> "$GUARD_DIR/events.log"
	lua "$GUARD_LUA" state "$GUARD_DIR" "$1" "$2"
)

guard_fail() {
	guard_state failed "$1"
	log_i18n 0 "Strict switch guard: %s" "$1"
	return 1
}

guard_fingerprint() {
	# Only the digest is persisted. Never export node credentials to a task log.
	uci -q export "$CONFIG" | md5sum | awk '{print $1}'
}

guard_core() {
	local name="$1" option="$2" configured executable
	configured=$(config_n_get @global_app[0] "$option")
	[ -n "$configured" ] || configured="$name"
	executable=$(first_type "$configured" "$name")
	# An empty argument to first_type can otherwise resolve to /bin/.
	[ -n "$executable" ] && [ -f "$executable" ] && [ -x "$executable" ] || return 1
	printf '%s\n' "$executable"
}

guard_preflight() (
	umask 077
	mkdir -p "$GUARD_DIR" || return 1
	chmod 700 "$GUARD_DIR" || return 1
	if ! guard_enabled; then
		[ ! -e "$GUARD_DIR/blocked" ] || {
			guard_fail "Protection is still active; explicitly release it before disabling."; return 1;
		}
		# Explicitly disabling a healthy guard also removes its stale-flow rules.
		[ ! -e "$GUARD_DIR/armed" ] || guard_release || return 1
		return 0
	fi
	local command device core fingerprint
	for command in lua nft fw4 conntrack curl ip; do
		command -v "$command" >/dev/null 2>&1 || {
			guard_fail "Required command is missing: $command"; return 1;
		}
	done
	[ "$(config_n_get @global_forwarding[0] prefer_nft 1)" = "1" ] || {
		guard_fail "Strict switching requires the nftables backend."; return 1;
	}
	[ "$(uci -q get firewall.@defaults[0].flow_offloading)" != "1" ] &&
		[ "$(uci -q get firewall.@defaults[0].flow_offloading_hw)" != "1" ] || {
		guard_fail "Disable software and hardware flow offloading before enabling protection."; return 1;
	}
	nft list flowtables > "$GUARD_DIR/flowtables" 2>> "$GUARD_DIR/events.log" || {
		guard_fail "Cannot inspect flow offloading."; return 1;
	}
	if grep -q 'flowtable ' "$GUARD_DIR/flowtables" ||
		[ -d /sys/module/shortcut_fe ] || [ -d /sys/module/fast_classifier ] ||
		[ -d /sys/module/ecm ]; then
		guard_fail "Active flow acceleration is not supported."; return 1
	fi
	fingerprint=$(guard_fingerprint) || return 1
	guard_state preflight "Checking configuration; existing service is unchanged." || return 1
	local scope
	[ "$1" != stop ] || scope=scope
	lua "$GUARD_LUA" config "$scope" > "$GUARD_DIR/plan.new" 2>> "$GUARD_DIR/events.log" || {
		guard_fail "Invalid guard settings or unsupported core; see private log."; return 1;
	}
	if [ "$1" != stop ]; then
		lua "$GUARD_LUA" companions "$GUARD_DIR/plan.new" > "$GUARD_DIR/companion-methods" || return 1
		if [ -s "$GUARD_DIR/companion-methods" ]; then
			local companion kind method tab
			tab="$(printf '\t')"
			while IFS="$tab" read -r kind method; do
				case "$kind" in
					SS-Rust) companion=$(first_type sslocal) ;;
					SSR) companion=$(first_type ssr-local) ;;
					*) guard_fail "Unsupported companion core."; return 1 ;;
				esac
				[ -n "$companion" ] && [ -x "$companion" ] || {
					guard_fail "A required companion executable is missing."; return 1;
				}
				if [ "$kind" = SS-Rust ]; then
					"$companion" --help > "$GUARD_DIR/companion-help" 2>&1 || return 1
					tr ',[]' '\n\n\n' < "$GUARD_DIR/companion-help" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' > "$GUARD_DIR/companion-ciphers"
					grep -Fxq -- "$method" "$GUARD_DIR/companion-ciphers" || {
						guard_fail "The installed SS-Rust core does not support a selected cipher."; return 1;
					}
				fi
			done < "$GUARD_DIR/companion-methods"
		fi
	fi
	lua "$GUARD_LUA" interfaces "$GUARD_DIR/plan.new" > "$GUARD_DIR/interfaces.new" || return 1
	while IFS= read -r device; do
		[ "$1" = stop ] || ip link show dev "$device" >/dev/null 2>&1 || {
			guard_fail "Protected LAN device is not present."; return 1;
		}
	done < "$GUARD_DIR/interfaces.new"
	lua "$GUARD_LUA" render "$GUARD_DIR/plan.new" > "$GUARD_DIR/arm.nft" || return 1
	nft -c -f "$GUARD_DIR/arm.nft" 2>> "$GUARD_DIR/events.log" || {
		guard_fail "Kernel rejected the guard rules; existing service is unchanged."; return 1;
	}
	if [ "$1" = stop ]; then
		mv "$GUARD_DIR/plan.new" "$GUARD_DIR/plan.json"
		return $?
	fi
	rm -rf "$GUARD_DIR/preflight"
	mkdir -m 700 "$GUARD_DIR/preflight" || return 1
	lua "$GUARD_LUA" preflight "$GUARD_DIR/plan.new" "$GUARD_DIR/preflight" 2>> "$GUARD_DIR/events.log" || {
		guard_fail "Cannot generate candidate core configurations."; return 1;
	}
	local file kind tab count=0
	tab="$(printf '\t')"
	while IFS="$tab" read -r kind file; do
		case "$file" in node_*.json) ;; *) return 1 ;; esac
		case "$file" in */*) return 1 ;; esac
		case "$kind" in
			Xray) core=$(guard_core xray xray_file) ;;
			sing-box) core=$(guard_core sing-box sing_box_file) ;;
			*) return 1 ;;
		esac
		[ -n "$core" ] && [ -f "$core" ] && [ -x "$core" ] || {
			guard_fail "A required proxy executable is missing."; return 1;
		}
		if [ "$kind" = Xray ]; then
			"$core" run -test -c "$GUARD_DIR/preflight/$file" >> "$GUARD_DIR/events.log" 2>&1
		else
			"$core" check -c "$GUARD_DIR/preflight/$file" >> "$GUARD_DIR/events.log" 2>&1
		fi
		[ "$?" = 0 ] || {
			guard_fail "Core configuration check failed; existing service is unchanged."; return 1;
		}
		count=$((count + 1))
	done < "$GUARD_DIR/preflight/checks"
	[ "$count" -gt 0 ] || return 1
	[ "$fingerprint" = "$(guard_fingerprint)" ] || {
		guard_fail "Configuration changed during preflight; apply again."; return 1;
	}
	printf '%s\n' "$fingerprint" > "$GUARD_DIR/fingerprint"
	mv "$GUARD_DIR/plan.new" "$GUARD_DIR/plan.json" || return 1
)

guard_arm() (
	guard_enabled || return 0
	umask 077
	local was_blocked=0 was_armed=0
	[ ! -e "$GUARD_DIR/blocked" ] || was_blocked=1
	[ ! -e "$GUARD_DIR/armed" ] || was_armed=1
	: > "$GUARD_DIR/blocked" || return 1
	: > "$GUARD_DIR/armed" || return 1
	# The kernel transaction takes effect before any transparent-proxy rule is removed.
	nft -f "$GUARD_DIR/arm.nft" 2>> "$GUARD_DIR/events.log" || {
		[ "$was_blocked" = 1 ] || rm -f "$GUARD_DIR/blocked"
		[ "$was_armed" = 1 ] || rm -f "$GUARD_DIR/armed"
		guard_fail "Cannot install protection; existing service is unchanged."; return 1;
	}
	guard_state blocked "Traffic is blocked while applying the new configuration." || return 1
	# Snapshot AFTER blocking: no new public connection can escape the snapshot window.
	conntrack -L -f ipv4 -o extended > "$GUARD_DIR/connections" 2>> "$GUARD_DIR/events.log" &&
		conntrack -L -f ipv6 -o extended >> "$GUARD_DIR/connections" 2>> "$GUARD_DIR/events.log" || {
			guard_fail "Cannot snapshot old connections; protection remains active."; return 1;
		}
	lua "$GUARD_LUA" snapshot "$GUARD_DIR/connections" > "$GUARD_DIR/stale.nft" 2>> "$GUARD_DIR/events.log" &&
		nft -f "$GUARD_DIR/stale.nft" 2>> "$GUARD_DIR/events.log" || {
			guard_fail "Cannot protect against stale connections; traffic remains blocked."; return 1;
		}
	rm -f "$GUARD_DIR/connections"
	: > "$GUARD_DIR/instances"
)

guard_verify() (
	umask 077
	[ -e "$GUARD_DIR/blocked" ] || return 0
	[ "$(get_cache_var USE_TABLES)" = "nftables" ] || {
		guard_fail "The runtime did not select nftables."; return 1;
	}
	lua "$GUARD_LUA" probes "$GUARD_DIR/plan.json" "$GUARD_DIR/instances" > "$GUARD_DIR/probes" 2>> "$GUARD_DIR/events.log" || {
		guard_fail "Missing instance or exit probe; traffic remains blocked."; return 1;
	}
	guard_state probing "Checking every generated instance through its loopback SOCKS listener." || return 1
	local flag port url expected code result passed deadline remaining last_failed=unknown tab
	tab="$(printf '\t')"
	deadline=$(( $(date +%s) + 60 ))
	while :; do
		passed=1
		while IFS="$tab" read -r flag port url expected; do
			remaining=$((deadline - $(date +%s)))
			[ "$remaining" -gt 0 ] || {
				guard_fail "Exit validation timed out for $last_failed; protection remains active."; return 1;
			}
			[ "$remaining" -le 5 ] || remaining=5
			code=$(curl --silent --show-error --fail --connect-timeout 2 --max-time "$remaining" \
				--proto '=http,https' --noproxy '' --proxy "socks5h://127.0.0.1:$port" \
				--output "$GUARD_DIR/probe.body" --write-out '%{http_code}' \
				--max-filesize 128 "$url" 2>> "$GUARD_DIR/events.log")
			result=$?
			if [ "$result" != 0 ] || [ "$code" != 200 ] ||
				[ "$(tr -d '\r\n' < "$GUARD_DIR/probe.body")" != "$expected" ]; then
				passed=0
				last_failed=$flag
			fi
		done < "$GUARD_DIR/probes"
		if [ "$passed" = 1 ]; then break; fi
		sleep 1
	done
	[ "$(cat "$GUARD_DIR/fingerprint")" = "$(guard_fingerprint)" ] || {
		guard_fail "Configuration changed while starting; apply again."; return 1;
	}
	# Start the UDP grace period at release, not at snapshot time (startup may take 60s).
	# Keep TCP tombstones. Refresh UDP and remove the block in one kernel transaction.
	printf '%s\n' 'flush set inet pw2_switch_guard old_udp4' \
		'flush set inet pw2_switch_guard old_udp6' > "$GUARD_DIR/release.nft" &&
		awk '/^add element inet pw2_switch_guard old_udp[46] / { print }' "$GUARD_DIR/stale.nft" >> "$GUARD_DIR/release.nft" &&
		printf '%s\n' 'flush chain inet pw2_switch_guard blocked' >> "$GUARD_DIR/release.nft" &&
		nft -f "$GUARD_DIR/release.nft" 2>> "$GUARD_DIR/events.log" || {
		guard_fail "Cannot release temporary block."; return 1;
	}
	rm -f "$GUARD_DIR/blocked" "$GUARD_DIR/probe.body"
	guard_state ready "Expected exits verified; temporary blocking released."
)

guard_release() (
	# Explicit recovery, never called from a failed startup or an EXIT trap.
	local tables
	tables=$(nft list tables) || {
		guard_fail "Cannot inspect protection; release was not performed."; return 1;
	}
	if printf '%s\n' "$tables" | grep -q '^table inet pw2_switch_guard$'; then
		nft delete table inet pw2_switch_guard || return 1
	fi
	rm -f "$GUARD_DIR/blocked" "$GUARD_DIR/armed"
	guard_state released "Protection explicitly released; direct routing is permitted."
)
