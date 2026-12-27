#!/usr/bin/env bash
# Standalone macOS (LaunchAgent, non-root) installer for monitor-agent.
# Downloads verified macOS binaries from GitHub Releases and connects directly
# to an unmodified official monitor-probe/monitor Hub.
#
# Quick start (recommended: pass credentials via environment variables):
#   curl --proto '=https' --tlsv1.2 -fsSL \
#     https://raw.githubusercontent.com/Fanlzx/monitor-agent-macos/main/install-macos.sh | \
#     MONITOR_TOKEN='<TOKEN>' bash -s -- --server https://hub.example.com
#
# Compatible with macOS default /bin/bash (3.2+) and strictly avoids bash 4+ features.
set -euo pipefail

# ---------------------------------------------------------------------------
# Configurable defaults (override via env or CLI flags)
# ---------------------------------------------------------------------------
DEFAULT_REPO="${MONITOR_AGENT_REPO:-Fanlzx/monitor-agent-macos}"
DEFAULT_SIGNING_PUBKEY="${MONITOR_AGENT_SIGNING_PUBKEY:-}"

LABEL="com.monitor.agent"
INSTALL_ROOT="${HOME}/monitor-agent"
BIN_PATH="${INSTALL_ROOT}/monitor-agent"
ENV_FILE="${INSTALL_ROOT}/agent.env"
RUN_SCRIPT="${INSTALL_ROOT}/run.sh"
PLIST_DIR="${HOME}/Library/LaunchAgents"
PLIST_PATH="${PLIST_DIR}/${LABEL}.plist"
LOG_DIR="${HOME}/Library/Logs"
LOG_FILE="${LOG_DIR}/monitor-agent.log"

STAGE_DIR=""
PLIST_STAGE=""
LOCK_DIR="${INSTALL_ROOT}/.install.lock"
LOCK_OWNED=0

# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------
info() {
	printf '[monitor-agent] %s\n' "$*"
}

warn() {
	printf '[monitor-agent] warning: %s\n' "$*" >&2
}

die() {
	printf '[monitor-agent] error: %s\n' "$*" >&2
	exit 1
}

die_usage() {
	printf '[monitor-agent] error: %s\n' "$*" >&2
	exit 2
}

usage() {
	cat <<EOF
monitor-agent macOS installer (LaunchAgent, no sudo required)

Usage:
  install-macos.sh --server <url> --token <token> [options]
  install-macos.sh --server <url> --register-key <key> [--name <name>] [options]
  install-macos.sh --upgrade [options]
  install-macos.sh --status
  install-macos.sh --uninstall

One-line install (recommended: pass credentials via environment variables):
  curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/${DEFAULT_REPO}/main/install-macos.sh | \\
    MONITOR_TOKEN='<TOKEN>' bash -s -- --server https://hub.example.com

Options:
  --server <url>          Hub base URL, e.g. https://hub.example.com
  --token <token>         Node token from the Hub panel (or set MONITOR_TOKEN)
  --register-key <key>    Batch registration key (calls POST <server>/api/agent/register;
                          or set MONITOR_REGISTER_KEY). Alias: --register <key>
  --name <name>           Optional node name when using --register-key
  --repo <owner/repo>     GitHub Releases repository (default: ${DEFAULT_REPO})
  --version <tag|latest>  Release tag or 'latest' (default: latest)
  --interval <secs>       Report interval in seconds, 1..3600 (default: keep existing or 1)
  --iface <list>          Interfaces to count, comma-separated, e.g. en0 or -en1
                          Pass '' to clear a previously saved value
  --insecure              Allow plain http:// / ws:// to a remote Hub without TLS
  --binary <local_path>   Install from a local macOS binary instead of downloading
  --sha256 <hex>          Verify binary against an explicit 64-char SHA-256 hex digest
                          (online downloads verify sha256sums.txt automatically by default)
  --pubkey <path_or_b64>  Optional Ed25519 public key (PEM path, PEM text, or SPKI base64)
                          to additionally verify the detached .sig file
  --upgrade               Reinstall/upgrade using saved Hub URL and token in agent.env
  --status                Show LaunchAgent status, configuration summary, and recent logs
  --uninstall             Unload LaunchAgent and remove ~/monitor-agent/
  -h, --help              Show this help message

Environment variables (recommended to keep secrets out of shell history and ps):
  MONITOR_TOKEN                 Node token (CLI --token takes precedence)
  MONITOR_REGISTER_KEY          Batch registration key (CLI --register-key takes precedence)
  MONITOR_AGENT_REPO            Default GitHub Releases repository
  MONITOR_AGENT_SIGNING_PUBKEY  Default Ed25519 signing public key

Deployed files (current user only, no sudo):
  Binary:      ~/monitor-agent/monitor-agent (0755)
  Credentials: ~/monitor-agent/agent.env     (0600)
  Wrapper:     ~/monitor-agent/run.sh        (0755)
  LaunchAgent: ~/Library/LaunchAgents/${LABEL}.plist
  Log file:    ~/Library/Logs/monitor-agent.log (0600)
EOF
}

# ---------------------------------------------------------------------------
# Security, validation, and escaping helpers (macOS bash 3.2 safe)
# ---------------------------------------------------------------------------
to_lower() {
	printf '%s' "$1" | LC_ALL=C tr '[:upper:]' '[:lower:]'
}

lower_scheme() {
	printf '%s://%s' "$(to_lower "${1%%://*}")" "${1#*://}"
}

# Returns 0 (true) if the string contains any ASCII control character (0x01-0x1F, 0x7F).
has_ctrl_chars() {
	local orig_len clean_len
	orig_len="$(printf '%s' "$1" | wc -c | tr -d ' ')"
	clean_len="$(printf '%s' "$1" | LC_ALL=C tr -d '\001-\037\177' | wc -c | tr -d ' ')"
	[ "$orig_len" != "$clean_len" ]
}

# Safely wraps a string in POSIX single quotes for agent.env and run.sh.
sh_quote() {
	local escaped
	escaped="$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
	printf "'%s'" "$escaped"
}

# Escapes XML special characters for LaunchAgent .plist values.
xml_escape() {
	printf '%s' "$1" | sed \
		-e 's/&/\&amp;/g' \
		-e 's/</\&lt;/g' \
		-e 's/>/\&gt;/g' \
		-e 's/"/\&quot;/g' \
		-e "s/'/\&apos;/g"
}

# Escapes backslash and double-quote characters for double-quoted curl -K config values.
curl_cfg_escape() {
	printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'
}

# Refuses to operate on symbolic links to prevent symlink redirection attacks.
reject_symlink() {
	local path="$1"
	if [ -L "$path" ]; then
		die "refusing to operate on symbolic link: ${path}"
	fi
}

reject_managed_symlinks() {
	reject_symlink "$INSTALL_ROOT"
	reject_symlink "$PLIST_DIR"
	reject_symlink "$PLIST_PATH"
	reject_symlink "$LOG_DIR"
	reject_symlink "$LOG_FILE"
	reject_symlink "$BIN_PATH"
	reject_symlink "${BIN_PATH}.old"
	reject_symlink "$ENV_FILE"
	reject_symlink "$RUN_SCRIPT"
}

# Safely reads a KEY=VALUE entry from agent.env without sourcing/executing it.
read_env_var() {
	local file="$1" key="$2" raw=""
	[ -f "$file" ] || return 0
	raw="$(awk -v k="$key" '
		index($0, k "=") == 1 {
			found = 1
			val = substr($0, length(k) + 2)
		}
		END {
			if (found) printf "%s", val
		}
	' "$file" 2>/dev/null || true)"
	case "$raw" in
	\'*\')
		raw="${raw#\'}"
		raw="${raw%\'}"
		raw="$(printf '%s' "$raw" | sed "s/'\\\\''/'/g")"
		;;
	\"*\")
		raw="${raw#\"}"
		raw="${raw%\"}"
		;;
	esac
	printf '%s' "$raw"
}

validate_hex64() {
	local val
	val="$(to_lower "$1")"
	[ "${#val}" -eq 64 ] || return 1
	case "$val" in
	*[!0-9a-f]*) return 1 ;;
	esac
	return 0
}

validate_repo() {
	local r="$1" owner name
	case "$r" in
	*/*/* | */ | /* | "" | *..*) return 1 ;;
	*/*) ;;
	*) return 1 ;;
	esac
	owner="${r%%/*}"
	name="${r#*/}"
	case "$owner" in
	"" | *[!A-Za-z0-9._-]*) return 1 ;;
	esac
	case "$name" in
	"" | *[!A-Za-z0-9._-]*) return 1 ;;
	esac
	return 0
}

validate_version() {
	local v="$1"
	[ -n "$v" ] || return 1
	case "$v" in
	latest) return 0 ;;
	*/* | *..* | *\?* | *\#* | *[!A-Za-z0-9._+-]*) return 1 ;;
	esac
	return 0
}

detect_arch() {
	local machine
	machine="$(uname -m)"
	case "$machine" in
	arm64 | aarch64) printf '%s' "aarch64-apple-darwin" ;;
	x86_64 | amd64) printf '%s' "x86_64-apple-darwin" ;;
	*) die "unsupported macOS architecture: ${machine}" ;;
	esac
}

# Verifies 64-bit little-endian Mach-O magic (cffaedfe) and expected CPU type:
#   aarch64-apple-darwin -> 0100000c (CPU_TYPE_ARM64)
#   x86_64-apple-darwin  -> 01000007 (CPU_TYPE_X86_64)
verify_macho() {
	local file="$1" expected_arch="$2" label="$3"
	local size magic cpu preview

	[ -f "$file" ] || die "${label}: file not found"
	size="$(wc -c < "$file" | tr -d ' ')"
	if [ "$size" -lt 8 ]; then
		die "${label} is too small (${size} bytes) to be a valid 64-bit Mach-O binary"
	fi

	magic="$(od -An -tx1 -N4 -- "$file" | tr -d ' \n\r\t')"
	if [ "$magic" != "cffaedfe" ]; then
		preview="$(head -n 1 -- "$file" | LC_ALL=C tr -cd '[:print:]' | cut -c1-160 || true)"
		die "${label} is not a 64-bit Mach-O executable (magic=${magic}, expected=cffaedfe): ${preview}"
	fi

	cpu="$(od -An -tx4 -j4 -N4 -- "$file" | tr -d ' \n\r\t')"
	case "${expected_arch}:${cpu}" in
	aarch64-apple-darwin:0100000c | x86_64-apple-darwin:01000007)
		info "Mach-O check passed (${expected_arch}, magic=${magic}, cputype=${cpu})"
		;;
	*)
		die "${label} Mach-O CPU type (${cpu}) does not match host target ${expected_arch}"
		;;
	esac
}

verify_sha256() {
	local file="$1" expected="$2" actual
	expected="$(to_lower "$expected")"
	validate_hex64 "$expected" || die "invalid SHA-256 digest: ${expected}"
	actual="$(shasum -a 256 -- "$file" | awk '{print tolower($1)}')"
	if [ "$actual" != "$expected" ]; then
		die "SHA-256 mismatch for $(basename -- "$file"): expected ${expected}, got ${actual}"
	fi
	info "SHA-256 check passed (${actual})"
}

# Normalizes --pubkey (file path, inline PEM, or raw SPKI base64) into a PEM file.
prepare_pubkey_pem() {
	local input="$1" out_pem="$2" clean_b64
	if [ -f "$input" ]; then
		cp -- "$input" "$out_pem"
		return 0
	fi
	case "$input" in
	*"-----BEGIN PUBLIC KEY-----"*)
		printf '%s\n' "$input" > "$out_pem"
		return 0
		;;
	esac
	clean_b64="$(printf '%s' "$input" | tr -d ' \t\r\n')"
	case "$clean_b64" in
	"" | *[!A-Za-z0-9+/=]*)
		die "--pubkey must be an existing PEM file, inline PEM text, or valid SPKI base64"
		;;
	esac
	{
		printf '%s\n' "-----BEGIN PUBLIC KEY-----"
		printf '%s\n' "$clean_b64"
		printf '%s\n' "-----END PUBLIC KEY-----"
	} > "$out_pem"
}

find_openssl3() {
	local candidate ver
	for candidate in \
		"$(command -v openssl 2>/dev/null || true)" \
		"/opt/homebrew/opt/openssl@3/bin/openssl" \
		"/usr/local/opt/openssl@3/bin/openssl" \
		"/opt/homebrew/bin/openssl" \
		"/usr/local/bin/openssl"; do
		if [ -z "$candidate" ] || [ ! -x "$candidate" ]; then
			continue
		fi
		ver="$("$candidate" version 2>/dev/null || true)"
		case "$ver" in
		OpenSSL\ 3.* | OpenSSL\ 4.*)
			printf '%s' "$candidate"
			return 0
			;;
		esac
	done
	return 1
}

verify_ed25519_sig() {
	local bin_file="$1" sig_file="$2" pub_input="$3"
	local pub_pem="${STAGE_DIR}/signing-pub.pem"
	local openssl_bin=""

	[ -f "$sig_file" ] || die "signature file not found: ${sig_file}"
	prepare_pubkey_pem "$pub_input" "$pub_pem"

	if openssl_bin="$(find_openssl3)"; then
		if "$openssl_bin" pkeyutl -verify -pubin -inkey "$pub_pem" -rawin -in "$bin_file" -sigfile "$sig_file" >/dev/null 2>&1; then
			info "Ed25519 signature check passed (via ${openssl_bin})"
			return 0
		fi
		die "Ed25519 signature verification failed for $(basename -- "$bin_file")"
	fi

	if command -v python3 >/dev/null 2>&1 && python3 -c "import cryptography" >/dev/null 2>&1; then
		if python3 - "$pub_pem" "$bin_file" "$sig_file" <<'PY'
import sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

pub_path, bin_path, sig_path = sys.argv[1:4]
with open(pub_path, "rb") as f:
    key = load_pem_public_key(f.read())
if not isinstance(key, Ed25519PublicKey):
    raise TypeError(f"expected Ed25519 public key, got {type(key).__name__}")
with open(bin_path, "rb") as f:
    data = f.read()
with open(sig_path, "rb") as f:
    sig = f.read()
key.verify(sig, data)
PY
		then
			info "Ed25519 signature check passed (via python3 cryptography)"
			return 0
		fi
		die "Ed25519 signature verification failed for $(basename -- "$bin_file")"
	fi

	die "Ed25519 .sig verification requires OpenSSL 3+ (e.g. 'brew install openssl@3') or python3 'cryptography'; macOS /usr/bin/openssl is LibreSSL without -rawin support"
}

# Downloads an HTTPS URL to a destination file with retries on transient cuts and 503/429.
# Enforces HTTPS-only (no protocol downgrade on redirect) and TLS 1.2+.
download_file() {
	local url="$1" dest="$2" desc="$3"
	local tries=0 rc out code got why

	while :; do
		rc=0
		why=""
		out="$(curl -sSLg --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --max-time 300 -w '%{http_code} %{size_download}' -o "$dest" -- "$url")" || rc=$?
		code="${out% *}"
		got="${out#* }"
		case "${rc}:${code}:${got}" in
		0:503:* | 0:429:*) why="remote server is temporarily busy (HTTP ${code})" ;;
		16:*:0 | 18:*:0 | 35:*:0 | 52:*:0 | 55:*:0 | 56:*:0 | 92:*:0) why="connection interrupted before receiving data" ;;
		*) break ;;
		esac
		[ "$tries" -lt 4 ] || break
		tries=$((tries + 1))
		warn "${desc}: ${why}; retrying (${tries}/4) in 3s..."
		sleep 3
	done

	if [ "$rc" -ne 0 ]; then
		die "failed to download ${desc} from ${url} (curl exit ${rc}); you can download the binary manually and pass --binary <path>"
	fi
	if [ "$code" != "200" ]; then
		local preview=""
		preview="$(head -n 1 -- "$dest" 2>/dev/null | LC_ALL=C tr -cd '[:print:]' | cut -c1-200 || true)"
		die "failed to download ${desc} (HTTP ${code}) from ${url}: ${preview}"
	fi
}

# Calls official monitor-probe/monitor POST /api/agent/register.
# Protocol (src/api.rs): plain-text node name on stdin, Authorization: Bearer <register_key>,
# optional X-Node-Token: <held_token> for idempotent re-runs; returns bare node token on HTTP 200.
# Sensitive headers are passed via a 0600 temporary curl -K config file inside STAGE_DIR so
# credentials never appear in ps argv.
register_node() {
	local server="$1" reg_key="$2" node_name="$3"
	local held="" cached="" reply="" code="" token=""
	local reg_cfg="" esc_reg_key="" esc_held="" curl_rc=0

	if [ -f "$ENV_FILE" ] && [ ! -L "$ENV_FILE" ]; then
		cached="$(read_env_var "$ENV_FILE" "MONITOR_SERVER")"
		if [ -n "$cached" ] && [ "$(lower_scheme "${cached%/}")" = "${server%/}" ]; then
			held="$(read_env_var "$ENV_FILE" "MONITOR_TOKEN")"
			if [ -n "$held" ] && has_ctrl_chars "$held"; then
				held=""
			fi
		fi
	fi

	reg_cfg="${STAGE_DIR}/register.curl.cfg"
	esc_reg_key="$(curl_cfg_escape "$reg_key")"
	if [ -n "$held" ]; then
		esc_held="$(curl_cfg_escape "$held")"
	fi
	(
		umask 077
		{
			printf 'header = "Authorization: Bearer %s"\n' "$esc_reg_key"
			if [ -n "$esc_held" ]; then
				printf 'header = "X-Node-Token: %s"\n' "$esc_held"
			fi
		} > "$reg_cfg"
	)
	chmod -- 0600 "$reg_cfg"

	info "registering ${node_name:-this Mac} with ${server%/}/api/agent/register" >&2
	case "$server" in
	https://*)
		reply="$(
			printf '%s' "$node_name" | curl -sSg --proto '=https' --proto-redir '=https' --tlsv1.2 \
				--connect-timeout 15 --max-time 30 -w '\n%{http_code}' \
				-K "$reg_cfg" \
				--data-binary @- \
				-- "${server%/}/api/agent/register"
		)" || curl_rc=$?
		;;
	*)
		reply="$(
			printf '%s' "$node_name" | curl -sSg --proto '=http,https' --proto-redir '=http,https' \
				--connect-timeout 15 --max-time 30 -w '\n%{http_code}' \
				-K "$reg_cfg" \
				--data-binary @- \
				-- "${server%/}/api/agent/register"
		)" || curl_rc=$?
		;;
	esac
	rm -f -- "$reg_cfg"
	if [ "$curl_rc" -ne 0 ]; then
		die "registration request to ${server%/}/api/agent/register failed"
	fi

	code="$(printf '%s\n' "$reply" | tail -n 1)"
	token="$(printf '%s\n' "$reply" | sed '$d')"

	if [ "$code" != "200" ]; then
		local preview
		preview="$(printf '%s\n' "$token" | head -n 1 | LC_ALL=C tr -cd '[:print:]' | cut -c1-240)"
		if [ -n "$held" ]; then
			warn "if this node was deleted or its token was reissued, the previously saved token is no longer valid"
		fi
		die "registration failed (HTTP ${code}): ${preview}"
	fi

	if [ -z "$token" ]; then
		die "hub returned HTTP 200 with an empty token"
	fi
	if has_ctrl_chars "$token"; then
		die "hub returned a token containing unexpected control characters"
	fi

	if [ -n "$held" ] && [ "$token" = "$held" ]; then
		info "this Mac is already registered; reusing existing node token" >&2
	elif [ -n "$held" ]; then
		info "previous token was no longer active; registered as a new node" >&2
	fi

	printf '%s' "$token"
}

# ---------------------------------------------------------------------------
# launchd inspection helpers (macOS bash 3.2 safe)
# ---------------------------------------------------------------------------
is_positive_pid() {
	case "${1:-}" in
	"" | 0* | *[!0-9]*) return 1 ;;
	esac
	return 0
}

# Extracts a top-level single-tab-indented "key = value" field from `launchctl print` output.
launchctl_print_field() {
	local output="$1" field="$2"
	printf '%s\n' "$output" | awk -v key="$field" '
		{
			prefix = "\t" key " = "
			if (index($0, prefix) == 1) {
				val = substr($0, length(prefix) + 1)
				sub(/[[:space:]]+$/, "", val)
				print val
				exit
			}
		}
	'
}

# Extracts `"PID" = <num>;` from legacy `launchctl list <label>` output.
launchctl_list_pid() {
	local output="$1"
	printf '%s\n' "$output" | awk '
		/^[[:space:]]*"PID"[[:space:]]*=[[:space:]]*[0-9]+;[[:space:]]*$/ {
			line = $0
			sub(/^.*=[[:space:]]*/, "", line)
			sub(/;[[:space:]]*$/, "", line)
			print line
			exit
		}
	'
}

bootout_service() {
	local domain_target="$1" svc_target="$2"
	if ! launchctl bootout "$svc_target" 2>/dev/null; then
		if [ -f "$PLIST_PATH" ] && [ ! -L "$PLIST_PATH" ]; then
			launchctl bootout "$domain_target" "$PLIST_PATH" 2>/dev/null \
				|| launchctl unload "$PLIST_PATH" 2>/dev/null \
				|| true
		fi
	fi
}

wait_service_unloaded() {
	local svc_target="$1"
	local max_tries="${2:-16}"
	local check_legacy="${3:-0}"
	local tries=0
	while [ "$tries" -lt "$max_tries" ]; do
		if ! launchctl print "$svc_target" >/dev/null 2>&1; then
			if [ "$check_legacy" -ne 1 ] || ! launchctl list "$LABEL" >/dev/null 2>&1; then
				return 0
			fi
		fi
		tries=$((tries + 1))
		if [ "$tries" -lt "$max_tries" ]; then
			sleep 0.2
		fi
	done
	return 1
}

# ---------------------------------------------------------------------------
# Concurrent install/upgrade/uninstall mutex lock
# ---------------------------------------------------------------------------
acquire_install_lock() {
	local attempts=0 holder_pid="" stale_dir=""

	reject_symlink "$INSTALL_ROOT"
	install -d -m 0755 -- "$INSTALL_ROOT"
	reject_symlink "$LOCK_DIR"

	while [ "$attempts" -lt 2 ]; do
		if mkdir -- "$LOCK_DIR" 2>/dev/null; then
			LOCK_OWNED=1
			printf '%s\n' "$$" > "${LOCK_DIR}/pid"
			return 0
		fi

		sleep 0.2
		if [ ! -d "$LOCK_DIR" ]; then
			attempts=$((attempts + 1))
			continue
		fi

		holder_pid="$(tr -d ' \t\r\n' < "${LOCK_DIR}/pid" 2>/dev/null || true)"
		if is_positive_pid "$holder_pid"; then
			if kill -0 "$holder_pid" 2>/dev/null; then
				die "another install-macos.sh process (PID ${holder_pid}) is currently running (lock: ${LOCK_DIR})"
			fi
			stale_dir="${INSTALL_ROOT}/.install.lock.stale.$$"
			if mv -- "$LOCK_DIR" "$stale_dir" 2>/dev/null; then
				rm -rf -- "$stale_dir" 2>/dev/null || true
				warn "removed stale install lock left by dead PID ${holder_pid}"
			fi
		else
			sleep 0.5
			holder_pid="$(tr -d ' \t\r\n' < "${LOCK_DIR}/pid" 2>/dev/null || true)"
			if is_positive_pid "$holder_pid" && kill -0 "$holder_pid" 2>/dev/null; then
				die "another install-macos.sh process (PID ${holder_pid}) is currently running (lock: ${LOCK_DIR})"
			fi
			if [ -n "$(find "$LOCK_DIR" -maxdepth 0 -mmin +1 2>/dev/null || true)" ]; then
				stale_dir="${INSTALL_ROOT}/.install.lock.stale.$$"
				if mv -- "$LOCK_DIR" "$stale_dir" 2>/dev/null; then
					rm -rf -- "$stale_dir" 2>/dev/null || true
					warn "removed stale install lock without active PID"
				fi
			else
				die "another install-macos.sh operation is currently in progress (lock: ${LOCK_DIR})"
			fi
		fi
		attempts=$((attempts + 1))
	done

	die "failed to acquire install lock (${LOCK_DIR}); another operation may be in progress"
}

release_install_lock() {
	if [ "${LOCK_OWNED:-0}" -eq 1 ]; then
		rm -f -- "${LOCK_DIR}/pid" 2>/dev/null || true
		rmdir -- "$LOCK_DIR" 2>/dev/null || true
		LOCK_OWNED=0
	fi
}

# ---------------------------------------------------------------------------
# Subcommands: --status and --uninstall
# ---------------------------------------------------------------------------
do_status() {
	local uid_num domain_target svc_target
	uid_num="$(id -u)"
	domain_target="gui/${uid_num}"
	svc_target="${domain_target}/${LABEL}"

	printf '=== monitor-agent macOS status ===\n'
	printf 'Label:        %s\n' "$LABEL"
	printf 'Install dir:  %s\n' "$INSTALL_ROOT"
	printf 'Plist:        %s\n' "$PLIST_PATH"
	printf 'Log file:     %s\n' "$LOG_FILE"

	if [ -x "$BIN_PATH" ]; then
		printf 'Binary:       installed (%s)\n' "$(file -b -- "$BIN_PATH" 2>/dev/null || printf 'present')"
	else
		printf 'Binary:       not installed\n'
	fi

	if [ -f "$ENV_FILE" ]; then
		local srv tok itv ifc ins
		srv="$(read_env_var "$ENV_FILE" "MONITOR_SERVER")"
		tok="$(read_env_var "$ENV_FILE" "MONITOR_TOKEN")"
		itv="$(read_env_var "$ENV_FILE" "MONITOR_INTERVAL")"
		ifc="$(read_env_var "$ENV_FILE" "MONITOR_IFACE")"
		ins="$(read_env_var "$ENV_FILE" "MONITOR_INSECURE")"
		printf 'Hub URL:      %s\n' "${srv:-<unset>}"
		if [ -n "$tok" ]; then
			printf 'Token:        configured (hidden, %s chars)\n' "${#tok}"
		else
			printf 'Token:        <unset>\n'
		fi
		printf 'Interval:     %ss\n' "${itv:-1}"
		printf 'Interfaces:   %s\n' "${ifc:-<default auto>}"
		if [ "$ins" = "1" ]; then
			printf 'Insecure:     yes\n'
		else
			printf 'Insecure:     no\n'
		fi
	else
		printf 'Config:       %s not found\n' "$ENV_FILE"
	fi

	printf '\n--- launchd (%s) ---\n' "$svc_target"
	local print_out="" running=0
	if print_out="$(launchctl print "$svc_target" 2>/dev/null)" && [ -n "$print_out" ]; then
		local state pid last_exit
		state="$(launchctl_print_field "$print_out" "state")"
		pid="$(launchctl_print_field "$print_out" "pid")"
		last_exit="$(launchctl_print_field "$print_out" "last exit code")"
		if ! is_positive_pid "$pid"; then
			pid=""
		fi
		printf 'Loaded:       yes\n'
		printf 'State:        %s\n' "${state:-unknown}"
		printf 'PID:          %s\n' "${pid:-none}"
		[ -z "$last_exit" ] || printf 'Last exit:    %s\n' "$last_exit"
		if [ -n "$pid" ] && { [ "$state" = "running" ] || [ -z "$state" ]; }; then
			running=1
		fi
	elif print_out="$(launchctl list "$LABEL" 2>/dev/null)" && [ -n "$print_out" ]; then
		local pid
		pid="$(launchctl_list_pid "$print_out")"
		if ! is_positive_pid "$pid"; then
			pid=""
		fi
		printf 'Loaded:       yes (legacy session)\n'
		if [ -n "$pid" ]; then
			printf 'State:        running\n'
		else
			printf 'State:        not running\n'
		fi
		printf 'PID:          %s\n' "${pid:-none}"
		if [ -n "$pid" ]; then
			running=1
		fi
	else
		printf 'Loaded:       no\n'
	fi

	printf '\n--- recent log (%s) ---\n' "$LOG_FILE"
	if [ -f "$LOG_FILE" ]; then
		tail -n 20 -- "$LOG_FILE" || true
	else
		printf '(no log file yet)\n'
	fi

	[ "$running" -eq 1 ]
}

do_uninstall() {
	local uid_num domain_target svc_target was_legacy=0
	uid_num="$(id -u)"
	domain_target="gui/${uid_num}"
	svc_target="${domain_target}/${LABEL}"

	reject_managed_symlinks
	trap cleanup EXIT
	trap 'exit 1' HUP INT TERM
	acquire_install_lock

	if ! launchctl print "$svc_target" >/dev/null 2>&1 && launchctl list "$LABEL" >/dev/null 2>&1; then
		was_legacy=1
	fi

	info "unloading LaunchAgent ${LABEL}..."
	bootout_service "$domain_target" "$svc_target"
	if ! wait_service_unloaded "$svc_target" 16 "$was_legacy"; then
		warn "LaunchAgent ${LABEL} did not finish unloading within 3s; continuing cleanup"
	fi

	rm -f -- "$PLIST_PATH" "${PLIST_PATH}".install-* 2>/dev/null || true
	rm -f -- "$BIN_PATH" "${BIN_PATH}.old" "$ENV_FILE" "$RUN_SCRIPT" 2>/dev/null || true
	rm -rf -- "${INSTALL_ROOT}"/.install-* "${INSTALL_ROOT}"/.install.lock.stale.* 2>/dev/null || true

	release_install_lock
	if [ -d "$INSTALL_ROOT" ] && [ ! -L "$INSTALL_ROOT" ]; then
		if ! rmdir -- "$INSTALL_ROOT" 2>/dev/null; then
			warn "${INSTALL_ROOT} is not empty and was left in place"
		fi
	fi

	info "monitor-agent uninstalled"
	if [ -f "$LOG_FILE" ]; then
		info "log file preserved at ${LOG_FILE} (remove manually with: rm -f \"${LOG_FILE}\")"
	fi
}

# ---------------------------------------------------------------------------
# Cleanup trap
# ---------------------------------------------------------------------------
cleanup() {
	if [ -n "${PLIST_STAGE:-}" ]; then
		rm -f -- "$PLIST_STAGE" 2>/dev/null || true
	fi
	if [ -n "${STAGE_DIR:-}" ]; then
		rm -rf -- "$STAGE_DIR" 2>/dev/null || true
	fi
	release_install_lock
	if [ -d "$INSTALL_ROOT" ] && [ ! -L "$INSTALL_ROOT" ]; then
		rmdir -- "$INSTALL_ROOT" 2>/dev/null || true
	fi
}

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------
SERVER=""
TOKEN=""
TOKEN_FROM_CLI=0
REGISTER_KEY=""
REGISTER_KEY_FROM_CLI=0
NODE_NAME=""
REPO="$DEFAULT_REPO"
VERSION="latest"
INTERVAL=""
IFACE=""
IFACE_SET=0
INSECURE=0
INSECURE_SET=0
BINARY=""
EXPECTED_SHA256=""
PUBKEY="$DEFAULT_SIGNING_PUBKEY"
ACTION="install"

while [ $# -gt 0 ]; do
	case "$1" in
	--server | --token | --register-key | --register | --name | --repo | --version | --interval | --iface | --binary | --sha256 | --pubkey)
		[ $# -ge 2 ] || die_usage "$1 requires a value"
		;;
	esac
	case "$1" in
	--server) SERVER="$2"; shift 2 ;;
	--token) TOKEN="$2"; TOKEN_FROM_CLI=1; shift 2 ;;
	--register-key | --register) REGISTER_KEY="$2"; REGISTER_KEY_FROM_CLI=1; shift 2 ;;
	--name) NODE_NAME="$2"; shift 2 ;;
	--repo) REPO="$2"; shift 2 ;;
	--version) VERSION="$2"; shift 2 ;;
	--interval) INTERVAL="$2"; shift 2 ;;
	--iface) IFACE="$2"; IFACE_SET=1; shift 2 ;;
	--insecure) INSECURE=1; INSECURE_SET=1; shift ;;
	--binary) BINARY="$2"; shift 2 ;;
	--sha256) EXPECTED_SHA256="$2"; shift 2 ;;
	--pubkey) PUBKEY="$2"; shift 2 ;;
	--upgrade) ACTION="upgrade"; shift ;;
	--status) ACTION="status"; shift ;;
	--uninstall) ACTION="uninstall"; shift ;;
	-h | --help) usage; exit 0 ;;
	*) die_usage "unknown option: $1 (use --help for usage)" ;;
	esac
done

# ---------------------------------------------------------------------------
# Environment guardrails
# ---------------------------------------------------------------------------
if [ "$(uname -s)" != "Darwin" ]; then
	die "install-macos.sh is for macOS (Darwin) only; detected $(uname -s)"
fi

if [ "$(id -u)" -eq 0 ]; then
	die "do not run install-macos.sh with sudo/root; macOS LaunchAgent runs under your own user account (~/monitor-agent/)"
fi

if [ -z "${HOME:-}" ] || [ ! -d "$HOME" ] || has_ctrl_chars "$HOME"; then
	die "invalid HOME directory: ${HOME:-<unset>}"
fi
case "$HOME" in
/*) ;;
*) die "HOME must be an absolute path: ${HOME}" ;;
esac

case "$ACTION" in
status)
	do_status
	exit $?
	;;
uninstall)
	do_uninstall
	exit 0
	;;
esac

reject_managed_symlinks

# ---------------------------------------------------------------------------
# Upgrade / Install argument validation
# ---------------------------------------------------------------------------
if [ "$ACTION" = "upgrade" ]; then
	if [ "$TOKEN_FROM_CLI" -eq 1 ] || [ "$REGISTER_KEY_FROM_CLI" -eq 1 ]; then
		die_usage "--upgrade reuses credentials from ${ENV_FILE}; do not pass --token or --register-key"
	fi
	if [ -n "$NODE_NAME" ]; then
		die_usage "--name cannot be used with --upgrade"
	fi
	TOKEN="$(read_env_var "$ENV_FILE" "MONITOR_TOKEN")"
	if [ -z "$SERVER" ]; then
		SERVER="$(read_env_var "$ENV_FILE" "MONITOR_SERVER")"
	fi
	if [ "$INSECURE_SET" -eq 0 ] && [ "$(read_env_var "$ENV_FILE" "MONITOR_INSECURE")" = "1" ]; then
		INSECURE=1
		warn "keeping --insecure from previous installation"
	fi
	if [ -z "$SERVER" ] || [ -z "$TOKEN" ]; then
		die_usage "no existing installation found in ${ENV_FILE}; run a full install with --server and --token (or --register-key)"
	fi
else
	if [ "$TOKEN_FROM_CLI" -eq 0 ] && [ -n "${MONITOR_TOKEN:-}" ]; then
		TOKEN="${MONITOR_TOKEN:-}"
	fi
	if [ "$REGISTER_KEY_FROM_CLI" -eq 0 ] && [ -n "${MONITOR_REGISTER_KEY:-}" ]; then
		REGISTER_KEY="${MONITOR_REGISTER_KEY:-}"
	fi
fi

if [ -n "$TOKEN" ] && [ -n "$REGISTER_KEY" ]; then
	die_usage "specify either --token (or MONITOR_TOKEN) or --register-key (or MONITOR_REGISTER_KEY), not both"
fi

if [ -z "$SERVER" ] || { [ -z "$TOKEN" ] && [ -z "$REGISTER_KEY" ]; }; then
	usage >&2
	exit 2
fi

if [ -n "$NODE_NAME" ] && [ -z "$REGISTER_KEY" ]; then
	die_usage "--name applies only with --register-key"
fi

if has_ctrl_chars "$SERVER"; then
	die_usage "--server must not contain control characters or newlines"
fi
case "$SERVER" in
*' '*) die_usage "--server must not contain spaces" ;;
esac
if [ -n "$TOKEN" ] && has_ctrl_chars "$TOKEN"; then
	die_usage "--token must not contain control characters or newlines"
fi
if [ -n "$REGISTER_KEY" ] && has_ctrl_chars "$REGISTER_KEY"; then
	die_usage "--register-key must not contain control characters or newlines"
fi
if [ -n "$NODE_NAME" ] && has_ctrl_chars "$NODE_NAME"; then
	die_usage "--name must not contain control characters or newlines"
fi

if [ -n "$BINARY" ]; then
	[ -f "$BINARY" ] || die_usage "--binary file not found: ${BINARY}"
else
	validate_repo "$REPO" || die_usage "invalid --repo '${REPO}' (expected owner/repo)"
	validate_version "$VERSION" || die_usage "invalid --version '${VERSION}'"
fi

if [ -n "$EXPECTED_SHA256" ]; then
	validate_hex64 "$EXPECTED_SHA256" || die_usage "--sha256 must be a 64-character hexadecimal SHA-256 digest"
	EXPECTED_SHA256="$(to_lower "$EXPECTED_SHA256")"
fi

# Interval: preserve previous install if omitted, else default to 1.
if [ -z "$INTERVAL" ]; then
	INTERVAL="$(read_env_var "$ENV_FILE" "MONITOR_INTERVAL")"
	if [ -n "$INTERVAL" ]; then
		info "keeping --interval ${INTERVAL} from previous install"
	else
		INTERVAL="1"
	fi
fi
case "$INTERVAL" in
"" | *[!0-9]*) die_usage "--interval must be an integer between 1 and 3600" ;;
esac
if [ "$INTERVAL" -lt 1 ] || [ "$INTERVAL" -gt 3600 ]; then
	die_usage "--interval must be between 1 and 3600"
fi

# Interfaces: preserve previous install if omitted; --iface '' clears it.
if [ "$IFACE_SET" -eq 0 ]; then
	IFACE="$(read_env_var "$ENV_FILE" "MONITOR_IFACE")"
	if [ -n "$IFACE" ]; then
		info "keeping --iface ${IFACE} from previous install"
	fi
elif [ -n "$IFACE" ]; then
	case ",${IFACE}," in
	*[!A-Za-z0-9._,-]* | *,-,* | *,--*)
		die_usage "--iface takes comma-separated full interface names (optionally prefixed with '-'), not: ${IFACE}"
		;;
	esac
fi

# Normalize and validate Hub URL (matches monitor-agent src/main.rs ws_url/is_loopback).
if [ "$INSECURE" -eq 1 ]; then
	DEFAULT_SCHEME="http"
else
	DEFAULT_SCHEME="https"
fi

case "$SERVER" in
*://*) SERVER="$(lower_scheme "$SERVER")" ;;
*) SERVER="${DEFAULT_SCHEME}://${SERVER}" ;;
esac

AUTHORITY="${SERVER#*://}"
AUTHORITY="${AUTHORITY%%/*}"
case "$AUTHORITY" in
*@*) die_usage "--server URL must not contain '@' (userinfo is not permitted)" ;;
esac

HOST="$AUTHORITY"
case "$HOST" in
"["*)
	HOST="${HOST#\[}"
	HOST="${HOST%%]*}"
	;;
*)
	HOST="${HOST%%:*}"
	;;
esac

LOCAL_HOST=0
case "$HOST" in
localhost | ::1) LOCAL_HOST=1 ;;
*[!0-9.]* | *.*.*.*.*) LOCAL_HOST=0 ;;
127.[0-9]*.[0-9]*.[0-9]*) LOCAL_HOST=1 ;;
*) LOCAL_HOST=0 ;;
esac

case "$SERVER" in
https://*) ;;
http://*)
	if [ "$LOCAL_HOST" -ne 1 ]; then
		if [ "$INSECURE" -ne 1 ]; then
			die_usage "refusing plaintext http:// to remote Hub (${SERVER}); use https:// or pass --insecure"
		fi
		warn "--insecure enabled over plain HTTP to ${SERVER}; token and metrics travel in the clear"
	fi
	;;
*)
	die_usage "--server URL must start with https:// or http:// (got: ${SERVER})"
	;;
esac

# ---------------------------------------------------------------------------
# Stage directory, lock acquisition, & binary acquisition + verification
# ---------------------------------------------------------------------------
ARCH="$(detect_arch)"
ASSET_NAME="monitor-agent-${ARCH}"

trap cleanup EXIT
trap 'exit 1' HUP INT TERM

acquire_install_lock
reject_managed_symlinks

install -d -m 0755 -- "$PLIST_DIR"
install -d -m 0755 -- "$LOG_DIR"

# Pre-create log file with 0600 permissions (instead of launchd's default 0644) and reject symlinks.
reject_symlink "$LOG_FILE"
if [ -e "$LOG_FILE" ] && [ ! -f "$LOG_FILE" ]; then
	die "log path exists and is not a regular file: ${LOG_FILE}"
fi
(
	umask 077
	: >> "$LOG_FILE"
)
chmod -- 0600 "$LOG_FILE"

# Clean stale staging artifacts older than 24 hours.
find "$INSTALL_ROOT" -maxdepth 1 -name '.install-*' -mmin +1440 -exec rm -rf -- {} \; 2>/dev/null || true
find "$INSTALL_ROOT" -maxdepth 1 -name '.install.lock.stale.*' -mmin +1440 -exec rm -rf -- {} \; 2>/dev/null || true
find "$PLIST_DIR" -maxdepth 1 -name "${LABEL}.plist.install-*" -mmin +1440 -exec rm -f -- {} \; 2>/dev/null || true

STAGE_DIR="$(mktemp -d "${INSTALL_ROOT}/.install-XXXXXX")"
TMP_BIN="${STAGE_DIR}/monitor-agent"

if [ -n "$BINARY" ]; then
	info "staging local binary ${BINARY} (${ARCH})"
	cp -- "$BINARY" "$TMP_BIN"
	if [ -n "$EXPECTED_SHA256" ]; then
		verify_sha256 "$TMP_BIN" "$EXPECTED_SHA256"
	fi
	if [ -n "$PUBKEY" ]; then
		[ -f "${BINARY}.sig" ] || die "signature file not found: ${BINARY}.sig"
		cp -- "${BINARY}.sig" "${STAGE_DIR}/local.sig"
		verify_ed25519_sig "$TMP_BIN" "${STAGE_DIR}/local.sig" "$PUBKEY"
	fi
	verify_macho "$TMP_BIN" "$ARCH" "$BINARY"
else
	if [ "$VERSION" = "latest" ]; then
		RELEASE_BASE="https://github.com/${REPO}/releases/latest/download"
	else
		RELEASE_BASE="https://github.com/${REPO}/releases/download/${VERSION}"
	fi
	BIN_URL="${RELEASE_BASE}/${ASSET_NAME}"
	SHA_URL="${RELEASE_BASE}/sha256sums.txt"
	SIG_URL="${RELEASE_BASE}/${ASSET_NAME}.sig"

	info "downloading ${ASSET_NAME} from ${REPO} (${VERSION})"
	download_file "$BIN_URL" "$TMP_BIN" "$ASSET_NAME"

	if [ -n "$EXPECTED_SHA256" ]; then
		verify_sha256 "$TMP_BIN" "$EXPECTED_SHA256"
	else
		SHA_FILE="${STAGE_DIR}/sha256sums.txt"
		info "downloading sha256sums.txt"
		download_file "$SHA_URL" "$SHA_FILE" "sha256sums.txt"
		SHA_FROM_FILE="$(awk -v target="$ASSET_NAME" '
			{
				sub(/\r$/, "")
			}
			NF == 2 {
				name = $2
				sub(/^\*/, "", name)
				sub(/^\.\//, "", name)
				if (name == target) {
					print tolower($1)
					exit
				}
			}
		' "$SHA_FILE")"
		[ -n "$SHA_FROM_FILE" ] || die "sha256sums.txt does not contain an entry for ${ASSET_NAME}"
		verify_sha256 "$TMP_BIN" "$SHA_FROM_FILE"
	fi

	if [ -n "$PUBKEY" ]; then
		SIG_FILE="${STAGE_DIR}/${ASSET_NAME}.sig"
		info "downloading ${ASSET_NAME}.sig"
		download_file "$SIG_URL" "$SIG_FILE" "${ASSET_NAME}.sig"
		verify_ed25519_sig "$TMP_BIN" "$SIG_FILE" "$PUBKEY"
	fi

	verify_macho "$TMP_BIN" "$ARCH" "$ASSET_NAME"
fi

# Strip quarantine xattr if the local binary was downloaded via a browser.
xattr -d com.apple.quarantine "$TMP_BIN" 2>/dev/null || true
chmod -- 0755 "$TMP_BIN"

# ---------------------------------------------------------------------------
# Registration (after binary is verified, before stopping any running agent)
# ---------------------------------------------------------------------------
if [ -z "$TOKEN" ]; then
	TOKEN="$(register_node "$SERVER" "$REGISTER_KEY" "$NODE_NAME")"
	if [ -z "$TOKEN" ] || has_ctrl_chars "$TOKEN"; then
		die "registration returned an invalid token"
	fi
fi

# ---------------------------------------------------------------------------
# Stage agent.env (0600), run.sh (0755), and LaunchAgent plist (0644)
# ---------------------------------------------------------------------------
(
	umask 077
	{
		printf 'MONITOR_SERVER=%s\n' "$(sh_quote "$SERVER")"
		printf 'MONITOR_TOKEN=%s\n' "$(sh_quote "$TOKEN")"
		printf 'MONITOR_INTERVAL=%s\n' "$(sh_quote "$INTERVAL")"
		if [ -n "$IFACE" ]; then
			printf 'MONITOR_IFACE=%s\n' "$(sh_quote "$IFACE")"
		fi
		if [ "$INSECURE" -eq 1 ]; then
			printf 'MONITOR_INSECURE=%s\n' "$(sh_quote "1")"
		fi
	} > "${STAGE_DIR}/agent.env"
)
chmod -- 0600 "${STAGE_DIR}/agent.env"

QUOTED_ENV_FILE="$(sh_quote "$ENV_FILE")"
QUOTED_BIN_PATH="$(sh_quote "$BIN_PATH")"

cat > "${STAGE_DIR}/run.sh" <<EOF
#!/bin/sh
# Managed by install-macos.sh. Loads credentials from 0600 agent.env and execs monitor-agent.
# Absolute paths are hardcoded so launchd's minimal environment and PATH never break startup.
set -eu

ENV_FILE=${QUOTED_ENV_FILE}
BIN_PATH=${QUOTED_BIN_PATH}

[ -f "\$ENV_FILE" ] || { echo "missing \$ENV_FILE" >&2; exit 1; }
# shellcheck disable=SC1090
. "\$ENV_FILE"

: "\${MONITOR_SERVER:?MONITOR_SERVER is not set in \$ENV_FILE}"
: "\${MONITOR_TOKEN:?MONITOR_TOKEN is not set in \$ENV_FILE}"

export MONITOR_SERVER MONITOR_TOKEN

set -- --interval "\${MONITOR_INTERVAL:-1}"
if [ -n "\${MONITOR_IFACE:-}" ]; then
	set -- "\$@" --iface "\$MONITOR_IFACE"
fi
if [ "\${MONITOR_INSECURE:-0}" = "1" ]; then
	set -- "\$@" --insecure
fi

exec "\$BIN_PATH" "\$@"
EOF
chmod -- 0755 "${STAGE_DIR}/run.sh"

PLIST_STAGE="$(mktemp "${PLIST_DIR}/${LABEL}.plist.install-XXXXXX")"
ESCAPED_LABEL="$(xml_escape "$LABEL")"
ESCAPED_RUN_SCRIPT="$(xml_escape "$RUN_SCRIPT")"
ESCAPED_LOG_FILE="$(xml_escape "$LOG_FILE")"

cat > "$PLIST_STAGE" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>${ESCAPED_LABEL}</string>
	<key>ProgramArguments</key>
	<array>
		<string>/bin/sh</string>
		<string>${ESCAPED_RUN_SCRIPT}</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ThrottleInterval</key>
	<integer>10</integer>
	<key>StandardOutPath</key>
	<string>${ESCAPED_LOG_FILE}</string>
	<key>StandardErrorPath</key>
	<string>${ESCAPED_LOG_FILE}</string>
	<key>ProcessType</key>
	<string>Background</string>
</dict>
</plist>
EOF
chmod -- 0644 "$PLIST_STAGE"

if command -v plutil >/dev/null 2>&1; then
	plutil -lint -- "$PLIST_STAGE" >/dev/null || die "generated LaunchAgent plist failed plutil validation"
fi

# Re-verify none of the managed paths were replaced with symlinks before backup & cutover.
reject_managed_symlinks

# Preserve previous installation artifacts for automatic rollback if cutover or startup fails.
HAD_PREV_BIN=0
if [ -f "$BIN_PATH" ] && [ ! -f "${BIN_PATH}.old" ]; then
	ln -- "$BIN_PATH" "${STAGE_DIR}/old" 2>/dev/null || cp -- "$BIN_PATH" "${STAGE_DIR}/old"
	HAD_PREV_BIN=1
elif [ -f "${BIN_PATH}.old" ]; then
	HAD_PREV_BIN=1
fi

if [ -f "$ENV_FILE" ]; then
	( umask 077 && cp -- "$ENV_FILE" "${STAGE_DIR}/agent.env.old" )
	chmod -- 0600 "${STAGE_DIR}/agent.env.old"
fi
if [ -f "$RUN_SCRIPT" ]; then
	cp -- "$RUN_SCRIPT" "${STAGE_DIR}/run.sh.old"
	chmod -- 0755 "${STAGE_DIR}/run.sh.old"
fi
if [ -f "$PLIST_PATH" ]; then
	cp -- "$PLIST_PATH" "${STAGE_DIR}/plist.old"
	chmod -- 0644 "${STAGE_DIR}/plist.old"
fi

# ---------------------------------------------------------------------------
# Atomic cutover & LaunchAgent load (with rollback on startup failure)
# ---------------------------------------------------------------------------
UID_NUM="$(id -u)"
DOMAIN_TARGET="gui/${UID_NUM}"
SVC_TARGET="${DOMAIN_TARGET}/${LABEL}"

trap '' HUP INT QUIT TERM TSTP PIPE
set +e

SVC_LOADED=0
SVC_STATE=""
SVC_PID=""
SVC_LAST_EXIT=""
LAUNCH_METHOD=""
USED_FORCE_KICKSTART=0
OBSERVED_PID=""
STARTED_PID=""
REJECT_PIDS=""
ALLOW_LEGACY=0

add_reject_pid() {
	local p="${1:-}"
	is_positive_pid "$p" || return 0
	case " ${REJECT_PIDS} " in
	*" ${p} "*) return 0 ;;
	esac
	if [ -n "$REJECT_PIDS" ]; then
		REJECT_PIDS="${REJECT_PIDS} ${p}"
	else
		REJECT_PIDS="$p"
	fi
}

pid_is_rejected() {
	local p="${1:-}"
	[ -n "$REJECT_PIDS" ] || return 1
	case " ${REJECT_PIDS} " in
	*" ${p} "*) return 0 ;;
	esac
	return 1
}

# Queries launchd state into SVC_LOADED, SVC_STATE, SVC_PID, and SVC_LAST_EXIT.
query_launchd_service() {
	local allow_legacy="${1:-0}"
	local out="" state="" pid="" last_exit=""

	SVC_LOADED=0
	SVC_STATE=""
	SVC_PID=""
	SVC_LAST_EXIT=""

	if out="$(launchctl print "$SVC_TARGET" 2>/dev/null)" && [ -n "$out" ]; then
		SVC_LOADED=1
		state="$(launchctl_print_field "$out" "state")"
		pid="$(launchctl_print_field "$out" "pid")"
		last_exit="$(launchctl_print_field "$out" "last exit code")"
		SVC_STATE="$state"
		SVC_LAST_EXIT="$last_exit"
		if is_positive_pid "$pid"; then
			SVC_PID="$pid"
		fi
		return 0
	fi

	if [ "$allow_legacy" -eq 1 ]; then
		if out="$(launchctl list "$LABEL" 2>/dev/null)" && [ -n "$out" ]; then
			SVC_LOADED=1
			pid="$(launchctl_list_pid "$out")"
			if is_positive_pid "$pid"; then
				SVC_PID="$pid"
				SVC_STATE="running"
			else
				SVC_STATE="not running"
			fi
			return 0
		fi
	fi

	return 1
}

# Returns 0 when the last queried launchd state shows an active process (not in REJECT_PIDS).
service_is_running() {
	[ "$SVC_LOADED" -eq 1 ] || return 1
	if [ -n "$SVC_STATE" ] && [ "$SVC_STATE" != "running" ]; then
		return 1
	fi
	is_positive_pid "$SVC_PID" || return 1
	if pid_is_rejected "$SVC_PID"; then
		return 1
	fi
	return 0
}

# Exact user-scoped process fallback (via ENVIRON, no awk -v or regex matching) for legacy load-only sessions.
find_running_bin_pid() {
	ps -u "$UID_NUM" -o pid=,args= 2>/dev/null | \
		TARGET_BIN="$BIN_PATH" SELF_PID="$$" REJECT_PID_LIST="$REJECT_PIDS" awk '
		BEGIN {
			bin = ENVIRON["TARGET_BIN"]
			self = ENVIRON["SELF_PID"]
			n = split(ENVIRON["REJECT_PID_LIST"], arr, /[[:space:]]+/)
			for (i = 1; i <= n; i++) {
				if (arr[i] != "") rejected[arr[i]] = 1
			}
		}
		{
			pid = $1
			if (pid == self || (pid in rejected)) next
			line = $0
			sub(/^[[:space:]]*[0-9]+[[:space:]]+/, "", line)
			if (line == bin || index(line, bin " ") == 1) {
				print pid
				exit
			}
		}
	'
}

# Loads the plist via bootstrap (preferred; RunAtLoad=true starts the service immediately
# without triggering ThrottleInterval via kickstart -k), or falls back cleanly.
start_launchd_service() {
	local tries=0
	LAUNCH_METHOD=""
	USED_FORCE_KICKSTART=0

	launchctl enable "$SVC_TARGET" 2>/dev/null || true

	while [ "$tries" -lt 4 ]; do
		if launchctl bootstrap "$DOMAIN_TARGET" "$PLIST_PATH" 2>/dev/null; then
			LAUNCH_METHOD="bootstrap"
			return 0
		fi
		tries=$((tries + 1))
		if [ "$tries" -lt 4 ]; then
			sleep 0.3
		fi
	done

	# Only use kickstart -k if bootout could not unload the previous job and it is still
	# loaded in gui/<uid>, so we must force-restart the old instance onto the new files.
	if query_launchd_service 0; then
		# Re-capture latest running PID right before kickstart -k so even a KeepAlive-respawned
		# old-binary PID is rejected during the subsequent health check.
		add_reject_pid "$OLD_PID"
		add_reject_pid "$SVC_PID"
		LAUNCH_METHOD="already-loaded"
		USED_FORCE_KICKSTART=1
		warn "LaunchAgent ${LABEL} remained loaded after bootout; forcing restart via kickstart -k"
		if ! launchctl kickstart -k "$SVC_TARGET" 2>/dev/null; then
			warn "launchctl kickstart -k ${SVC_TARGET} failed"
			return 1
		fi
		return 0
	fi

	# Fallback for headless/SSH sessions where gui/<uid> bootstrap may be unavailable.
	if launchctl load -w "$PLIST_PATH" 2>/dev/null; then
		LAUNCH_METHOD="load"
		return 0
	fi

	return 1
}

check_running_pid() {
	OBSERVED_PID=""
	if query_launchd_service "$ALLOW_LEGACY"; then
		if service_is_running; then
			OBSERVED_PID="$SVC_PID"
			return 0
		fi
		return 1
	fi
	if [ "$ALLOW_LEGACY" -eq 1 ]; then
		local bin_pid=""
		bin_pid="$(find_running_bin_pid)"
		if is_positive_pid "$bin_pid"; then
			OBSERVED_PID="$bin_pid"
			return 0
		fi
	fi
	return 1
}

wait_for_running_pid() {
	local max_tries="${1:-6}"
	local tries=0
	STARTED_PID=""
	while [ "$tries" -lt "$max_tries" ]; do
		if check_running_pid; then
			STARTED_PID="$OBSERVED_PID"
			return 0
		fi
		tries=$((tries + 1))
		if [ "$tries" -lt "$max_tries" ]; then
			sleep 0.2
		fi
	done
	return 1
}

# Record any currently loaded service before teardown so reinstall/upgrade waits cleanly.
OLD_LOADED=0
OLD_LEGACY=0
OLD_PID=""
if query_launchd_service 0; then
	OLD_LOADED=1
	OLD_PID="$SVC_PID"
elif query_launchd_service 1; then
	OLD_LOADED=1
	OLD_LEGACY=1
	OLD_PID="$SVC_PID"
fi

UNLOADED=1
if [ "$OLD_LOADED" -eq 1 ] || [ -f "$PLIST_PATH" ]; then
	bootout_service "$DOMAIN_TARGET" "$SVC_TARGET"
	if ! wait_service_unloaded "$SVC_TARGET" 16 "$OLD_LEGACY"; then
		UNLOADED=0
		warn "existing LaunchAgent ${LABEL} did not finish unloading within 3s; continuing"
	fi
fi

rollback_and_fail() {
	local reason="$1"
	local rb_legacy=0
	if [ "${LAUNCH_METHOD:-}" = "load" ] || [ "${OLD_LEGACY:-0}" -eq 1 ]; then
		rb_legacy=1
	fi

	# Always unload the failed/throttled job first so no broken LaunchAgent keeps crash-looping.
	bootout_service "$DOMAIN_TARGET" "$SVC_TARGET"
	wait_service_unloaded "$SVC_TARGET" 11 "$rb_legacy" || true

	if [ "$HAD_PREV_BIN" -eq 1 ]; then
		if [ -f "${BIN_PATH}.old" ]; then
			mv -f -- "${BIN_PATH}.old" "$BIN_PATH" 2>/dev/null || true
		fi
		if [ -f "${STAGE_DIR}/agent.env.old" ]; then
			mv -f -- "${STAGE_DIR}/agent.env.old" "$ENV_FILE" 2>/dev/null || true
			chmod -- 0600 "$ENV_FILE" 2>/dev/null || true
		fi
		if [ -f "${STAGE_DIR}/run.sh.old" ]; then
			mv -f -- "${STAGE_DIR}/run.sh.old" "$RUN_SCRIPT" 2>/dev/null || true
			chmod -- 0755 "$RUN_SCRIPT" 2>/dev/null || true
		fi
		if [ -f "${STAGE_DIR}/plist.old" ]; then
			mv -f -- "${STAGE_DIR}/plist.old" "$PLIST_PATH" 2>/dev/null || true
			chmod -- 0644 "$PLIST_PATH" 2>/dev/null || true
		fi

		STARTED_PID=""
		OLD_PID=""
		REJECT_PIDS=""
		if [ -f "$PLIST_PATH" ] && start_launchd_service; then
			ALLOW_LEGACY=0
			if [ "$LAUNCH_METHOD" = "load" ]; then
				ALLOW_LEGACY=1
			fi
			if ! wait_for_running_pid 6; then
				if [ "$USED_FORCE_KICKSTART" -ne 1 ]; then
					if ! launchctl kickstart "$SVC_TARGET" 2>/dev/null; then
						if [ "$LAUNCH_METHOD" = "load" ]; then
							launchctl start "$LABEL" 2>/dev/null || true
						fi
					fi
					wait_for_running_pid 6 || true
				fi
			fi
		fi

		if is_positive_pid "$STARTED_PID"; then
			printf '[monitor-agent] error: %s; restored previous installation and restarted service (PID %s)\n' "$reason" "$STARTED_PID" >&2
		else
			printf '[monitor-agent] error: %s; restored previous installation (failed to confirm service restart)\n' "$reason" >&2
		fi
	else
		rm -f -- "$PLIST_PATH" "$BIN_PATH" "$ENV_FILE" "$RUN_SCRIPT" 2>/dev/null || true
		if [ -d "$INSTALL_ROOT" ] && [ ! -L "$INSTALL_ROOT" ]; then
			rmdir -- "$INSTALL_ROOT" 2>/dev/null || true
		fi
		printf '[monitor-agent] error: %s; unloaded LaunchAgent and cleaned up failed installation files\n' "$reason" >&2
	fi
	printf '[monitor-agent] inspect logs with: tail -n 30 "%s"\n' "$LOG_FILE" >&2
	exit 1
}

if ! {
	{ [ ! -f "${STAGE_DIR}/old" ] || mv -f -- "${STAGE_DIR}/old" "${BIN_PATH}.old"; } &&
	mv -f -- "$TMP_BIN" "$BIN_PATH" &&
	mv -f -- "${STAGE_DIR}/agent.env" "$ENV_FILE" &&
	mv -f -- "${STAGE_DIR}/run.sh" "$RUN_SCRIPT" &&
	mv -f -- "$PLIST_STAGE" "$PLIST_PATH"
}; then
	rollback_and_fail "failed to move staged files into place"
fi
PLIST_STAGE=""

REJECT_PIDS=""
if [ "$UNLOADED" -ne 1 ]; then
	add_reject_pid "$OLD_PID"
fi

if ! start_launchd_service; then
	rollback_and_fail "failed to load LaunchAgent ${LABEL}"
fi

ALLOW_LEGACY=0
if [ "$LAUNCH_METHOD" = "load" ]; then
	ALLOW_LEGACY=1
fi

# Wait briefly (~1s) for RunAtLoad=true to spawn the new process.
# Avoid unconditional kickstart -k, which SIGTERMs the fresh RunAtLoad process and
# forces launchd to wait out ThrottleInterval=10s.
STARTED_PID=""
if ! wait_for_running_pid 6; then
	if [ "$USED_FORCE_KICKSTART" -eq 1 ]; then
		# Rare fallback where bootout failed and kickstart -k restarted an already-loaded job.
		if [ "$SVC_STATE" = "spawn scheduled" ]; then
			wait_for_running_pid 56 || true
		fi
	elif [ "$SVC_STATE" = "spawn scheduled" ] && [ -n "$SVC_LAST_EXIT" ] && [ "$SVC_LAST_EXIT" != "(never exited)" ]; then
		# RunAtLoad already spawned the new binary and it exited immediately.
		:
	else
		# Edge case: bootstrap/load succeeded without immediately starting the process.
		# Kickstart WITHOUT -k starts a stopped job without killing a newly spawned one.
		if ! launchctl kickstart "$SVC_TARGET" 2>/dev/null; then
			if [ "$LAUNCH_METHOD" = "load" ]; then
				launchctl start "$LABEL" 2>/dev/null || true
			fi
		fi
		wait_for_running_pid 6 || true
	fi
fi

# Stability health check: verify the same new process stays alive (did not crash shortly after launch).
HEALTHY=0
if is_positive_pid "$STARTED_PID"; then
	sleep 2
	if check_running_pid && [ "$OBSERVED_PID" = "$STARTED_PID" ]; then
		HEALTHY=1
	fi
fi

if [ "$HEALTHY" -ne 1 ]; then
	rollback_and_fail "LaunchAgent ${LABEL} did not stay running after startup"
fi

rm -f -- "${BIN_PATH}.old"
info "monitor-agent installed and running (${ARCH})"
info "  Binary:      ${BIN_PATH}"
info "  Config:      ${ENV_FILE} (0600)"
info "  LaunchAgent: ${PLIST_PATH}"
info "  Log file:    ${LOG_FILE}"
info "Follow logs:   tail -f \"${LOG_FILE}\""
info "Check status:  install-macos.sh --status"
