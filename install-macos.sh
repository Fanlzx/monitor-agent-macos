#!/usr/bin/env bash
# Standalone macOS (LaunchAgent, non-root) installer for monitor-agent.
# Downloads verified macOS binaries from GitHub Releases and connects directly
# to an unmodified official monitor-probe/monitor Hub.
#
# Quick start:
#   curl -fsSL https://raw.githubusercontent.com/Fanlzx/monitor-agent-macos/main/install-macos.sh | bash -s -- \
#     --server https://hub.example.com --token <TOKEN>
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

One-line install:
  curl -fsSL https://raw.githubusercontent.com/${DEFAULT_REPO}/main/install-macos.sh | bash -s -- \\
    --server https://hub.example.com --token <TOKEN>

Options:
  --server <url>          Hub base URL, e.g. https://hub.example.com
  --token <token>         Node token from the Hub panel
  --register-key <key>    Batch registration key (calls POST <server>/api/agent/register)
                          Alias: --register <key>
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

Deployed files (current user only, no sudo):
  Binary:      ~/monitor-agent/monitor-agent (0755)
  Credentials: ~/monitor-agent/agent.env     (0600)
  Wrapper:     ~/monitor-agent/run.sh        (0755)
  LaunchAgent: ~/Library/LaunchAgents/${LABEL}.plist
  Log file:    ~/Library/Logs/monitor-agent.log
EOF
}

# ---------------------------------------------------------------------------
# Security, validation, and escaping helpers (macOS bash 3.2 safe)
# ---------------------------------------------------------------------------
to_lower() {
	printf '%s' "$1" | LC_ALL=C tr 'A-Z' 'a-z'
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

	magic="$(od -An -tx1 -N4 "$file" | tr -d ' \n\r\t')"
	if [ "$magic" != "cffaedfe" ]; then
		preview="$(head -n 1 "$file" | LC_ALL=C tr -cd '[:print:]' | cut -c1-160 || true)"
		die "${label} is not a 64-bit Mach-O executable (magic=${magic}, expected=cffaedfe): ${preview}"
	fi

	cpu="$(od -An -tx4 -j4 -N4 "$file" | tr -d ' \n\r\t')"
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
	actual="$(shasum -a 256 "$file" | awk '{print tolower($1)}')"
	if [ "$actual" != "$expected" ]; then
		die "SHA-256 mismatch for $(basename "$file"): expected ${expected}, got ${actual}"
	fi
	info "SHA-256 check passed (${actual})"
}

# Normalizes --pubkey (file path, inline PEM, or raw SPKI base64) into a PEM file.
prepare_pubkey_pem() {
	local input="$1" out_pem="$2" clean_b64
	if [ -f "$input" ]; then
		cp "$input" "$out_pem"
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
		[ -n "$candidate" ] && [ -x "$candidate" ] || continue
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
		die "Ed25519 signature verification failed for $(basename "$bin_file")"
	fi

	if command -v python3 >/dev/null 2>&1 && python3 -c "import cryptography" >/dev/null 2>&1; then
		if python3 - "$pub_pem" "$bin_file" "$sig_file" <<'PY'
import sys
from cryptography.hazmat.primitives.serialization import load_pem_public_key

pub_path, bin_path, sig_path = sys.argv[1:4]
with open(pub_path, "rb") as f:
    key = load_pem_public_key(f.read())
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
		die "Ed25519 signature verification failed for $(basename "$bin_file")"
	fi

	die "Ed25519 .sig verification requires OpenSSL 3+ (e.g. 'brew install openssl@3') or python3 'cryptography'; macOS /usr/bin/openssl is LibreSSL without -rawin support"
}

# Downloads a URL to a destination file with retries on transient cuts and 503/429.
download_file() {
	local url="$1" dest="$2" desc="$3"
	local tries=0 rc out code got why

	while :; do
		rc=0
		why=""
		out="$(curl -sSL --max-time 300 -w '%{http_code} %{size_download}' "$url" -o "$dest")" || rc=$?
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
		preview="$(head -n 1 "$dest" 2>/dev/null | LC_ALL=C tr -cd '[:print:]' | cut -c1-200 || true)"
		die "failed to download ${desc} (HTTP ${code}) from ${url}: ${preview}"
	fi
}

# Calls official monitor-probe/monitor POST /api/agent/register.
# Protocol (src/api.rs): plain-text node name on stdin, Authorization: Bearer <register_key>,
# optional X-Node-Token: <held_token> for idempotent re-runs; returns bare node token on HTTP 200.
register_node() {
	local server="$1" reg_key="$2" node_name="$3"
	local held="" cached="" reply="" code="" token=""

	if [ -f "$ENV_FILE" ]; then
		cached="$(read_env_var "$ENV_FILE" "MONITOR_SERVER")"
		if [ -n "$cached" ] && [ "$(lower_scheme "${cached%/}")" = "${server%/}" ]; then
			held="$(read_env_var "$ENV_FILE" "MONITOR_TOKEN")"
		fi
	fi

	info "registering ${node_name:-this Mac} with ${server%/}/api/agent/register" >&2
	reply="$(
		printf '%s' "$node_name" | curl -sS --max-time 30 -w '\n%{http_code}' \
			-H "Authorization: Bearer ${reg_key}" \
			-H "X-Node-Token: ${held}" \
			--data-binary @- \
			"${server%/}/api/agent/register"
	)" || die "registration request to ${server%/}/api/agent/register failed"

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
		printf 'Binary:       installed (%s)\n' "$(file -b "$BIN_PATH" 2>/dev/null || printf 'present')"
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
		printf 'Insecure:     %s\n' "$([ "$ins" = "1" ] && printf 'yes' || printf 'no')"
	else
		printf 'Config:       %s not found\n' "$ENV_FILE"
	fi

	printf '\n--- launchd (%s) ---\n' "$svc_target"
	local print_out="" running=0
	if print_out="$(launchctl print "$svc_target" 2>/dev/null)"; then
		local state pid last_exit
		state="$(printf '%s\n' "$print_out" | awk -F'= ' '/^[[:space:]]*state = / {print $2; exit}')"
		pid="$(printf '%s\n' "$print_out" | awk -F'= ' '/^[[:space:]]*pid = / {print $2; exit}')"
		last_exit="$(printf '%s\n' "$print_out" | awk -F'= ' '/^[[:space:]]*last exit code = / {print $2; exit}')"
		printf 'Loaded:       yes\n'
		printf 'State:        %s\n' "${state:-unknown}"
		printf 'PID:          %s\n' "${pid:-none}"
		[ -z "$last_exit" ] || printf 'Last exit:    %s\n' "$last_exit"
		if [ "$state" = "running" ] || [ -n "$pid" ]; then
			running=1
		fi
	else
		printf 'Loaded:       no\n'
	fi

	printf '\n--- recent log (%s) ---\n' "$LOG_FILE"
	if [ -f "$LOG_FILE" ]; then
		tail -n 20 "$LOG_FILE" || true
	else
		printf '(no log file yet)\n'
	fi

	[ "$running" -eq 1 ]
}

do_uninstall() {
	local uid_num
	uid_num="$(id -u)"

	info "unloading LaunchAgent ${LABEL}..."
	launchctl bootout "gui/${uid_num}/${LABEL}" 2>/dev/null \
		|| launchctl bootout "gui/${uid_num}" "$PLIST_PATH" 2>/dev/null \
		|| true
	launchctl unload "$PLIST_PATH" 2>/dev/null || true

	rm -f "$PLIST_PATH" "${PLIST_PATH}".install-* 2>/dev/null || true
	rm -f "$BIN_PATH" "${BIN_PATH}.old" "$ENV_FILE" "$RUN_SCRIPT" 2>/dev/null || true
	rm -rf "${INSTALL_ROOT}"/.install-* 2>/dev/null || true

	if [ -d "$INSTALL_ROOT" ]; then
		if ! rmdir "$INSTALL_ROOT" 2>/dev/null; then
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
		rm -f "$PLIST_STAGE" 2>/dev/null || true
	fi
	if [ -n "${STAGE_DIR:-}" ]; then
		rm -rf "$STAGE_DIR" 2>/dev/null || true
	fi
	if [ -d "$INSTALL_ROOT" ]; then
		rmdir "$INSTALL_ROOT" 2>/dev/null || true
	fi
}

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------
SERVER=""
TOKEN=""
REGISTER_KEY=""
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
	--token) TOKEN="$2"; shift 2 ;;
	--register-key | --register) REGISTER_KEY="$2"; shift 2 ;;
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

# ---------------------------------------------------------------------------
# Upgrade / Install argument validation
# ---------------------------------------------------------------------------
if [ "$ACTION" = "upgrade" ]; then
	if [ -n "$TOKEN" ] || [ -n "$REGISTER_KEY" ]; then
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
fi

if [ -n "$TOKEN" ] && [ -n "$REGISTER_KEY" ]; then
	die_usage "specify either --token or --register-key, not both"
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
# Stage directory & binary acquisition + verification
# ---------------------------------------------------------------------------
ARCH="$(detect_arch)"
ASSET_NAME="monitor-agent-${ARCH}"

install -d -m 0755 "$INSTALL_ROOT"
install -d -m 0755 "$PLIST_DIR"
install -d -m 0755 "$LOG_DIR"

# Clean stale staging artifacts older than 24 hours.
find "$INSTALL_ROOT" -maxdepth 1 -name '.install-*' -mmin +1440 -exec rm -rf {} \; 2>/dev/null || true
find "$PLIST_DIR" -maxdepth 1 -name "${LABEL}.plist.install-*" -mmin +1440 -exec rm -f {} \; 2>/dev/null || true

trap cleanup EXIT
trap 'exit 1' HUP INT TERM

STAGE_DIR="$(mktemp -d "${INSTALL_ROOT}/.install-XXXXXX")"
TMP_BIN="${STAGE_DIR}/monitor-agent"

if [ -n "$BINARY" ]; then
	info "staging local binary ${BINARY} (${ARCH})"
	cp "$BINARY" "$TMP_BIN"
	if [ -n "$EXPECTED_SHA256" ]; then
		verify_sha256 "$TMP_BIN" "$EXPECTED_SHA256"
	fi
	if [ -n "$PUBKEY" ]; then
		verify_ed25519_sig "$TMP_BIN" "${BINARY}.sig" "$PUBKEY"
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
			NF >= 2 {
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
chmod 0755 "$TMP_BIN"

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
chmod 0600 "${STAGE_DIR}/agent.env"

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
chmod 0755 "${STAGE_DIR}/run.sh"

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
chmod 0644 "$PLIST_STAGE"

if command -v plutil >/dev/null 2>&1; then
	plutil -lint "$PLIST_STAGE" >/dev/null || die "generated LaunchAgent plist failed plutil validation"
fi

# Preserve previous binary for automatic rollback if the new one fails to start.
if [ -f "$BIN_PATH" ] && [ ! -f "${BIN_PATH}.old" ]; then
	ln "$BIN_PATH" "${STAGE_DIR}/old" 2>/dev/null || cp "$BIN_PATH" "${STAGE_DIR}/old"
fi

# ---------------------------------------------------------------------------
# Atomic cutover & LaunchAgent load (with rollback on startup failure)
# ---------------------------------------------------------------------------
UID_NUM="$(id -u)"
DOMAIN_TARGET="gui/${UID_NUM}"
SVC_TARGET="${DOMAIN_TARGET}/${LABEL}"

trap '' HUP INT QUIT TERM TSTP PIPE
set +e

launchctl bootout "$SVC_TARGET" 2>/dev/null \
	|| launchctl bootout "$DOMAIN_TARGET" "$PLIST_PATH" 2>/dev/null \
	|| true
launchctl unload "$PLIST_PATH" 2>/dev/null || true

# Give launchd a moment to finish tearing down an existing instance before bootstrap.
SETTLE_TRIES=0
while [ "$SETTLE_TRIES" -lt 10 ]; do
	launchctl print "$SVC_TARGET" >/dev/null 2>&1 || break
	sleep 0.2
	SETTLE_TRIES=$((SETTLE_TRIES + 1))
done

rollback_and_fail() {
	local reason="$1"
	if [ -f "${BIN_PATH}.old" ]; then
		mv -f "${BIN_PATH}.old" "$BIN_PATH"
		launchctl bootstrap "$DOMAIN_TARGET" "$PLIST_PATH" 2>/dev/null \
			|| launchctl load -w "$PLIST_PATH" 2>/dev/null \
			|| true
		launchctl kickstart -k "$SVC_TARGET" 2>/dev/null || true
		printf '[monitor-agent] error: %s; restored previous binary and restarted service\n' "$reason" >&2
	else
		printf '[monitor-agent] error: %s\n' "$reason" >&2
	fi
	printf '[monitor-agent] inspect logs with: tail -n 30 "%s"\n' "$LOG_FILE" >&2
	exit 1
}

if ! {
	{ [ ! -f "${STAGE_DIR}/old" ] || mv -f "${STAGE_DIR}/old" "${BIN_PATH}.old"; } &&
	mv -f "$TMP_BIN" "$BIN_PATH" &&
	mv -f "${STAGE_DIR}/agent.env" "$ENV_FILE" &&
	mv -f "${STAGE_DIR}/run.sh" "$RUN_SCRIPT" &&
	mv -f "$PLIST_STAGE" "$PLIST_PATH"
}; then
	rollback_and_fail "failed to move staged files into place"
fi
PLIST_STAGE=""

launchctl enable "$SVC_TARGET" 2>/dev/null || true

BOOTSTRAPPED=0
BOOT_TRIES=0
while [ "$BOOT_TRIES" -lt 3 ]; do
	if launchctl bootstrap "$DOMAIN_TARGET" "$PLIST_PATH" 2>/dev/null; then
		BOOTSTRAPPED=1
		break
	fi
	sleep 0.5
	BOOT_TRIES=$((BOOT_TRIES + 1))
done

if [ "$BOOTSTRAPPED" -ne 1 ]; then
	# Fallback for headless/SSH sessions where gui/<uid> bootstrap may be unavailable.
	if launchctl load -w "$PLIST_PATH" 2>/dev/null; then
		BOOTSTRAPPED=1
	fi
fi

launchctl kickstart -k "$SVC_TARGET" 2>/dev/null || true

# Brief health check: verify the agent is loaded and running (or did not exit with error).
sleep 2
HEALTHY=0
PRINT_OUT="$(launchctl print "$SVC_TARGET" 2>/dev/null || true)"
if [ -n "$PRINT_OUT" ]; then
	STATE="$(printf '%s\n' "$PRINT_OUT" | awk -F'= ' '/^[[:space:]]*state = / {print $2; exit}')"
	PID="$(printf '%s\n' "$PRINT_OUT" | awk -F'= ' '/^[[:space:]]*pid = / {print $2; exit}')"
	if [ "$STATE" = "running" ] || [ -n "$PID" ]; then
		HEALTHY=1
	fi
elif pgrep -f "$BIN_PATH" >/dev/null 2>&1; then
	HEALTHY=1
fi

if [ "$HEALTHY" -ne 1 ]; then
	rollback_and_fail "LaunchAgent ${LABEL} did not stay running after startup"
fi

rm -f "${BIN_PATH}.old"
info "monitor-agent installed and running (${ARCH})"
info "  Binary:      ${BIN_PATH}"
info "  Config:      ${ENV_FILE} (0600)"
info "  LaunchAgent: ${PLIST_PATH}"
info "  Log file:    ${LOG_FILE}"
info "Follow logs:   tail -f \"${LOG_FILE}\""
info "Check status:  install-macos.sh --status"
