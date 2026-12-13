#!/usr/bin/env bash
# Atomic scope exporter for clearwing egress-guard.
# Reads authorized scope targets (domains, IPv4/IPv6 addresses, or CIDRs) from
# a SQLite database and atomically swaps the target scope file.
#
# Refuses to write an empty allowlist unless --allow-empty is explicitly passed.

set -euo pipefail

DB_PATH=""
OUT_FILE=""
SQL_QUERY="SELECT target FROM scope_targets WHERE enabled = 1;"
ALLOW_EMPTY=0
DNSMASQ_PID_FILE=""

usage() {
    cat <<'EOF' >&2
Usage: export-scope.sh --db <sqlite_db> --out <scope_file> [options]

Options:
  --db <path>           Path to SQLite database (required)
  --out <path>          Destination scope allowlist file (required)
  --query <sql>         SQL query returning one target per row
                        (default: SELECT target FROM scope_targets WHERE enabled = 1;)
  --allow-empty         Permit writing an empty scope file (fail-closed by default)
  --reload-pid <path>   Optional dnsmasq PID file to SIGHUP after atomic swap
  -h, --help            Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --db)
            DB_PATH="${2:-}"
            shift 2
            ;;
        --out)
            OUT_FILE="${2:-}"
            shift 2
            ;;
        --query)
            SQL_QUERY="${2:-}"
            shift 2
            ;;
        --allow-empty)
            ALLOW_EMPTY=1
            shift
            ;;
        --reload-pid)
            DNSMASQ_PID_FILE="${2:-}"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "export-scope: unknown argument: $1" >&2
            usage
            exit 2
            ;;
    esac
done

if [[ -z "$DB_PATH" || -z "$OUT_FILE" ]]; then
    echo "export-scope: --db and --out are required" >&2
    usage
    exit 2
fi

if [[ ! -r "$DB_PATH" ]]; then
    echo "export-scope: database not readable: $DB_PATH" >&2
    exit 1
fi

OUT_DIR="$(dirname "$OUT_FILE")"
mkdir -p "$OUT_DIR"

TMP_FILE="$(mktemp "${OUT_DIR}/.scope-export.XXXXXX")"
cleanup() {
    rm -f "$TMP_FILE"
}
trap cleanup EXIT

# Query SQLite in read-only URI mode when possible, normalize whitespace, drop
# comments/blank lines, and deduplicate deterministically.
sqlite3 -readonly -batch -noheader "$DB_PATH" "$SQL_QUERY" \
    | sed -e 's/[[:space:]]//g' -e '/^$/d' -e '/^#/d' \
    | LC_ALL=C sort -u > "$TMP_FILE"

LINE_COUNT="$(wc -l < "$TMP_FILE" | tr -d '[:space:]')"
if [[ "$LINE_COUNT" -eq 0 && "$ALLOW_EMPTY" -ne 1 ]]; then
    echo "export-scope: refusing to overwrite '$OUT_FILE' with empty scope (pass --allow-empty to override)" >&2
    exit 1
fi

chmod 0644 "$TMP_FILE"
mv -f "$TMP_FILE" "$OUT_FILE"
trap - EXIT

if [[ -n "$DNSMASQ_PID_FILE" && -r "$DNSMASQ_PID_FILE" ]]; then
    PID="$(tr -d '[:space:]' < "$DNSMASQ_PID_FILE")"
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -HUP "$PID" || true
    fi
fi
