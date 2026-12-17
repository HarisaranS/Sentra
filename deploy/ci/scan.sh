#!/bin/sh
set -eu

binary=${SENTRA_BINARY:-./sentra}
target=${SENTRA_TARGET:-.}
mode=${SENTRA_SCAN_MODE:-fs}
report=${SENTRA_REPORT:-sentra-report.json}
gate=${SENTRA_BLOCK_FINDINGS:-true}

case "$mode" in
    fs|repo|rootfs|iac|kubernetes|image|archive|rpm|vm|mobile|sbom) ;;
    *) printf '%s\n' "Invalid Sentra CI scan mode." >&2; exit 2 ;;
esac
case "$gate" in
    true|false) ;;
    *) printf '%s\n' "SENTRA_BLOCK_FINDINGS must be true or false." >&2; exit 2 ;;
esac
if [ ! -x "$binary" ] || [ -d "$binary" ] || [ -d "$report" ]; then
    printf '%s\n' "Expected an executable Sentra binary and a report file path." >&2
    exit 2
fi
case "$binary" in
    */*) ;;
    *) binary=./"$binary" ;;
esac

set -- "$mode" --format json
if [ "$gate" = true ]; then
    set -- "$@" --fail-on-secret --fail-on-misconfig
fi
if [ -n "${SENTRA_DB:-}" ]; then
    set -- "$@" --db "$SENTRA_DB"
    if [ "$gate" = true ]; then
        set -- "$@" --fail-on-vulnerability
    fi
fi
if [ -n "${SENTRA_DB_TRUST:-}" ]; then
    set -- "$@" --db-release-policy "$SENTRA_DB_TRUST"
fi
if [ -n "${SENTRA_DB_MAX_AGE:-}" ]; then
    set -- "$@" --db-max-age "$SENTRA_DB_MAX_AGE"
fi
if [ -n "${SENTRA_VEX:-}" ]; then
    set -- "$@" --vex "$SENTRA_VEX"
fi
if [ -n "${SENTRA_SECRET_RULES:-}" ]; then
    set -- "$@" --secret-rules "$SENTRA_SECRET_RULES"
fi

temp=$(mktemp -- "${report}.tmp.XXXXXX")
trap 'rm -f -- "$temp"' EXIT
trap 'exit 2' HUP INT TERM
status=0
"$binary" "$@" -- "$target" >"$temp" || status=$?
case "$status" in
    0|1) mv -fT -- "$temp" "$report" ;;
esac
exit "$status"
