#!/bin/sh
set -eu

binary=${SENTRA_BINARY:-./sentra}
target=${SENTRA_TARGET:-.}
mode=${SENTRA_SCAN_MODE:-fs}
report=${SENTRA_REPORT:-sentra-report.json}
gate=${SENTRA_BLOCK_FINDINGS:-true}

case "$mode" in
    fs|repo|staged|changes|rootfs|iac|kubernetes|image|archive|rpm|vm|mobile|binary|sbom) ;;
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
if [ "$mode" = changes ]; then
    if [ -z "${SENTRA_GIT_FROM:-}" ]; then
        printf '%s\n' "Changes mode requires SENTRA_GIT_FROM." >&2
        exit 2
    fi
    set -- "$@" --from "$SENTRA_GIT_FROM" --to "${SENTRA_GIT_TO:-HEAD}"
fi
if [ -n "${SENTRA_IGNORE_FILE:-}" ]; then
    set -- "$@" --ignore-file "$SENTRA_IGNORE_FILE"
fi
if [ -n "${SENTRA_WAIVERS:-}" ]; then
    set -- "$@" --waivers "$SENTRA_WAIVERS"
fi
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
