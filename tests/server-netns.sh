#!/usr/bin/env bash
set -euo pipefail

if (( EUID == 0 )); then
    printf 'Run this script as your usual user.\n' >&2
    exit 1
fi

case ${1:-} in
    offline|loopback) mode=$1; shift ;;
    *) printf 'Usage: bash tests/server-netns.sh offline|loopback COMMAND [ARG...]\n' >&2; exit 2 ;;
esac

exec /usr/bin/sudo -- /usr/bin/unshare --net -- /bin/sh -eu -c '
    PATH=/usr/sbin:/usr/bin:/sbin:/bin
    export PATH
    if [ "$1" = loopback ]; then
        ip link set dev lo up
    fi
    caller_path=$2
    shift 2
    exec /usr/bin/setpriv --reuid "$SUDO_UID" --regid "$SUDO_GID" --init-groups \
        --inh-caps=-all --ambient-caps=-all --bounding-set=-all --no-new-privs --reset-env -- \
        /usr/bin/env "PATH=$caller_path" "$@"
' sh "$mode" "$PATH" "$@"
