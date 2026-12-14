#!/bin/sh
# apt-retry.sh <apt-get arguments> runs `apt-get update`, then `apt-get <arguments>`.
# Retry both once if either fails. A repository change between requests can cause apt
# to reject an unverified download. Set options shared by both commands in APT_CONFIG
# or /etc/apt/apt.conf.d.
set -u
run() {
    # apt reuses a cached archive of the same name and size without hashing it.
    # A rebuild can keep both, so each attempt needs a fresh archive directory
    # with a partial directory writable by _apt.
    cache=$(mktemp -d) && chmod 755 "$cache" && mkdir "$cache/partial" || return 1
    chown _apt "$cache/partial" 2>/dev/null
    apt-get -o APT::Update::Error-Mode=any update &&
        apt-get -o Dir::Cache::archives="$cache" "$@"
    status=$?
    rm -rf "$cache"
    return "$status"
}
run "$@" && exit 0
echo "apt-retry: failed; trying once more" >&2
sleep "${APT_RETRY_DELAY:-2}"
run "$@"
