#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
# Emit a macOS development LaunchAgent. No installation or service changes.
set -eu
umask 077
if [ "$(uname -s)" != Darwin ] || [ "$(id -u)" -eq 0 ] || [ "$#" -ne 0 ]; then
    echo "Run on macOS as the login user, without arguments." >&2
    exit 1
fi
case "$HOME" in
    /*) ;;
    *) echo "Expected an absolute home directory." >&2; exit 1 ;;
esac

root="$HOME/Library/Application Support/Nomvium/Resolver"
file=$(mktemp "${TMPDIR:-/tmp}/nomvium-agent.XXXXXXXX")
trap 'unlink "$file"' EXIT
/usr/bin/plutil -create xml1 "$file"
insert() {
    /usr/bin/plutil -insert "$@" "$file"
}
insert Label -string org.nomvium.resolver
insert ProgramArguments -array
index=0
for arg in "$root/nomvium-resolver" serve -unbound "$root/unbound" \
    -port 15553 -recursive -refresh 24h -domains-url \
    'light=https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt'; do
    insert "ProgramArguments.$index" -string "$arg"
    index=$((index + 1))
done
insert KeepAlive -bool YES
insert RunAtLoad -bool YES
insert ThrottleInterval -integer 300
insert Umask -integer 63
insert StandardOutPath -string "$root/status.log"
insert StandardErrorPath -string "$root/events.log"
/usr/bin/plutil -lint -s "$file"
cat "$file"
