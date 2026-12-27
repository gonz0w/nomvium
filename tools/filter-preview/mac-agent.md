# Run the development resolver at Mac login

This optional LaunchAgent runs the same [foreground resolver](README.md#serve-dns)
as the signed-in user. It listens on IPv4 loopback port 15553, starts again
at login and asks launchd to restart it after exit. It stops at logout.
It makes no system DNS changes. Keep other instances off this port.

The profile opts into public recursion and downloads
[HaGeZi Multi LIGHT](https://github.com/hagezi/dns-blocklists#light)
from raw.githubusercontent.com at startup and once every 24 hours
while running. Nomvium uses the plain-domain variant as exact names.
It does not expand a parent into all subdomains. Public DNS questions
can leave the Mac. Use public test names only.

## Install once

Use a normal account on macOS, the pinned Go toolchain and a trusted
Unbound build with RPZ and `iter-scrub-cname` support. Check that its
dynamic libraries will remain available after login. The LaunchAgent
uses copies of both executables outside the checkout. It does not upgrade
those copies when the source or the upstream Unbound release changes.

From the checkout, set `UNBOUND` to the absolute executable path.
Review the generated property list before loading it.

```sh
(
  set -eu
  umask 077
  test "$(id -u)" -ne 0
  test -x "${UNBOUND:?set UNBOUND to the trusted executable}"
  root="$HOME/Library/Application Support/Nomvium/Resolver"
  agent="$HOME/Library/LaunchAgents/org.nomvium.resolver.plist"
  test ! -e "$agent"
  test ! -L "$agent"
  mkdir -p "$HOME/Library/LaunchAgents" "$HOME/Library/Application Support/Nomvium"
  mkdir -m 700 "$root"
  sh tools/go.sh build -trimpath -o "$root/nomvium-resolver" ./tools/filter-preview
  install -m 700 "$UNBOUND" "$root/unbound"
  sh tools/filter-preview/mac-agent.sh > "$root/agent.plist"
  plutil -p "$root/agent.plist"
)
```

After checking the paths and feed, install the property list and load it.

```sh
root="$HOME/Library/Application Support/Nomvium/Resolver"
agent="$HOME/Library/LaunchAgents/org.nomvium.resolver.plist"
install -m 600 "$root/agent.plist" "$agent" && launchctl bootstrap "gui/$(id -u)" "$agent"
```

## Check the service

```sh
launchctl print "gui/$(id -u)/org.nomvium.resolver"
tail -n 5 "$HOME/Library/Application Support/Nomvium/Resolver/status.log"
tail -n 5 "$HOME/Library/Application Support/Nomvium/Resolver/events.log"
dig @127.0.0.1 -p 15553 example.org. A +dnssec
dig @127.0.0.1 -p 15553 stats.l.doubleclick.net. A +tcp
```

Check for a listening message, active count and next check time. The
first name should resolve. The second returns NXDOMAIN while listed.
Feed membership changes. Query logging is disabled. Status and event logs
are local files without automatic rotation.

If a refresh fails validation, the running process retains its previous
rules. A fresh start needs a successful download. No feed survives logout.
If startup fails, check network access and the event log. launchd throttles
repeated starts to a five-minute minimum interval. A changed feed reloads
Unbound and can briefly interrupt queries. The static DNSSEC trust anchor
still requires operator review before rollover.

## Stop or disable

Unload this job to stop it for the current login. To disable future starts,
move the property list outside LaunchAgents after unloading it.

```sh
launchctl bootout "gui/$(id -u)/org.nomvium.resolver"
mv -i "$HOME/Library/LaunchAgents/org.nomvium.resolver.plist" \
  "$HOME/Library/Application Support/Nomvium/Resolver/disabled.plist"
```

Retain the private directory for inspection or remove its files after
confirming the service is unloaded. This setup provides no native OpenBSD
qualification, privileged publication or household cutover.
