# Explain a filter decision or serve DNS

Run from the repository root with the pinned Go toolchain. The offline preview
uses the [M3 compiler](../../docs/milestones/M3/PRD.md) to answer
“What would these lists block?” It reads no installed state, performs
no DNS lookups and never publishes changes. It keeps no query log.
Your terminal or shell can retain input and output.

## Try it with local files

```sh
sh tools/go.sh run ./tools/filter-preview -domains sample=tools/home-protection/domains.txt -protect gateway.example
```

At the prompt, enter one command per line.

```text
gateway.example
pixel.example
except pixel.example
check pixel.example ads.example
remove pixel.example
block new.example
rules
lists
reset
quit
```

The gateway stays protected. The exception clears the exact pixel trigger.
The supplied path still blocks at ads.example. Removing the exception
restores the original block. A manual rule replaces any previous manual
rule on the same name. A protected name stays protected even with a
manual block. Failed edits preserve the previous preview. Reset clears
all manual rules. Exit discards the session.

## Bring your own lists

```sh
sh tools/go.sh run ./tools/filter-preview -domains ads=domains.txt -hosts trackers=hosts.txt -zone office.example
```

Use up to eight local files with unique IDs of 1–32 lowercase ASCII
letters, digits or hyphens. Limit each to 16 MiB and the total to
64 MiB. Each must supply at least one usable name. Use one exact
domain per line or supported sink-address hosts rows. Unsupported
syntax such as Adblock rules rejects the entire input. See the
[feed grammar and limits](../../docs/milestones/M3/EDD.md).
With no files the preview uses two synthetic lists marked DEMO.

Repeat `-protect` for exact names and `-zone` for a zone and descendants.
The compiler always protects localhost, local and arpa. Supply your own
infrastructure protections explicitly. No installed inventory is imported.
The tool holds compiled data in memory and recompiles on each edit.
Up to 1,024 manual rules can be tried. Restart the offline preview to read changed files.

## Read the results

BLOCK identifies an exact trigger. PASS means this name has no effective
trigger in the preview. It says nothing about reachability or observed DNS.
Supply up to 16 names in lookup order to check an alias path. The tool
reports each step and the first block without discovering aliases.
`lists` shows source fingerprints, raw name counts including duplicates,
the preview revision, active block count and catalog fingerprint.
The revision is local to this session.

For a single path, append the names after all flags. For repeated checks
pipe commands on standard input. Invalid batch commands exit nonzero.
A successful lookup exits zero for either decision.

```sh
sh tools/go.sh run ./tools/filter-preview -domains sample=tools/home-protection/domains.txt news.example pixel.example
```

## Serve DNS

For a persistent per-user development instance, see
[Run the resolver at Mac login](mac-agent.md). The LaunchAgent uses
the same port as the foreground command. Run one at a time.

Use an ordinary account and a trusted Unbound executable built with RPZ
support and `iter-scrub-cname` (tested with 1.26.3). Supply its
absolute path. From the checkout, run the following in one terminal. The
default demo forwards only to a second loopback Unbound process serving
the synthetic root. That process cannot query upstream servers. No service
installation or system DNS change is needed.

```sh
sh tools/go.sh build -o .tools/build/nomvium-resolver ./tools/filter-preview
.tools/build/nomvium-resolver serve -unbound "$(command -v unbound)" \
  -except pixel.example
```

Wait for Unbound to start. In another terminal, query the IPv4 loopback
listener over UDP or TCP. Expect NXDOMAIN, 2001:db8::10, 192.0.2.12 and
NXDOMAIN respectively.

```sh
dig @127.0.0.1 -p 15553 ads.example. A
dig @127.0.0.1 -p 15553 news.example. AAAA +tcp
dig @127.0.0.1 -p 15553 pixel.example. A
dig @127.0.0.1 -p 15553 alias.example. A
```

The demo blocks `alias.example` because it points to `ads.example`.
Try `chain.example` for two hops or `safe.example` for an allowed alias.
Unbound discards bundled addresses after a CNAME and checks each chased
name against the policy. This can require extra lookups. NXDOMAIN can
include the CNAME itself without returning the blocked address. An
exception on the alias leaves the target rule active. Exact parent
rules do not cover subdomains.

Stop with Ctrl-C before changing command-line options. Each start compiles
a fresh snapshot into a private temporary directory removed on normal
exit. Invalid input and a policy with zero blocks prevent startup.
Use `-port` to select another port from 1024 through 65535. Other local
users may query this listener. Query logging is disabled.

### Resolve public names

`-recursive` permits outbound DNS traffic to public servers and requires
a supplied file or HTTPS feed. The supplied sample uses synthetic
names. Replace it with your own list for everyday domains. For a quick
check, the extra rule below blocks example.net while example.org resolves.

```sh
.tools/build/nomvium-resolver serve -unbound "$(command -v unbound)" \
  -recursive -domains sample=tools/home-protection/domains.txt -block example.net
```

```sh
dig @127.0.0.1 -p 15553 example.net. A
dig @127.0.0.1 -p 15553 example.org. A +dnssec
```

Public recursion needs outbound IPv4 DNS on port 53. It uses a static
[IANA root trust anchor](https://www.iana.org/dnssec/files) for KSK-2024
(key tag 38696). Recheck it before a rollover. It does not update itself.
Use public test names only. `-protect` and `-zone` change filtering decisions
and provide no private DNS routing. This development tool has no DHCP
integration or installed policy effects. Keep it off the LAN
until native acceptance.

### Automatic blocklist updates

While `serve` runs, supplied files or HTTPS feeds are read at startup
and checked again 24 hours after each completed attempt. There is one
refresh at a time. The built-in demo has no sources to refresh.

For public feeds, set `FEED_URL` to a trusted, direct HTTPS plain-domain
list URL and run the following. Use `-hosts-url` for hosts format. Only
use public URLs without credentials or queries. Shell history and process
listings can show arguments.

```sh
.tools/build/nomvium-resolver serve -unbound "$(command -v unbound)" \
  -recursive -domains-url "ads=${FEED_URL:?set FEED_URL to a public HTTPS list}"
```

Use up to eight HTTPS sources together or up to eight local files.
The same syntax and size limits apply. HTTPS uses the system's configured
DNS servers for source lookup, requires public addresses, verifies TLS
and rejects redirects and compressed bodies. The minimum HTTPS interval
is 24 hours. Restarting starts a fresh fetch.

To try automatic updates without public traffic, start with a temporary
file and use the minimum local interval.

```sh
list=$(mktemp)
printf 'ads.example\n' > "$list"
echo "$list"
.tools/build/nomvium-resolver serve -unbound "$(command -v unbound)" \
  -domains "local=$list" -refresh 5s
```

In another terminal, query `alias.example` and `safe.example` as above.
Replace the contents of the printed file with `news.example` on its own
line. After the reload the first alias resolves and the second is blocked.
For larger lists, replace completed files by rename to avoid partial reads.

A failed fetch, invalid list or empty effective policy leaves the previous
rules in use. Unchanged rules skip reload. Changed rules trigger a full
Unbound reload, which clears cached answers and can briefly interrupt
queries. A private TXT record at `generation.nomvium.home.arpa.` confirms
which configuration is answering. If confirmation fails, the command stops.
The terminal reports the next check and any rejection. No service, timer
or persistent last-good copy survives exit. Restore working inputs before
restarting after a failure.
