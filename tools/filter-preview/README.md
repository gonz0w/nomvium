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
Up to 1,024 manual rules can be tried. Restart to read changed files.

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

Use an ordinary account and a trusted Unbound executable built with RPZ
support. Supply its absolute path. From the checkout, run the following
in one terminal. The default demo answers from a local root with outgoing
queries disabled. No service installation or system DNS change is needed.

```sh
sh tools/go.sh build -o .tools/build/nomvium-resolver ./tools/filter-preview
.tools/build/nomvium-resolver serve -unbound "$(command -v unbound)" \
  -except pixel.example -block alias.example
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

**Block aliases explicitly.** When a response contains both a CNAME and
its target address, Unbound can return both even when the target has a
block rule. The demo reproduces this if you omit `-block alias.example`.
Rules match exact names. A parent rule does not cover subdomains.

Stop with Ctrl-C before changing lists or options. Each start compiles
a fresh snapshot into a private temporary directory removed on normal
exit. Invalid input and a policy with zero blocks prevent startup.
Use `-port` to select another port from 1024 through 65535. Other local
users may query this listener. Query logging is disabled.

### Resolve public names

`-recursive` permits outbound DNS traffic to public servers and requires
a local `-domains` or `-hosts` file. The supplied sample uses synthetic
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
integration, live updates or installed policy effects. Keep it off the LAN
until native acceptance.
