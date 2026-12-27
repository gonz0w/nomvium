# Explain a filter decision

Run from the repository root with the pinned Go toolchain. The preview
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
