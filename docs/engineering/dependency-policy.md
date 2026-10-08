# Dependency policy

Prefer OpenBSD base, Go standard library, a focused library, then an independently
managed native service with a clear boundary. Each dependency needs purpose,
owner, selected version/build, license and notices, OpenBSD evidence, transitive
cost, security maintenance, update plan and removal path. Significant changes
require an accepted ADR. Avoid frameworks introduced for anticipated future work.

Go/Python, ShellCheck, Gitleaks and PyYAML are development tooling. Pins derive from
the inspected EdgeWall foundation, with upstream artifact URLs and SHA-256 hashes.
No runtime Python/Node, database, broker, CDN or container infrastructure is
required by this foundation. HTMX must be locally served with reviewed version,
asset digest and license before UI implementation. Go has no external modules.

Unbound is the resolver candidate; NSD/BIND/Knot authoritative alternatives remain
under review. Base daemons are supplied by the selected OS: native evidence records
patch level, binary digest, build options and available modules. Documentation
for a newer upstream version does not establish support in an OpenBSD build.
Feed licenses, format capabilities, source authentication and redistribution
need independent review; a feed is untrusted policy input, not privileged config.
