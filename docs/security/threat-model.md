# Nomvium security and trust boundaries

Status: Draft. Refine scoped abuse cases in each milestone EDD/TDD.

Protect resolution availability, native configuration, private namespace integrity,
source credentials, client privacy, management sessions and recovery history.
Threats include hostile LAN clients, unauthenticated administration, poisoned
policy feeds, malicious DHCP names, public-to-private rebinding, resource exhaustion,
compromised source credentials and crashes during publication.

## Management and native authority

Management runs unprivileged. Authenticate full pages, fragments and CLI contracts;
loopback is not authentication. Enforce bounded bodies/timeouts, permitted Host,
same-origin/CSRF protections for mutations, login throttling, session rotation,
bounded expiry and HttpOnly/SameSite cookies; Secure is required for HTTPS.
Bind management to loopback for initial development and use an operator-managed
tunnel. A remote management listener requires its own TLS/access design.

The native boundary validates caller identity and typed operation authority
independently. Use fixed executable paths/arguments, private directories, safe
opened files, controlled environment, bounded output/time and reaped children.
Reject arbitrary path/command/option input and socket substitution. Qualify actual
OpenBSD peer credentials and pledge/unveil with the Go runtime before claiming
confinement. HTTP handlers/templates cannot invoke a general privileged shell.

## Resolution and policy

Restrict recursion to declared private scopes; protect native control interfaces
from clients/WAN. Support IPv4/IPv6 TCP as well as UDP. DNSSEC authenticates DNS
data, not confidentiality or feed correctness. Authentic encrypted forwarding
requires certificate/name checks and an explicit privacy-preserving failure policy.
Local namespace/reverse misses remain local. Never silently disable validation.

Feeds, zone imports and source snapshots are bounded untrusted data. Preserve
provenance, require scoped destinations and defend feed retrieval against private
address/redirect access unless an explicitly authorized internal source permits it.
Constrain bytes, decoded size, time, records, syntax and candidate growth. Do not
automatically enable broad external RPZ redirects or destructive policy actions.
Manual overrides and local infrastructure protections need deterministic precedence.

Filtered answers must be distinguished from validated public answers; test AD/CD/DO
behavior, signed names and CNAME chains. DNS filtering cannot guarantee removal
of ads served from the same names as content or enforcement against arbitrary
encrypted DNS/VPN bypass. EdgeWall traffic enforcement is a separate future scope.

## Availability and privacy

Independently supervised DNS survives management process failure. Source expiry
and apply workers have explicit recovery contracts. Bounds on CPU, memory, jobs,
downloads, file descriptors and log writes protect serving under hostile load.
Full disks and blocked logging cannot block DNS. Collect aggregate metrics by
default; detailed query history is optional, bounded and protected. Never expose
tokens, source credentials or client inventories in public errors/evidence.

## Recovery abuse cases

Native tests cover candidate file tampering, wrong UID, unauthorized namespaces,
expired/replayed snapshots, collision attempts, malicious imports, feed poisoning,
publication interruption, failed rollback and clock shifts. Restoration validates
ownership, trust and current native generations before acknowledging success.
Backups may include secrets and require protected storage/explicit export handling.
