# Nomvium commissioning on the first Bootweave VM

**Design for review · 2026-12-13** · [#71](https://github.com/gonz0w/nomvium/issues/71)
under [#24](https://github.com/gonz0w/nomvium/issues/24).
Cam selected separate protected per-instance media for the site policy, initial
catalog and administrator verifier. The operator retains the administrator
secret under [model A](admin-access-decision.md). The delivery mechanism below
is proposed. The installed [commission gate](../../../internal/adminauth/commission.go)
stays closed. No private media, credential or target was created for this review.

## Operator outcome and scope

The first installation should produce an offline OpenBSD 8.0/amd64 BIOS VM with one
administrator and a generation-one manual catalog bound to exactly the assigned
private zones. A failed or interrupted attempt leaves the target out of service
for inspection. DNS, feed updates and management listeners stay stopped during
commissioning. The [appliance requirements](bootweave-appliance-requirements.md)
also require installed resolution, filtering, private publication and restart.
Those later observations remain mandatory for #71 and #73.

## Reconcile the two package sources before building media

| Boundary | Merged package | Stock-backend working source | Required integration |
| --- | --- | --- | --- |
| Native closure | [Recipe](../../../packaging/openbsd/Makefile) requires the local patched NSD package. | The [stock checkpoint](https://github.com/gonz0w/nomvium/issues/71#issuecomment-6563868182) uses base NSD and adds a foreground resolver owner. | Port the stock paths, owner and dependencies together. Preserve main's SDK preflight, tagged builds, stage checks and cancellation fixes. Verify the built package against its actual base and loader. |
| Commissioning | [Public contract](../../../packaging/openbsd/commissioning.json) covers nonroot management enrollment. Publication has a separate [Recovery ledger](../../../packaging/openbsd/README.md#initial-publication-ledger-source-6580). | The expanded draft also describes offline filter seed preparation, first load and restart. | Keep those lifecycle steps separate. A management checkpoint cannot satisfy them. Never mix either package with the other's contract, even if the filenames match. |
| Installer entry | The [packing list](../../../packaging/openbsd/PLIST) includes the no-argument setup transport. Its installed admission refuses. | The older package-only adapter passes `setup=None` and omits the fresh-target consumer key. | Bind the [setup entry](../../../cmd/nomvium-setup/channel.go) to the original installer, per-instance trust and actual placement lifetime. Do not select the nonroot commission command, feed worker, or publisher as the privileged entry. |

Use [Bootweave's shipped builder](https://github.com/gonz0w/bootweave/blob/304b6dc2c058af43d89306082c9a69433e8d03cd/tools/stock_site.py)
with independently authenticated package bytes, expected digests, trust domains,
the exact root package, an independently pinned consumer public key for a fresh
target and the reviewed setup declaration. Bind that declaration to the owning
package, canonical libexec path, built executable digest and empty argument list.
Keep the bootstrap generic. The [shipped hook](https://github.com/gonz0w/bootweave/blob/304b6dc2c058af43d89306082c9a69433e8d03cd/installer/stock/install.site)
refuses an empty setup path before package installation. Verify the signed
companion and package trust separately.

## Private inputs and target custody

Reserve the boot and companion drives for the [stock installer](https://github.com/gonz0w/bootweave/blob/304b6dc2c058af43d89306082c9a69433e8d03cd/docs/configuration/stock-install.md).
The [companion reader](https://github.com/gonz0w/bootweave/blob/304b6dc2c058af43d89306082c9a69433e8d03cd/src/stock_media.c)
uses `cd1c`. Propose a third read-only optical medium for this one installation.
The [single-disk check](https://github.com/gonz0w/bootweave/blob/304b6dc2c058af43d89306082c9a69433e8d03cd/src/stock_target.c)
permits optical names alongside the sole writable target. That check cannot
establish that the VM, ramdisk or chroot exposes a usable third drive.
Prove availability, exclusive access and read-only handling in a disposable VM
before adopting the transport. Never add a second writable disk as a fallback.

Keep the medium under the operator's access controls from preparation through
detachment. Read-only access prevents writes but supplies neither confidentiality
nor authenticity. Before placement, require a separately trusted binding of the
exact inputs to this installation, target and fresh instance. A digest or key
supplied only by that same medium cannot establish the binding. Reject missing,
substituted, stale, reused or ambiguous input. The binding, independent trust
source, one-use enforcement and safe device access from the chroot still need
review. Until then refuse before any Nomvium writes. Do not put any site data
in packages, setup arguments, environment, public site archives or logs.

Use only these existing management inputs. Validate all three together before
placement. Reject missing, duplicate, extra, linked or non-regular inputs,
size violations, malformed content and inconsistent identities. Consume the
validated bytes without reopening a caller-selected path.

| Input on protected media | Maximum bytes | Fixed target and ownership |
| --- | ---: | --- |
| Administrator verifier | 4,096 | `/var/db/nomvium-management/admin.verifier` · management UID · 0600 |
| Assigned-zone policy | 8,192 | `/etc/nomvium/owner.policy` · root · 0644 |
| Manual-only catalog | 65,536 | `/etc/nomvium/owner.initial` · root · 0644 |

The [verifier](admin-bootstrap-contract.md) and [owner policy](owner-review-source-contract.md)
must bind the same principal and policy reference. Require a fresh incarnation,
exact assigned zones and [manual provenance](operator-review-source-contract.md#trusted-initial-input).
Even an empty record set needs an explicit catalog. The existing policy and catalog
become locally readable on the installed target. Exclude secrets from both.
The installer creates the permanent empty management-owned 0600 lock locally
in the management-owned 0700 directory. Never import a lock, checkpoint,
pending file, grant or administrator secret.

## One supervised attempt

1. **Admit the original setup.** Require an authenticated installation,
   independently established live supervisor identity, original never-started
   target custody, verified executable, dedicated account and bounded resource
   profile. A descriptor number, root UID or empty path cannot supply these.
   The stock hook validates its root on descriptor 3 and closes that descriptor
   for the consumer. Only the setup process may use the private channel on 7.
2. **Receive the target.** Follow the shipped [supervisor exchange](https://github.com/gonz0w/bootweave/blob/304b6dc2c058af43d89306082c9a69433e8d03cd/src/stock_supervisor.c).
   Request once with `G`. Require `T` with exactly one held directory descriptor
   via SCM_RIGHTS. Reject truncation, extra rights, wrong target or lost
   custody. Compare the held root to the actual chroot and retain its identity
   through placement and readback. Never reopen a disk by name to recover it.
3. **Place inputs.** Enforce protected ancestry, exclusive creation, exact
   owner, type, link count and mode. Refuse existing state, next files or
   unexpected members. Check writes, sync files and directories, and verify
   held and named identities and exact bytes. Admit no other writer.
4. **Run management enrollment.** Keep the original root owner outside the
   child. Drop supplementary privileges and use the fixed nonroot management
   UID/GID. Close all unintended descriptors including target, input and grant
   handles before executing the [commission command](../../../cmd/nomvium-commission/main.go)
   with no arguments or input. Bound the attempt and capture only its fixed
   status. Require the original child's successful exit and cleanup, exactly
   `NOMVIUM-COMMISSION/1 PREPARED` plus LF, and durable generation-one readback
   against the same policy and catalog with no native acknowledgement or
   pending operation. A timeout or unknown wait blocks completion.
5. **Complete setup.** Recheck the held target and finish all authorized
   writes and required resource retirement before sending `C` once on the
   original channel. Require the matching `C` confirmation and clean channel
   closure. The supervisor separately verifies the original child and target
   release. The management result alone never authorizes completion of a
   profile that also requires publication or filter preparation.

On failure with possible effects, retain the partial disk, one-attempt marker
and last confirmed phase. Report uncertain outcomes explicitly. Never replay,
repair or delete state automatically. Detach and protect the private medium.
Use a newly admitted blank target and fresh inputs for a subsequent attempt.
Record only sanitized stage outcomes and public artifact identities.

## Acceptance tests before enabling the entry

| Case | Required observation |
| --- | --- |
| Package staging | A changed caller of identical length, truncation, empty contract or appended site data stops the build before archive creation. Valid public bytes pass. Keep private data out of diagnostics. |
| Real media and trust | Prove access from the actual setup context with two installer drives and one separate protected input. Swap the medium, replay it against another instance, supply only a self-declared pin, or remove it during validation. No placement may start. |
| Grant lifetime | Test standalone setup, missing channel, bad peer, wrong root, duplicate or truncated rights and lost supervisor. Require refusal, accounted descriptor retirement and no fallback. |
| Input boundaries | Exercise each limit and limit plus one, principal/reference mismatch, different zones, imported provenance, aliases and pre-existing state. Invalid input must never start commission. |
| Role and interruption | Observe actual IDs, groups and descriptor inventory. Interrupt placement, sync, rename, child wait and postcondition readback. Preserve partial or uncertain outcomes without retry or confirmation. |
| Completion loss | Drop the reply after durable writes or fail terminal cleanup. Keep the instance out of service even when management reported PREPARED. |
| Installed acceptance | With all installation media detached, cold boot and restart the same disk. Check independent private A answers, a protected name, blocked and allowed lookups, observed policy generation and controller-independent serving. Retain relink/checksum, cleanup and recovery evidence under #73. |

Portable checks cover package staging and the existing offline commands'
[enrollment failure paths](../../testing/operator-review.md). These include
staged readback and lost status output. They do not exercise an installer
channel, the actual role transition or target custody. Exact native limits,
the stock integration, authority for a privileged setup entry and all installed
observations remain outstanding.

## Consumer binding experiment for #71

Keep Bootweave's G/T/C bytes unchanged. The consumer requires two
independent inputs before requesting the target. First, a trusted launch
owner must retain the original supervisor endpoint and the expected
root identity for this attempt. Second, the private controller that owns
the fresh disk must authorize this specific live launch. Never infer the
first premise from a valid signature, descriptor number or self-report.

For the [bounded experiment](../../testing/filter80.md), use a fresh
in-memory Ed25519 signer in the host producer. Pin its public key once
over the original private VM console, outside all media. Bind one
unpredictable consumer challenge to the run's companion, boot kernel,
setup image, launch image, guest root device and inode, ordered catalog
and RPZ. Use a purpose-specific digest over fixed-width fields. Refuse
empty identities, malformed grants, substitution or reuse. The producer
recompiles the exact synthetic inputs, signs once, exits and cannot
authorize another attempt. Spend the host attempt before responding.
Use the original supervised clone only, without snapshots or retries.

An independently measured lab entry creates the private socket pair and
retains the peer and root through completion. It supplies the exact
consumer endpoint in memory. Check both target identities and place
only the already verified bytes, exclusively, with sync and readback.
Test wrong channel, replay, changed inputs and loss of acknowledgement.
The lab entry can write to its private serial console. Production setup
stdout is discarded by the stock hook. This experiment cannot establish
a return path or original launch custody inside the installer ramdisk.
No installed approval, package key, verifier or service is issued.

## Stock setup process boundary

For the next [native component check](../../testing/filter80.md), use the
pinned Bootweave package identity and setup functions unchanged. Verify
the signed test package, call its zero-argument member with the stock
environment, root descriptor closed and standard output and error discarded.
Retain the existing grant exchange on descriptor 7. The consumer uses a
bounded, nonblocking private tty00 exchange. Only the controller's fresh
public key, challenge and signature belong there. Restore terminal settings
on completion. Never accept a key from a package or the third CD.

The host must verify the launcher, hook and installed consumer before
authorizing a single attempt. Require the original root throughout, exact
child exit and both package identity checks. A grant acknowledgement alone
cannot qualify the hook. Missing confirmation preserves partial state.
A test package and test parent exercise this boundary independently of
the full installer. Do not invoke the stock bootstrap on an installed
kernel, forge RAMDISK_CD, or infer supervisor provenance from fd 7. On a
future actual installation the running ramdisk and the target's /bsd
are separate measurements. Full commissioning also requires the original
supervisor, stock child, authorized signed media and confirmed blank wd0.

## Binding the release site to the stock ramdisk

Before the site builder parses either archive, verify the exact two
[package inputs](../../../packaging/openbsd/README.md#fixed-package-closure)
against independent pins and native signify with the admitted public key.
Use the reviewed stock site builder to measure the owning setup member.
For final preparation, repeat assembly and give the stock ramdisk tool
that same site and the independently measured native supervisor. Its
media check must validate the signed stock and companion inputs and match
both candidate artifacts. Refuse on any discrepancy. This binds the
prepared inputs only. The running supervisor must still acquire the
confirmed blank target itself and retain custody through the original
stock child, setup and final release. See the
[component checks](../../testing/filter80.md#stock-package-phase-and-media-admission).

## One-use launch provider experiment

Scope this experiment to the [disposable component VM](../../testing/filter80.md#one-use-launch-proof).
The trusted host owns the measured base clone, boot lifetime and exclusive
serial session. It verifies the parent, setup, hook, running kernel and root
before authorizing synthetic placement. The test parent creates and retains
the original socket pair and root. The controller starts its issuer before
building the test member and links only a fresh public verification key
into that member. Neither a key from the site nor one offered by an arbitrary
console may replace it.

The measured parent commits a fresh endpoint tag digest on the private
console before starting the hook. It delivers the tag on the original
socket and relays one fresh consumer challenge to the host. The host
signs the independently measured assignment, tag digest, challenge and
second one-use controller key together. The assignment includes the fresh
companion identity, setup and hook hashes, kernel, root device and inode
and both recompiled seed digests. The consumer authenticates that proof on
the same stream it will use for the target grant. Only then may it open
the private console and require the same second key for the existing
assignment challenge. Spend the attempt even on failure. Reject early
rights, truncation, substituted pins, replay, loss of custody or drift.

This preamble requires a cooperating original parent. Stock Bootweave
304b6dc starts directly at G and cannot answer it. No preamble is sent to
that supervisor. The experiment relies on the measured parent owning
both endpoints before dispatch and on the controller excluding concurrent
writers, console injection, cloning and rollback. A tag cannot attest an
unknown parent or detect an arbitrary live relay. Production deployment
requires a reviewed original launch source at the actual installer entry.
Do not treat this experiment as management enrollment or daemon authority.

The opt-in [stock relay component](../../testing/filter80.md#stock-relay-component-on-a-clone)
tests the cooperating parent using the generic Bootweave research profile.
The default installer still starts with G. The component fixture supplies
neither the ramdisk's real target custody nor the installed service owner.

## Original installer custody experiment

Use only the separately tagged OpenBSD amd64 research member
`nomvium-lab-consumer`, selected by the signed lab site. The production
setup member and installed qualifications remain unchanged. Require the
actual opt-in stock supervisor, original install.site, RAMDISK_CD, the
confirmed blank wd0 and no other writable drive. A fresh build pins one
public launch key. The controller keeps the private half in memory for
one attempt. Losing it ends the attempt.

The public boot ISO system area carries three untrusted measurements in
its first sector. These are the prepared boot ramdisk, synthetic catalog
and synthetic RPZ digests. All remaining bytes in the sector must be zero.
The host verifies the boot media and payload readback before launch. It
measures the package member and hook independently and recompiles both
synthetic inputs. The controller signs those measurements with the
instance (digest of the one-use launch key), endpoint commitment and
consumer challenge. Its separate proof domain requires device zero and
inode two, the OpenBSD amd64 wd0a FFS root. Clone assignments still reject
device zero. Neither the selector nor the system area establishes trust.

After verifying both proofs, require G and the single root descriptor T
on the original socket. The first installed target had a root-owned
`/dev/rcd2c` character node with major 15 and minor 130. Require that
existing node for one read under the held root. Refuse missing or
mismatched nodes without creating or unlinking anything.
The third medium is read-only and contains only the fixed synthetic
fixture. Check its instance, bounded lengths, exact data digests and
zero padding. Close the descriptor and recheck custody before reporting the
observation. No site files, verifier or service configuration are placed.

The research member must exit 77 without C. A grant and a successful
read cannot attest to account enrollment, publication or filter preparation.
Require the supervisor's incomplete outcome, preserve the partial disk
and never boot it. Record the separate target kernel measurement when
available. The production path still needs the acceptance tests above.

### Interactive lab ramdisk and site checks

Only on the mounted disposable copy, after Bootweave checks the original
script and stages the overlay, run the [lab preparation helper](../../../tools/native/stock_ramdisk.py)
with isolated native Python (`-I -B -S`) in /build/prep. Require the
expected vnd0a mount, original script, patched child, opt-in supervisor
and selector links. This offline ISO supports only interactive install.
Remove the unused upgrade and autoinstall selectors and their original
script from that copy. Keep /install pointing to the supervisor and
preserve the measured child. Never edit the original bsd.rd or the
target filesystem with this helper.

Require at least 64 KiB of free blocks after assembly. This is a lab
budget for the 22,997-byte console table and temporary files. Verify the
re-embedded filesystem byte for byte. Check for write failures throughout
installation and read back the installed console settings. The free-space
check alone cannot qualify installation.

On the original authenticated channel, report the held grant, one closed
optical read, matching synthetic input and a final custody check in order.
A missing marker leaves the corresponding observation unconfirmed. No
marker grants enrollment or replaces the completion exchange.

### Protected management input experiment

For the separately approved management run only, extend the interactive
lab member after site verification. The private host creates a second
2,048-byte sector on cd2. It contains the instance, three big-endian
16-bit lengths, verifier, owner policy, empty canonical assigned-zone
catalog and zero padding. Use a new random disposable verifier with no
retained login secret. Bind the incarnation to the fresh launch key.
This small fixture exercises one synthetic zone. It cannot transport
general operator input at the production limits.

The [offline build](../../../tools/native/stock_lab_build.sh) receives only
the public anchor and the sector digest. Build the separate nonroot
member first. Embed its digest and the sector digest in the root lab
member so that both original proofs bind the measurements through the
setup hash. Verify the signed package and both members before launch.
Read both sectors on one descriptor only after G/T. Request exactly
2,048 bytes per read and recheck custody before each request. Refuse
short reads and errors without retry. Before requesting the private
sector, recheck custody and match the public instance, catalog, RPZ and
padding. Require the fixed `NV_STOCK_PUBLIC_MATCHED` marker and check
custody again. Keep the existing site checks after both reads and close.
Require canonical data,
matching identity, zone, provenance, instance, lengths and padding before
any placement. No input filenames or policy selectors come from the guest.

Only on the held new installation, require absent namespaces and role,
then use base useradd for a disabled nonlogin account with its own group
(UID/GID 27001). Require exclusive files and the local empty lock with the
owners and modes above, sync and check readback. Start the measured lab
child under those IDs with no additional privileges, unused stdin, fixed
environment, bounded status and deadline. It checks its identity and
descriptors and calls the real StartBootstrap and EnrollReviewState.
Require successful wait and the fixed PREPARED line followed by independent
generation-one readback with no pending attempt, acknowledgement or next
file. Retain any partial outcome. Never retry a mutated target.

This tests the management core independently of the shipped command's
admission gate. It does not qualify that command or the publication,
filter or installed resolver paths. Withhold C and keep the target out
of service while those prerequisites remain unmet.

### Continuous disposable handoff experiment

For #71 and #177 the separately selected `nomvium_handoff_lab` build
extends the management experiment on a fresh NIC-free wd0. The outcome
is a completed **lab** installation and guarded loopback DNS on that same
disk without media. No publisher, live identity, production qualification,
service installation, feed fetch or prior disk is admitted.

Require all original management checks. Bind the single synthetic source,
manual exception, private zone, network fixture and boot code through the
measured setup member. Compare the original producer's catalog and RPZ
against independent compilation with the verified management policy and
instance. A separate short-lived child in a new private filter root on
wd0 prepares and enrolls generation one. Check Prepared on reopen.
Verify the actual RPZ, boot material and management checkpoint before
completion. Retire the child and all writes while the grant is held.
Only this profile can acknowledge this combination. Require C, matching
reply, EOF, successful setup and supervisor exits, disk sync, halt and
verified teardown. Hold any uncertain target without boot or retry.

Boot only that completed disk with no media or NIC. Run the measured
lab driver from the single-user console. Use a loopback-only configuration
derived from the stock fragments and a synthetic NSD authority. Refuse
queries before activation. Reopen the same protected store without seed
creation. Require durable Loading before the nine fixed control operations
and Clean only after all responses. Reopen Clean without changing the
ledger on a second boot. Require the authoritative control, blocked name,
exception and protected name, known process retirement and verified halt.
Reject policy or artifact mismatch, stale or interrupted state, failed
control and missing completion evidence. This exercise tests neither
automatic service activation nor production target release.

### Automatic guarded DNS experiment

For #71 and #177 extend the continuous experiment only on another fresh,
offline, disposable installation. The explicit automatic lab build adds
a root-only OpenBSD rc.local entry last, exclusively, under the same
custody and readback checks. The manual build and installed production
commands retain their previous behavior. Only boot a completed disk.

Default multi-user boot must start the guarded service without media,
serial input or management. Check the kernel and installer measurements
before launching. Require loopback-only DNS, refusal before the nine
controls, Clean and correct blocked, exception and private answers after
login. Keep serving through kernel relink and repeat the blocked query.
The bounded lab observer then retires the daemons and halts the guest.
Require verified teardown, the same disk, matching next kernel and
unchanged Clean on two subsequent cold boots. Hold on any uncertainty.
This does not qualify an unattended deployment or authorize live service.

### Persistent guarded DNS experiment

For #71 and #177 use the automatic installation boundary on another
fresh NIC-free wd0. Give the persistent supervisor no test timer or
halt authority in its script. It must serve independently of management
and the optional lab observer. On a known resolver exit, reap it before
one replacement, recheck immutable inputs and the exact Clean ledger,
require REFUSED under the new guard and replay the fixed load. A second
exit, uncertain retirement, state change or invalid load stops the run.
Never repair interrupted publication by replaying it.

The separately selected observed build adds a disposable observer.
On each of three default boots, check the authoritative control, refusal
and activation, then sample blocked, exception and private answers for
at least 120 seconds through kernel relink. Request a controlled resolver
exit without asking the supervisor to restart. Require a new guarded load,
the identical Clean digest and all three answers within 60 seconds.
Sample again for at least 60 seconds. Reject any bad sample or gap over
15 seconds inside a window. Record the stop-to-recovery interval separately.
Require explicit teardown, same-disk continuity, relink continuity and
unchanged Clean on both restarts. The unobserved profile must contain
no automatic stop or halt. No production, network or soak acceptance.

### Resolver crash experiment

For #71 and #177 repeat the persistent lab experiment on a fresh,
NIC-free installation. In the explicit crash build only, an extra
parent owns the first foreground Unbound child. It accepts no PID,
path to an executable or signal from the observer. After the initial
window the observer requests one abrupt exit via a private marker.
Signal only that parent's unreaped child. Require a successful kill
request and kernel wait status confirming SIGKILL. Never treat a
numeric exit code alone as crash evidence.

Before replacement require observed loss of resolver service, a live
NSD control, the same immutable files and exact Clean ledger. Permit
one sequential replacement per boot. Require the fresh refusal guard
before loading. Preserve the persistent sampling windows, 15-second
gap bound, 60-second request-to-correct-group bound, two cold restarts
and halt checks. Report the gap including the explicit outage probe.
No power-loss, interrupted-write, redundant DNS or deployment claim.

### Repeated resolver crash experiment

For #71 and #177 the explicit repeated-crash lab profile permits
exactly two successive SIGKILL experiments per boot on a fresh
offline installation. Keep the single-crash profile limited to one.
Use distinct request, readiness and wait receipts for each generation.
Each launcher owns only its foreground resolver. Require the same
outage, retirement, authority, immutable-file, ledger and refusal
checks for both replacements. Stop on missing or ambiguous evidence.
No third replacement is permitted.

Require 120 seconds of correct sampling through relink and at least
60 seconds after each replacement before another request or shutdown.
Apply the 15-second sample gap and 60-second recovery limits separately.
Require all three windows on the initial boot and two cold restarts
with the same ledger and relink chain. Record each outage separately.
This bounded test grants no production or connected authority.

### Persistent recovery beyond two crashes

For #71 and #177 the unobserved persistent lab service must continue
after known resolver exits without a lifetime replacement count.
Reap the owned child, honor stop, delay 1, 2, 4 and then 8 seconds
per subsequent restart, and recheck stop, authority, configuration,
immutable measurements and the exact Clean ledger before a fresh
refusal guard and load. Hold on ambiguous wait, a responding previous
resolver, drift or failed activation. Do not retry failed setup.
Preserve the bounded controlled, single-crash and two-crash experiments.

Test the same recovery loop with a separate sustained observer on a
fresh isolated target. Inject four confirmed losses per boot with
distinct owned children and generation receipts. Require 120 seconds
of correct answers through relink and 60 seconds after each recovery.
Keep the 15-second sample gap and 60-second request-to-correct-group
bounds including backoff. Require two more cold boots, kernel and
ledger continuity, and verified teardown. Four injections bound only
the test. No production or uninterrupted service claim.

### Guarded DNS failover experiment

For #71 and #177 use a fresh offline installation and the continuing
recovery experiment with a separate failover build. Start a second
Unbound on loopback port 15354 with its own control socket. Require
the same measured policy, independent pre-load refusal, full guarded
activation and unchanged Clean state before serving. Keep NSD as
the authority only. A fixed unprivileged UDP listener on 127.0.0.1
port 15355 serves the three synthetic A questions. Try only the
admitted primary or the loaded standby. Never send a client to NSD.
On transport failure or refusal, try the standby within the same
client request. Do not cache or synthesize answers.

Use single-attempt client queries. Keep probing during all four
crashes per boot and require at least one complete correct standby
group during each confirmed primary outage, followed by correct
primary answers after renewed admission. Require a route receipt
for every client query, no failure, no retry by the client and no
gap over two whole guest seconds across the transition. Keep all
persistent window, custody, recovery, cold restart and teardown gates.
This tests sampled client continuity through primary crashes only.
Neither reboot downtime nor simultaneous backend losses are covered.

### Alternating active resolvers in the disposable lab

The separate observed `bidirectional` build starts both guarded resolvers
before publishing the loopback endpoint. An atomic root-owned route file
lists admitted backends in preference order. The survivor keeps serving
after a crash, including after the other backend rejoins. Only transport
loss or REFUSED permits a second attempt against an admitted alternate.
Unexpected policy answers remain visible to the witness. Each returning
backend must repeat refusal, full policy load, Clean ledger, immutable
input and direct three-answer checks before readmission.

The bounded observer requests four active losses (P, S, P, S) per boot.
Each launcher waits for its own child and probes that child's fixed port.
This is a lab experiment with one authority, front and host. It cannot
cover host downtime, loss of both resolvers or loss of the front.

### Cross-host guarded DNS research for #71 and #177

The explicitly requested offline experiment uses two independent fresh
installations. Each has a different one-use issuer, image, disk, kernel
chain and filter ledger. Installation stays NIC-free. Installed boots
add one private virtio link per guest, terminating on a separate Unix
stream in a private directory. No guest can reach the other guest, a
host network interface or a default route. Each static segment reuses
192.0.2.1 and 192.0.2.53 with fixed Ethernet neighbors. No bridge, TAP,
host forwarding, external resolver or live network is involved.

The separate `crosshost` builder profile runs one Unbound and one
independent fixture authority per guest. A privilege-dropped UDP relay
only accepts the three literal A questions from the fixed witness peer
after refusal, full activation, Clean ledger and direct policy checks.
A dedicated non-login serial channel accepts only the observer's ordered
crash and stop tokens. DNS input cannot request either operation.

A separate unprivileged lab front on ephemeral IPv4 loopback sends
requests over the two isolated links. On transport loss or REFUSED it
tries the other host once. A successful survivor stays preferred across
peer reactivation. The external single-attempt client stays alive during
guest teardown and boot. This design tests whole-guest failover, without
claiming redundancy of the front, client, physical host or site.
