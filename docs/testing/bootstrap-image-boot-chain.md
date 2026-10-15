# Official image patch and reboot chain

Scope: disposable M1 research under [#177](https://github.com/gonz0w/nomvium/issues/177).
Requirements: LIMIT-02, LIMIT-04–LIMIT-05, CONTROL-03, PROBE-08, M1-01 and M1-09.
The [accepted provenance ADR](../adr/0002-native-bootstrap-input-provenance.md),
[adopted generated-input Test Design](../milestones/M1/NATIVE-GENERATED-INPUTS-TDD.md)
and [complete native bootstrap contract](../milestones/M1/NATIVE-BOOTSTRAP-INTEGRATION-TDD.md)
remain authoritative. PR180 merged at `688db598e8b02fa3b713af9905e92ce4735806bd`;
its known-key GitHub signature, author DCO and unchanged reviewed tree were verified.
[Its original installed disk](bootstrap-input-construction.md) remains a separate,
unpatched, unbooted historical artifact; no old VM authority is replayed here.

## One bounded construction and boot experiment

```sh
make lab-sources lab-patches lab-bootstrap-inputs
make lab-bootstrap-image-boot
```

The fixed host program takes no command, target or PID arguments. It requires a
clean signed/DCO candidate and first performs a fresh official construction with
make verify, authenticated official inputs and independent teardown. Its caller
receives only this actual operation's sealed disk data and lineage in memory;
serialized reports, cached process facts and prior qualification are not permits.
The source disk is held no-follow as a regular private single-link mode-0400 file,
then streamed to a new exclusive sparse raw disk. Source hash/metadata/route and
complete destination readback must agree before the second VM exists. Every failed
clone/output is preserved without admission; existing destinations are not repaired.

One original parent epoch starts before preflight. The first VM inherits its
shorter enclosing deadline; the second VM/patch/reboot/observation inherit the
same deadline. Each VM also has its own independently enforced 1800-second owner
ceiling and reserved teardown. The complete construction chain must remain within
1800 seconds, with a 1700-second controller cutoff. This is input-artifact work,
not another preparation window in a native bootstrap. The existing 120-second
preparation, four project compiles/188s and 1080-second admission limits stay intact.
No failed VM is retried. A new attempt starts with new construction and owners.

The next fixed read-only CD contains exactly 34 signed official syspatch payloads,
the signed manifest, an independently reviewed expected applicability list and
the fixed project research script. The host verifies the complete 79-asset bundle
before writing it. The bounded ISO writer packs a fixed flat namespace across
whole directory sectors without straddling records; all extents, POSIX attributes,
case, metadata, payloads and zero padding have full write/readback checks. It still
emits the original seven-file installer format unchanged. No supplied image parser,
filesystem extraction, new dependency, host mount or writable media is introduced.

The second independently owned QEMU boots only the fresh cloned installed disk
and read-only patch CD. There is no installer disk, NIC, SSH key/access, directory
share, host mount, bridge or guest egress. Private UNIX QMP/serial control starts
before the CPU. Fixed single-user setup mounts only the installed filesystems and
CD, then runs the exact media script; an early failure produces an actual status
and prevents reboot. No base executable is copied/chmodded or patched by project
code. Only stock syspatch installs upstream patches and performs stock relinking.

## Applicable patch set and native observations

The selected installation is base79 + comp79 + GENERIC.MP, with no X sets. Frozen
`patch-applicability.json` records membership examples from authenticated release
archives, including the selected nested GENERIC.MP kernel objects. It binds the
three installed-input hashes and every binary patch hash. The native stock
syspatch list must independently match it before and after application.

All 34 payloads are authenticated and presented to stock syspatch. Exactly 31 are
applicable. Patches 001_xserver, 020_xserver and 032_xserver contain no existing
file in this selected installation; stock ls_missing deliberately skips missing
sets. These are NOT installed patches, retired failures or a 34-installed claim.
Any other missing/extra/changed applicability or receipt aborts. Native manifest,
installed-key hash and every payload checksum are checked before patch use;
installed receipts must exactly match the expected 31 and applicable pending must
be empty. The fixed file mirror is under /home; root's small stock auto layout is
not approved for future complete bootstrap input storage.

After official patching/relinking, fixed observations capture boot time and the
selected next /bsd digest, then the same owned QEMU reboots. Stock rc performs its
normal library relinking and current /bsd.booted link. Its consumed rc.firsttime
runs the fixed read-only observation script, which independently rechecks the
31 receipts/pending state, records new boot time, MP configuration, /bsd.booted,
pre-background-KARL /bsd and generated loader/libc/libcrypto hashes, then syncs and
halts. An additional exclusive observed-once directory rejects replay. This is
research setup, not the reviewed forced one-shot compiler entry or a transferable
run capability. No general guest credentials remain.

A changed boot-time observation and matching selected/pre-KARL booted-file hashes
are required data observations. They do not prove running kernel text, source/ABI
or held route authority. The observation halts during rc.firsttime before the
subsequent background KARL launch; there is no completed-next-KARL or login-ready
claim. An observed generated hash is not an upstream signature. No C project
compiler, native factory, qualified process/clock/profile or FD11–12 entry exists
in this experiment. Full signed source/patch/Go/include/tool/account/writer and
fresh runtime/entry authority and real quarantine/replay/probe qualification remain
required under #177. All broader DNS/security/recovery/performance/stability,
constructor/eight-arm, release and explicit personal-use gates stay open.

## Behavioral validation and evidence boundary

Tests independently walk multi-sector media records and check all 37 payloads,
non-straddling boundaries, exact namespace and exclusive output; applicability
must reject changed selected-set and patch hashes. Existing seven-file ISO tests
remain intact. Real private files test sparse clone/readback, wrong bytes,
expiration, symlink rejection and preservation of existing outputs. Fixed boot
framing/digest/configuration/boot-time mismatches and every owner/deadline/input/
cleanup/aggregate failure reject a successful-looking guest result. Native runs
must separately retain original exact candidates, raw hashes, failures and both
owner teardowns; host/model checks do not establish a native positive result.
