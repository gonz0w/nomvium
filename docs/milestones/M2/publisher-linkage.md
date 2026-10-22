# Publisher linkage isolation

Continues the adopted one-shot P/M architecture without changing authentication,
publication or native qualification. The source task separates P's link closure
from M's HTTP/authentication initialization; it does not remove cryptography,
change FIPS behavior, increase the134217727-byte cap or enable an entrypoint.

The numeric128MiB runtime limit and over-cap sizing comparison below describe
this historical linkage slice. The later adopted
[runtime rebaseline](publisher-runtime-rebaseline.md) supersedes that runtime
ceiling. Artifact sizes, historical refusal evidence and export limits are not
rewritten. The new target is still not a positive admitted profile.

## Frozen source acceptance

- Compile the same P transaction, fixed native adapters and protected file/store
  code with the explicit `nomvium_publisher` role tag. Exclude M's Bootstrap,
  Manager, browser/CLI handlers and authenticated owner implementation. Keep one
  copy of each shared function; do not introduce cross-package authority APIs.
- The ordinary build remains the full management package. Its authentication,
  bootstrap, HTTP, CLI and owner behavior must remain unchanged. Role selection
  is a compilation boundary, never qualification or a runtime request option.
- Both installed public entrypoints continue to return native-qualification
  refusal before effects, for all supported role builds. Wrong-role management builds
  must fail to compile rather than supply missing authentication stubs.
- Build source-only P and M link-closure artifacts that retain the real private
  operational bodies, rather than sizing linker-stripped refusal stubs. These
  artifacts must abort unconditionally during initialization, before main/product operations, and
  have no admission/activation bypass. Never execute them or install them.
- Inspect dependency lists and linked symbols: P excludes `net/http`,
  `crypto/rand` and management implementation; M retains its existing imports
  and required authentication/cryptography. Report any retained DRBG extent
  honestly; no desired reduction is assumed to have occurred.
- Run the existing connected publisher/management behavioral regressions,
  source race/static checks and OpenBSD compile-only checks within their current
  effects permissions. A full check requires fresh exact-head authorization;
  the unrun2a990b54 proposal remains historical and is not transferable.

## Memory interpretation

Compare writable virtual PT_LOAD extents and complete fully counted image/library
closures. An artifact size or demand-backed BSS extent is not measured RSS. A
source-only reachable closure still lacks an operational qualification issuer,
exact installed target dependencies and runtime envelope proof. Keep unknowns
explicit and retain every required native reload, resource, continuity, recovery
and cleanup gate. NSD/Unbound need independent startup/resource bounds; P's entry
cannot constrain already-running daemons.

## Explicit build boundaries

`make publisher-openbsd-compile` selects the P role only for the fixed publisher
command. Default M builds retain all authentication/HTTP code; never set the role
tag globally or build every command with it. `make publisher-linkage-compile`
produces visibly named `analysis-only-*` OpenBSD artifacts using the additional
`nomvium_linksize` tag. P anchors the actual installed factory and invocation;
M anchors real protected bootstrap and authenticated paired stream. The anchors
are function values passed to an unconditional initialization panic, never calls.
They cannot create private qualification capabilities. Loader/runtime/imported
package initialization would still precede this panic if someone executed an
artifact; these images are compile/parse-only and never native candidates.

The linked bodies and dependency/ELF observations must be verified on actual
outputs. Initialization/anchor overhead and absent future qualification glue
prevent treating them as exact installed runtime bounds. Native target daemon,
helper/library, stack/cache and kernel/process overlap proof remains required.

## Retained compile-only sizing result

Official retained Go1.27.3, OpenBSD/amd64, CGO disabled, trimpath, no PGO profile.
A one-off external source overlay retained the same P factory/invocation anchors
with the full management package initialization as a comparison control. It did
not change repository source or execute either image. The isolated P image keeps
actual transaction/factory/role-book bodies; M keeps protected Bootstrap and
paired authenticated stream bodies. These are analysis-only images, not the
small rejecting entrypoint images and not exact eventual installed executables.

| Fully linked analysis role | Rounded writable PT_LOAD | All rounded PT_LOAD |
| --- | ---: | ---: |
| P with management initialization (control) | 34115584 | 39182336 |
| P role without management initialization | 33804288 | 37425152 |
| M, existing management initialization | 34115584 | 39022592 |

P removes `net/http` and `crypto/rand` from its import closure and saves1757184
mapped bytes (about1.68MiB) against the same operational-body control. Required
SHA-256 still imports `crypto/internal/boring` → `crypto/cipher` → FIPS AES/GCM →
DRBG, retaining the33554432-byte scratch symbol in both P and M. No cryptographic
behavior or security mode changed. This BSS extent is not a measured RSS minimum.

Including retained base loader/libc/pthread adds1216512 bytes to each Go image.
P + M + one conservative P-sized helper fork is117522432 bytes. Retained base
surrogates for five NSD generation-overlap processes, Unbound and ksh bring the
sum to153645056 bytes (146.53MiB), over the cap by19427329 bytes before runtime
allocations. This is3514368 bytes less than the same full-P-body comparison,
because P is charged twice. It still cannot be an admitted production envelope.

The native daemons/libraries are unpatched retained base surrogates; the actual
OpenBSD NSD4.15.2 completion build, helpers, native entry, configuration/caches,
Go/daemon allocation/stack bounds and kernel costs remain unknown. This rejects
this current surrogate profile, not every possible build. It supplies no reason
to launch a native trial without a complete fitting conservative envelope.
Preserve crypto, the cap and the disabled entrypoints. A smaller native publisher
would require its own architecture/trust review and adoption; it is not part of
this routine source separation.
