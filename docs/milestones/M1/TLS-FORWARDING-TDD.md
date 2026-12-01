# M1 encrypted forwarding test design

TLS-01 asks whether a resolver configured for authenticated encrypted forwarding
can answer through the intended peer and fail within a bound when that path breaks.
A plaintext reply, including one from a recursive or conditional fallback path, is
a failure even if the client's DNS answer looks correct. Use the isolated functional
topology in the [qualification profile](QUALIFICATION-PROFILE.md). Record the exact
OpenBSD build, resolver version, enabled TLS features, effective forwarding mode,
trust file digest, peer address and authentication name. If the build cannot select
authenticated encrypted forwarding, record how that was determined and mark the
case unsupported. An unsupported case supplies no passing native observation.

## Check the public peer fixtures before the run

Prepare two distinct, direct-signing fixture CAs and four server certificates.
Use the authentication name `upstream.test` throughout the native certificate
cases. Keep signing and server keys with the disposable fixture owner. Export
one public X.509 certificate per file in DER format, up to 16 KiB each.

| File | Fixture property |
| --- | --- |
| `trusted-ca.der` | Self-signed CA used as the resolver's only forwarding trust anchor. Pin its DER digest independently. |
| `alternate-ca.der` | Self-signed CA with a different public key, excluded from the resolver's trust store. |
| `valid.der` | Trusted server certificate for `upstream.test`, valid throughout the window. |
| `wrong-name.der` | Trusted server certificate valid for `other.test` throughout the window. Verification for `upstream.test` must fail on the hostname. |
| `wrong-ca.der` | Server certificate valid for `upstream.test` under the alternate CA throughout the window. Verification under the trusted CA must fail on its issuer. |
| `expired.der` | Trusted server certificate for `upstream.test` that expired before the window opened. Verification must succeed at the leaf's last valid second and fail on its expiration throughout the window. |

Run the development analyzer with a whole-second UTC interval covering the
planned observations, including clock uncertainty and drain. Retain the receipt
beside the independently recorded public certificate identities.

```sh
sh tools/go.sh run ./tools/m1-campaign-analysis tls-peer-fixtures \
  "$public_cert_dir" "$trusted_ca_der_sha256" "$start_utc" "$end_utc"
```

The checker uses Go's server certificate verifier with explicit fixture roots at
both interval endpoints. Its receipt identifies all six public DER inputs and the
window. A missing input, invalid control or unexpected verification error stops
the check before receipt output. Compare these identities with the certificates
actually served and the resolver trust configuration during native qualification.

## Native cases and observations

Freeze the per-request deadline, retry and observation-drain bounds before execution.
Use a distinct, cold signed DNS question for each attempt. Record the resolver
clock and candidate configuration, the client's wire query and reply, and the peer's
TLS session outcome and decrypted DNS question when received. Use fresh connections
and exclude session resumption and cached answers as explanations for success.
Keep the client source, peer address, trust and authentication name fixed across
certificate substitutions. Preserve DNSSEC validation. A valid peer must return the
expected signed data through a verified TLS session before and after each fault.

| Fault | Required result |
| --- | --- |
| Wrong name, wrong CA, expired leaf | Run each substitution separately. Record which certificate the peer presented, the resolver's authentication failure and the bounded client failure. The peer must receive no DNS question over that failed connection. |
| Encrypted peer unavailable | Establish that the designated peer is unavailable while observers stay healthy. Record bounded failure, all connection attempts and successful recovery when restored. |
| Bootstrap-name cycle | Where name-based peer bootstrap is supported, start cold with the peer name resolvable only through that same encrypted forwarder. Exclude hosts-file, cached, numeric and alternate bootstrap answers. Record bounded rejection at configuration or lookup, and restore a working bootstrap path for the recovery control. For a numeric-only interface, retain capability evidence and identify the cycle case as inapplicable to that interface. |

For every fault, observe all resolver egress and the isolated plaintext peer(s)
over both IP families and UDP/TCP, from before the request through the final drain.
Record endpoints, filters, clocks, packet loss and observer exits. Exercise each
plaintext observation path with a labeled positive control outside the fault
window. Keep the fixture physically or logically isolated from external resolvers.
An observed plaintext lookup attributable to the failed case fails TLS-01.
Missing observation coverage, an ambiguous lookup, an unconfirmed fault or an
unsuccessful recovery leaves that case inconclusive. Record cleanup of listeners,
routes, trust changes and fixture credentials before native acceptance.

The public-certificate check qualifies the fixture inputs only. Native resolver
TLS behavior, bootstrap policy and absence of plaintext fallback require these
observations on an assigned target. [Issue #58](https://github.com/gonz0w/nomvium/issues/58)
