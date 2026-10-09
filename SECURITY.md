# Security reporting

No production release exists. Do not deploy the development foundation as an
operator DNS service. Personal use is governed by the native stability gate.

Email **admin@fungalo.co** for confidential vulnerability reports, using the
existing FWS project contact. Include `gonz0w/nomvium`, the affected revision, impact
and a minimal synthetic reproducer. The GitHub private-reporting endpoint returned
404 for this private repository at bootstrap; use the email contact. Do not open
public issues containing exploitable details, credentials, real query histories
or network inventories.

Security fixes require scoped abuse/regression tests and relevant native recovery
evidence. Publication follows coordinated maintainer review. See the
[threat model](docs/security/threat-model.md) and
[supply-chain policy](docs/security/supply-chain.md).
