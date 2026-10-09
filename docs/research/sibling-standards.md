# Sibling project standards

Inspected 2026-10-08. This repository adapts shared standards while keeping
OpenBSD and private DNS requirements explicit. Neighboring repositories continue
to change; record their exact adopted source at future updates.

| Reference | Applied standard |
|---|---|
| `/Users/cam/DEV/NAS/docs/ui/baseline.md` | BSD Classic typography, tables, light/dark, focus, reduced motion and Go/HTMX progressive interaction. |
| `/Users/cam/DEV/NAS/docs/architecture/baseline.md` | Independent data serving, narrow privilege, desired/observed state, drift and recovery. |
| `/Users/cam/DEV/NAS/docs/engineering/local-review.md` | Deliberate local evidence review; no implied remote success or native qualification. |
| `/Users/cam/DEV/FWS/bsdcloud-core/docs/engineering/standards.md` | Standard library, explicit dependency review, observability and scoped Go checks. |
| `/Users/cam/DEV/FWS/bsdcloud-console/docs/aws-familiar-ux.md` | BSD Classic visual language; adapt navigation to DNS rather than cloud context. |
| `/Users/cam/DEV/EdgeWall/edgewall-core/AGENTS.md` | OpenBSD, disposable native fixtures, honest capability gaps and privilege separation. |
| `/Users/cam/DEV/EdgeWall/edgewall-core/tools/` | BSD-licensed foundation tools, artifact pins and regression fixtures. |

Use one repository initially. Do not import FWS's cloud databases/brokers, NAS's
FreeBSD-specific helpers or EdgeWall's runner policy as Nomvium runtime requirements.
Nomvium chooses local foreground verification for now. The future DHCP exchange needs
a reviewed shared contract; repository proximity does not imply API availability.
