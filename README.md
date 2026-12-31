# AALAI Platform — Phase 1 Foundation

Microservice platform providing AALAI identity, authentication, profiles, tenancy,
authorization, the data-blind Consent Manager, the end-to-end encrypted data vault,
universal access, notifications, events and audit.

- Design: `documentation/design/2026-12-31-phase-1-platform-foundation-design.md`
- Plans: `documentation/plans/`
- Source specs: `documentation/source-specs/`

## Development setup

```bash
/usr/bin/python3.10 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/pip install -e shared/python/aalai_common -e services/events -e services/audit -e gateway
.venv/bin/pytest            # unit + service tests
.venv/bin/pytest -m e2e     # cross-service tests (launch real processes)
```
