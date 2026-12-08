# Enterprise features

> **Status:** no enterprise code exists yet, and `ee/LICENSE` is a draft that is not in effect.
> Today everything in this repository is Apache-2.0.

Features for the security team, DPO and auditors, under `ee/LICENSE` (source visible,
license key required). Everything a developer needs to protect data lives in the
Apache-2.0 core, including all detectors (ML ones too) and all rule packs.

Planned here: multi-tenant admin, SSO/SAML/SCIM, RBAC, tamper-evident signed audit,
DPO evidence reports (PDF), retention policies, alerting, cross-app dashboards.

Core code never imports from `ee/`; enterprise code plugs into core extension points.
