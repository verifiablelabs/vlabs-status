# vlabs-status

Automated status monitoring for **Verifiable Labs** → [status page](https://verifiablelabs1.statuspage.io).

A scheduled GitHub Action (`.github/workflows/status-monitor.yml`) probes the public
services every 5 minutes and updates the Statuspage components from real checks:

| Component | Check |
|---|---|
| API | bounded JSON matches the health schema (`status`, non-empty `version`, known `environment`) |
| Website & Dashboard | `https://verifiable-labs.com/` is `200` |
| Authentication | Clerk JWKS is bounded JSON with at least one usable public signing JWK: canonical base64url, RSA ≥2048-bit odd modulus/valid exponent, or an on-curve supported NIST EC point |
| Database | bounded JSON carries a PostgREST/OpenAPI marker or a configured minimal read-only health response; arbitrary `200` bodies fail |

Public repo so Actions minutes are free; the `STATUSPAGE_API_KEY` secret is only
reachable from `schedule` / `workflow_dispatch` runs on the default branch.

Required repository configuration:

- Variables: `STATUSPAGE_PAGE_ID`, the four `STATUSPAGE_COMPONENT_*` IDs, and
  `STATUSPAGE_DB_HEALTH_URL` (the project PostgREST root ending in `/rest/v1/`).
- Secrets: `STATUSPAGE_API_KEY` and `STATUSPAGE_DB_ANON_KEY`.

The workflow fails before making updates if configuration is absent, applies a
timeout to every network request, attempts all four component updates, and
returns non-zero if any Statuspage PATCH fails. The tests use a local fake curl;
they never contact production.

JWKS validation is dependency-free and fail-closed. RSA byte length alone is
not accepted: the decoded modulus must have at least 2048 significant bits and
be odd, and the exponent must be a bounded odd integer. P-256/P-384/P-521
coordinates must be canonical fixed-width field elements satisfying the curve
equation; same-size zero, out-of-field, and off-curve values are outages.
OKP/EdDSA keys are deliberately rejected until canonical point and subgroup
validation is implemented; the live Clerk JWKS currently serves RSA/RS256.
