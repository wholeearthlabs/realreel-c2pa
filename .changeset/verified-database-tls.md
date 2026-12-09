---
"@realreel/verifier": minor
---

Verified TLS to the database. The Postgres client set no `ssl` option, so postgres.js connected without TLS and the revocation lookup crossed the network in plain text. The new `DATABASE_CA_CERT` setting takes the database server's CA (Supabase: `prod-ca-2021.crt`), and the connection runs TLS verify-full. A remote database without it fails startup; one on this machine needs nothing. **Set `DATABASE_CA_CERT` on the service before deploying this image** (see `DEPLOY.md`), or the startup probe fails. The readiness probe now logs its database error. `ocsp-leaf` 0.3.0 applies the same rule.
