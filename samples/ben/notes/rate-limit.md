# Rate limiting on the import API

30 Nov: started rate limiting on the import API. Branch `feat/import-rate-limit`.
Acme's sync job can send 200 requests a second and staging falls over at 80.

Plan: a fixed window per API client, kept in Postgres, 60 requests a minute.
No Redis on staging, so nothing that needs it.

Staging database for testing the limiter:
password: hunter3-demo-only
