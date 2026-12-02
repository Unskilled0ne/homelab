# Postgres major upgrade (dump & restore)

A Postgres major bump (e.g. 16 → 19) **cannot** be done by changing the image
tag: the server refuses to start against a data directory from an older major.
Dependabot is configured to ignore major `postgres` bumps for this reason
(`.github/dependabot.yml`). Do it deliberately:

1. **Announce + stop writers.** Scale down the apps that use the DB (for the
   auth stack, Authentik server + worker) so nothing writes mid-dump.
2. **Dump** from the running old container:
   ```bash
   docker exec <pg-container> pg_dumpall -U <user> > /mnt/data/backups/pg-<stack>-$(date +%F).sql
   ```
3. **Stop** the stack and **move the old volume aside** (don't delete it):
   ```bash
   docker volume create <stack>_db-data-new
   ```
   Point the compose `db-data` volume at the new one (or remove the old volume
   only after the restore is verified).
4. **Bump the image tag** in the stack's compose to the new major and start
   only the Postgres service.
5. **Restore**:
   ```bash
   cat /mnt/data/backups/pg-<stack>-*.sql | docker exec -i <pg-container> psql -U <user>
   ```
6. **Start the stack**, verify the app (log in to Authentik), then remove the
   old volume once you're satisfied.
7. Revert the Dependabot ignore for one cycle if you want the PR, or bump the
   tag directly in the compose.

Keep the pre-upgrade dump until the new version has run clean for a few days.
