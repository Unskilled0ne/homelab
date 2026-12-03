# Uptime Kuma 1.x → 2.x

v2 is a rewrite with a one-way database migration. Dependabot ignores the
major bump (`.github/dependabot.yml`); migrate when you choose:

1. **Back up** the `uptime-kuma` data volume (the SQLite/Postgres DB) first —
   the migration is not reversible.
2. Read the v2 release notes for breaking changes (auth, API, notification
   providers) before switching.
3. Bump the image to `2.x` in `docker/monitoring/docker-compose.yml`, deploy,
   and let it run the one-time migration on first start.
4. Verify monitors, status pages and notifications still work; re-check any
   API integrations (the v2 API differs from v1).
5. If it goes wrong, restore the volume backup and revert the tag.

## Done 2026-12-03 (1.23.17 → 2.5.13)
Pre-upgrade backup of the stopped data volume:
`~/.local/state/homelab/dumps/uptime-kuma-1.23.17-20261203-0210.tar.gz`.
Rollback: stop the container, restore the archive into
`monitoring_uptime-kuma-data`, and pin `louislam/uptime-kuma:1.23.17` again.
