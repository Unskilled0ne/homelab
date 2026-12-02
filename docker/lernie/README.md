# Lernie

Multi-agent bug-bounty triage. Image built and signed in
[Unskilled0ne/lernie](https://github.com/Unskilled0ne/lernie), pinned here by
digest, pulled by Doco-CD. Reached at `https://lernie.lab` behind Authentik.

## Services
- `web` — Django dashboard + admin + Discord interactions endpoint (gunicorn).
- `worker` — Celery worker (scanner, source agents, hunter, sum-up).
- `beat` — Celery schedule (CVE scan hourly, claim sweep, optional H1 sync).
- `postgres`, `redis` — state and broker.

## Go-live checklist
This stack is dormant until these are done; the app runs dry by default.

1. **DNS**: point `lernie.lab` at Traefik (as the other `*.lab` hosts).
2. **Authentik**: create a Proxy Provider + Application for `lernie.lab` so the
   `authentik` forward-auth middleware lets you in (as for the other apps).
3. **Host can pull the image**: the `lernie` package is private, so the Docker
   daemon on the host needs `docker login ghcr.io` with a token that has
   `read:packages` (or make the package public).
4. **Secrets** (`secrets.enc.env`, SOPS): `LERNIE_SECRET_KEY` and
   `LERNIE_DB_PASSWORD` are generated. Add `LERNIE_LLM_API_KEY` (Anthropic) for
   write-ups, `LERNIE_HACKERONE_USER`/`TOKEN` for program sync, optionally
   `LERNIE_NVD_API_KEY`. Edit with `sops docker/lernie/secrets.enc.env`.
5. **Create an admin**: `docker compose -p lernie exec web python manage.py createsuperuser`.
6. **Add programs**: in `/admin/`, or `... exec web python manage.py sync_hackerone`.
   Set each program's `keywords` and mark `authorized` only where you are
   enrolled and permitted. Flip `LERNIE_HUNT_ACTIVE=true` to let the hunter act.

## The Discord bot and `.lab`
The `lernie-discord-router` exposes `/discord/` without Authentik (Discord
verifies itself by signature). But `lernie.lab` is internal, and Discord's
servers can't reach it — so the button bot only works if `/discord/interactions/`
is published on a **public** URL (e.g. a Cloudflare tunnel) and that URL is set
as the app's Interactions Endpoint. Internally, use the link/web-page accept:
leave the `LERNIE_DISCORD_*` secrets blank and Lernie pings Herald with an
Accept link instead.
