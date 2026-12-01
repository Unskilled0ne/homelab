# Homelab

Security-focused homelab running on an Arch Linux workstation (RTX 4070, 12 GB) and a Raspberry Pi 4 network sensor (`scaleless`). Every stack is Docker Compose, deployed from this repository by [Doco-CD](https://doco.cd), with secrets encrypted by SOPS and every `*.lab` app behind Authentik SSO with enforced MFA.

## Architecture

```mermaid
graph TD
    subgraph PI["Raspberry Pi 4 sensor (10.42.0.161)"]
        TAP["Mirror port / TAP"] --> SURICATA["Suricata"]
        TAP --> ZEEK["Zeek"]
        PIAGENT["Wazuh agent"]
        FORWARDER["pi4-ndr-forwarder"]
        NODEEXP["node-exporter"]
        SURICATA --> PIAGENT
        ZEEK --> PIAGENT
    end

    subgraph ARCH["Arch workstation"]
        GH["GitHub main"] -->|poll| DOCO["Doco-CD"]
        DOCO -->|deploy| STACKS["services / auth / monitoring / security"]

        TRAEFIK["Traefik v3"] -->|forward auth| AUTHENTIK["Authentik (SSO + MFA)"]

        subgraph SEC["Security"]
            WAZUH["Wazuh manager"]
            WSAGENT["Wazuh agent (workstation)"]
            SOAR["Aegis-SOAR"]
            SHADOWPOT["ShadowPot honeypot"]
        end

        subgraph OBS["Observability"]
            PROM["Prometheus"] --> AM["Alertmanager"]
            ALLOY["Alloy"] --> LOKI["Loki"]
            GRAFANA["Grafana"]
        end

        subgraph AI["Local AI (manual)"]
            OLLAMA["Ollama (CUDA)"]
            WEBUI["Open WebUI"]
        end
    end

    AM -->|webhook| DISCORD["Discord"]
    PIAGENT -->|1514/tcp| WAZUH
    WSAGENT --> WAZUH
    FORWARDER -->|10.42.0.1:8000| SOAR
    SOAR -->|LLM triage| OLLAMA
    PROM -->|scrape| NODEEXP
    TRAEFIK --> GRAFANA
    TRAEFIK --> WAZUH
```

## Layout

```
homelab/
├── .doco-cd.yml       Stacks Doco-CD deploys from main
├── docker/
│   ├── ai/            Ollama + Open WebUI (GPU, started manually)
│   ├── auth/          Authentik + PostgreSQL, blueprints for forward auth and MFA
│   ├── gitops/        Doco-CD
│   ├── monitoring/    Prometheus, Alertmanager, Grafana, Loki, Alloy, node-exporter, cAdvisor, Uptime Kuma
│   ├── security/      Aegis-SOAR, ShadowPot, Wazuh single-node + workstation agent (wazuh-docker/)
│   └── services/      Traefik, docker-socket-proxy, Homepage, AdGuard Home
├── ansible/           Workstation and Pi provisioning (Pi: Suricata, Zeek, Wazuh agent)
├── scripts/           backup.sh (restic), container-health.sh (Prometheus textfile exporter)
├── systemd/           Host units for backups and the container health exporter
└── docs/              Secrets handling
```

## Bootstrap

```bash
docker network create homelab-net
mkdir -p ~/.local/state/homelab/{textfile,alertmanager}

docker compose -f docker/gitops/docker-compose.yml up -d
```

Doco-CD polls `main` every two minutes and deploys the `services`, `auth`, `monitoring` and `security` stacks listed in `.doco-cd.yml`. It decrypts each stack's `secrets.enc.env` with the age key at `~/.config/sops/age/keys.txt`. Deployment metrics are scraped by Prometheus and failures raise an alert.

Host-only state stays outside the repository:

| Path | Contents |
| --- | --- |
| `docker/services/traefik/certs/` | `lab-wildcard.crt` / `.key` and the local CA |
| `~/.local/state/homelab/textfile/` | Metrics written by `backup.sh` and `container-health.sh` |
| `~/.local/state/homelab/alertmanager/discord_webhook_url` | Discord webhook URL for alerts |
| `~/.config/restic/offsite.env` | Offsite repository credentials |

`aegis-soar` and `shadowpot` are built locally from their own repositories.

### Host units

```bash
cp systemd/user/container-health.* ~/.config/systemd/user/
systemctl --user daemon-reload && systemctl --user enable --now container-health.timer
sudo loginctl enable-linger "$USER"

sudo cp systemd/system/restic-backup.* /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now restic-backup.timer
```

## Single sign-on

Authentik runs at `https://auth.lab`. Its blueprints create a forward-auth provider for every `*.lab` app and require MFA (passkey or TOTP) on login, so first sign-in as `akadmin` asks you to enrol a second factor. The bootstrap password is in the encrypted auth secrets:

```bash
sops decrypt docker/auth/secrets.enc.env | grep BOOTSTRAP
```

Add `auth.lab` and `alertmanager.lab` to AdGuard Home's DNS rewrites if `*.lab` is not already wildcarded. Every service keeps its `127.0.0.1` port as a break-glass path that bypasses SSO.

## Alerting

Prometheus rules in `docker/monitoring/prometheus/rules/` cover unreachable targets (including the Pi sensor), unhealthy or stopped containers, low and fast-filling disks, failed or stale backups, failed offsite copies and Doco-CD deployment errors. Alertmanager sends them to Discord:

```bash
printf '%s' 'https://discord.com/api/webhooks/...' > ~/.local/state/homelab/alertmanager/discord_webhook_url
chmod 600 ~/.local/state/homelab/alertmanager/discord_webhook_url
```

## Backups

`scripts/backup.sh` runs nightly, keeps 7 daily / 4 weekly / 6 monthly snapshots, verifies 1% of pack data and exports its result as metrics. To replicate to Backblaze B2 (S3 API):

```bash
cp systemd/system/restic-offsite.env.example ~/.config/restic/offsite.env   # fill in bucket and keys
chmod 600 ~/.config/restic/offsite.env
set -a; . ~/.config/restic/offsite.env; set +a
restic -r "$RESTIC_OFFSITE_REPO" --password-file "$RESTIC_OFFSITE_PASSWORD_FILE" \
  init --from-repo /mnt/data/backups --from-password-file ~/.config/restic/password --copy-chunker-params
```

## Wazuh

The Wazuh stack is deployed manually because its certificates are generated on the host. The repository tracks 4.14.11; upgrading a 4.12 install means re-running the cert generator only if certificates are missing, then recreating the stack:

```bash
cd docker/security/wazuh-docker
cp .env.example .env   # real credentials; change them with Wazuh's password tool first
cd single-node
docker compose -f generate-indexer-certs.yml run --rm generator   # first install only
docker compose --env-file ../.env up -d
```

The `wazuh.agent` service monitors the workstation (`/etc` integrity, pacman and ufw logs). The Pi agent is installed by `ansible-playbook -i ansible/inventory.yml ansible/playbooks/pi-setup.yml`; it ships Suricata `eve.json` and Zeek JSON notices, which the manager matches with its stock Suricata rules and `config/wazuh_rules/zeek_rules.xml`. Upgrade the manager before the agents.

## Local AI

Not deployed by Doco-CD.

```bash
docker compose -f docker/ai/docker-compose.yml up -d
docker exec ollama ollama pull qwen3:8b
curl -s http://127.0.0.1:11435/api/tags
```

Open WebUI is served at `https://ai.lab`. Ollama joins `homelab-net` as `ollama-gateway`, which Aegis-SOAR uses for triage. Requires the NVIDIA Container Toolkit.

## CI

Every push validates all compose stacks, Prometheus rules, Alertmanager and Alloy configs, shell scripts and Ansible, then scans every pinned image with Trivy and uploads the results to GitHub code scanning. Actions are pinned to commit SHAs; Dependabot proposes image and action updates weekly.
