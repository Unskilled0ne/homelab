# Secrets

Secrets are committed encrypted with [SOPS](https://github.com/getsops/sops) and [age](https://github.com/FiloSottile/age). The recipient is configured in `.sops.yaml`; the private key lives only at `~/.config/sops/age/keys.txt` (mode `600`) and in the restic backup.

## Layout

Each stack keeps its encrypted dotenv file next to its compose file:

| File | Keys |
| --- | --- |
| `docker/auth/secrets.enc.env` | `PG_PASS`, `AUTHENTIK_SECRET_KEY`, `AUTHENTIK_BOOTSTRAP_PASSWORD` |
| `docker/monitoring/secrets.enc.env` | `GRAFANA_ADMIN_USER`, `GRAFANA_ADMIN_PASSWORD` |
| `docker/services/secrets.enc.env` | `CROWDSEC_BOUNCER_KEY`, `SOAR_PROXY_SECRET` |
| `docker/security/secrets.enc.env` | `SOAR_API_TOKENS` (Wazuh, Pi, ShadowPot), `SOAR_PROXY_SECRET`, `SHADOWPOT_SOAR_TOKEN`, `ADGUARD_PASSWORD` (AdGuard Home admin, used by the SOAR DNS sinkhole) |
| `docker/intel/secrets.enc.env` | OpenCTI admin, token and encryption key, MinIO, RabbitMQ, connector IDs |
| `ansible/secrets.enc.yaml` | `soar_api_token` for the Pi forwarder (read with `community.sops`) |

Doco-CD mounts the age key as a Docker secret, decrypts these files in its own checkout and passes them to Compose through `env_files` in `.doco-cd.yml`. Plaintext never touches the repository.

## Key setup

```bash
mkdir -p ~/.config/sops/age
age-keygen -o ~/.config/sops/age/keys.txt
chmod 600 ~/.config/sops/age/keys.txt
age-keygen -y ~/.config/sops/age/keys.txt   # public recipient for .sops.yaml
```

## Usage

```bash
sops edit docker/auth/secrets.enc.env

sops encrypt --input-type dotenv --output-type dotenv \
  --filename-override docker/monitoring/secrets.enc.env \
  docker/monitoring/.env > docker/monitoring/secrets.enc.env

sops exec-env docker/monitoring/secrets.enc.env \
  'docker compose -f docker/monitoring/docker-compose.yml up -d'
```

Plaintext `.env` files are git-ignored; `*.enc.env` files are not.
