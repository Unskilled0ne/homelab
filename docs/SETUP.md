# Setup

How to install and run each part. Secrets are described in [SECRETS.md](SECRETS.md).

## First start

```bash
docker network create homelab-net
mkdir -p ~/.local/state/homelab/{textfile,discord,aegis-soar/logs} ~/.local/state/homelab/shadowpot/{logs,data,quarantine}
mkdir -p -m 700 ~/.local/state/homelab/wazuh && (umask 077; openssl rand -hex 24 > ~/.local/state/homelab/wazuh/authd.pass)

docker compose -f docker/gitops/docker-compose.yml up -d
```

Doco-CD checks `main` every two minutes and deploys the stacks in `.doco-cd.yml`. It decrypts their secrets with the key in `~/.config/sops/age/keys.txt`.

`aegis-soar` and `shadowpot` are built locally from [defense-stack](https://github.com/Unskilled0ne/defense-stack).

These files stay on the host and are not in the repository:

| Path | Contents |
|---|---|
| `docker/services/traefik/certs/` | `lab-wildcard.crt`, its key and the local CA |
| `~/.local/state/homelab/textfile/` | Backup and container metrics |
| `~/.local/state/homelab/discord/<channel>` | One Discord webhook URL per channel |
| `~/.local/state/homelab/shadowpot/` | Honeypot logs, sessions, host key and captured files |
| `~/.local/state/homelab/aegis-soar/logs/` | Incident and audit logs |
| `~/.local/state/homelab/wazuh/authd.pass` | Wazuh agent enrolment password |
| `~/.config/restic/offsite.env` | Offsite backup credentials |

## Host services

```bash
cp systemd/user/container-health.* ~/.config/systemd/user/
systemctl --user daemon-reload && systemctl --user enable --now container-health.timer
sudo loginctl enable-linger "$USER"

sudo cp systemd/system/restic-backup.* /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now restic-backup.timer
```

## Firewall

`host/firewall/homelab-host.nft` treats the Wi-Fi as untrusted. It allows only DHCP, Tailscale, device discovery, Steam streaming and the honeypot on port 2222. The sensor network, Tailscale, the CTF VPN and Docker networks are trusted.

```bash
sudo cp systemd/system/host-firewall.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now host-firewall.service
sudo install -Dm644 host/resolved/no-llmnr.conf /etc/systemd/resolved.conf.d/no-llmnr.conf
sudo systemctl restart systemd-resolved
```

After changing the rules, run `sudo systemctl reload host-firewall`. To turn it off, run `sudo systemctl stop host-firewall`. Blocked traffic is logged as `host-fw drop`.

## Single sign-on

Authentik runs at `https://auth.lab`. Sign in as `akadmin` and add a passkey or TOTP code. The first password is in the encrypted secrets:

```bash
sops decrypt docker/auth/secrets.enc.env | grep BOOTSTRAP
```

If `*.lab` is not already covered by a DNS rewrite in AdGuard Home, add `auth.lab` and `alertmanager.lab`.

Each service is also available on `127.0.0.1` on the workstation, without single sign-on, in case Authentik is down.

### Open `*.lab` from a phone

`lab-dns` answers `*.lab` with the workstation's Tailscale address, on Tailscale only.

1. In the Tailscale admin console, open **Access controls** and allow members to reach `tag:server` on port 53, as in `tailscale/policy.hujson`.
2. Under **DNS**, add the nameserver `100.99.161.70`, restricted to the domain `lab`.
3. On the phone, connect Tailscale and install the local CA, or accept the certificate warning.

If the workstation's Tailscale address changes, update `docker/services/lab-dns/Corefile` and step 2.

## Network dashboards

Grafana has three dashboards in the **Network** folder: all devices, DNS use per device, and details for one device.

The data comes from two sources:

- **AdGuard Home**, for DNS lookups. Devices must use AdGuard as their DNS server.
- **The Pi**, for Zeek and Suricata logs. To see the whole network, it needs a switch with a mirror port.

The `services` stack must start before `monitoring`, because it creates the AdGuard log volume.

## Census

Census lists the devices on the network. It reads the ARP table, mDNS and Tailscale. It scans only the networks in `CENSUS_SWEEP_CIDRS`, and never the shared Wi-Fi.

Open `https://census.lab`, or `http://172.17.0.1:9330` on the workstation. `/devices` and `/flows` return JSON, and `/metrics` is for Prometheus.

To name your devices, use their MAC or IP address:

```sh
mkdir -p ~/.local/state/homelab/census
cat > ~/.local/state/homelab/census/names.json <<'JSON'
{"aa:bb:cc:dd:ee:ff": "Pi sensor"}
JSON
```

The traffic view reads the Pi's Zeek logs over SSH, using the host name `scaleless` and key login:

```sh
cp systemd/user/census-flows.service ~/.config/systemd/user/
systemctl --user daemon-reload && systemctl --user enable --now census-flows
```

`look.py` shows the same list in a terminal, with nearby Wi-Fi networks. It needs NetworkManager, and `nmap` for port scans.

```sh
cd docker/monitoring/census
./look.py               # networks and devices; also --all and --json
./look.py own enp4s0    # mark this network as yours
./look.py --scan        # scan ports, only on networks marked as yours
```

New devices on the sensor network or Tailscale raise an alert. Wi-Fi devices do not.

## Alerts

Prometheus rules are in `docker/monitoring/prometheus/rules/`. Herald sends each alert to a Discord channel:

| Channel | Content |
|---|---|
| `you-died` | Critical alerts |
| `hollowing` | Warnings |
| `bonfire-lit` | Resolved alerts |
| `dark-spirit-invaded` | Wazuh alerts of level 10 and higher |
| `sentinels-of-anor-londo` | Pi sensor alerts and new devices |
| `mimic-chests` | Addresses blocked because of the honeypot |
| `forest-hunters` | Other blocked addresses |
| `orange-soapstone` | Attackers added to OpenCTI and malware reports |
| `andre-of-astora` | Deployments |
| `estus-flask` | Backups |
| `oolacile-arena` | Attack test results |
| `bell-of-awakening`, `boss-soul`, `undead-burg`, `the-abyss` | Lernie |

Create one webhook per channel and save its URL under the channel's name:

```bash
mkdir -p -m 700 ~/.local/state/homelab/discord
printf '%s' 'https://discord.com/api/webhooks/...' > ~/.local/state/homelab/discord/you-died
chmod 600 ~/.local/state/homelab/discord/*
```

Host scripts can send messages to `127.0.0.1:9095/event` as `{"channel": ..., "title": ..., "description": ..., "fields": {...}}`.

## Backups

`scripts/backup.sh` runs every night. It keeps 7 daily, 4 weekly and 6 monthly backups and checks 1% of the data each time. To copy backups to Backblaze B2:

```bash
cp systemd/system/restic-offsite.env.example ~/.config/restic/offsite.env   # add the bucket and keys
chmod 600 ~/.config/restic/offsite.env
set -a; . ~/.config/restic/offsite.env; set +a
restic -r "$RESTIC_OFFSITE_REPO" --password-file "$RESTIC_OFFSITE_PASSWORD_FILE" \
  init --from-repo /mnt/data/backups --from-password-file ~/.config/restic/password --copy-chunker-params
```

## Wazuh

Wazuh is started by hand, because its certificates are created on the host.

```bash
cd docker/security/wazuh-docker
cp .env.example .env   # set your own passwords
cd single-node
docker compose -f generate-indexer-certs.yml run --rm generator   # first install only
docker compose --env-file ../.env up -d
```

To change the password of `admin` or `kibanaserver`:

1. Create a hash with `plugins/opensearch-security/tools/hash.sh` in the indexer.
2. Replace the hash in `config/wazuh_indexer/internal_users.yml`.
3. Apply it with `securityadmin.sh -f .../internal_users.yml -t internalusers`.
4. Update `.env` and recreate the stack.

The manager applies `API_PASSWORD` to the `wazuh-wui` user on every start.

To install the agent on the Pi, run `ansible-playbook -i ansible/inventory.yml ansible/playbooks/pi-setup.yml`. When upgrading, update the manager before the agents.

## Detection rules

| Source | Location |
|---|---|
| Falco | `docker/security/falco/` |
| nightjar | `docker/security/nightjar/` |
| Wazuh | `docker/security/wazuh-docker/single-node/config/wazuh_rules/` |
| Sigma rules for the honeypot | `sigma_shadowpot_rules.xml` in the Wazuh rules folder |

To test all rules in a temporary Wazuh server:

```bash
python3 -I scripts/test_detections.py
```

The Sigma rules are created by [detection-forge](https://github.com/Unskilled0ne/defense-stack/tree/main/detection-forge). `scripts/sync-sigma-rules.sh` copies them here.

nightjar is started by hand:

```bash
docker build -t nightjar:local <nightjar folder>
docker compose -f docker/security/nightjar/docker-compose.yml up -d
```

## Response

Wazuh sends alerts of level 10 and higher to aegis-soar. Each client needs its own token:

| Client | Token |
|---|---|
| Wazuh | `config/wazuh_integrations/secrets/token`, not in Git |
| Pi | `/etc/pi4-ndr/forwarder.env`, created by Ansible |
| Browser | Secret added by Traefik after login |

Delivery is logged in `/var/ossec/logs/integrations.log` on the manager.

CrowdSec blocks any public address that touches the honeypot from all `*.lab` services. The honeypot itself blocks nobody.

```bash
docker exec crowdsec cscli console enroll <enrollment-key>   # optional: shared blocklist
docker exec crowdsec cscli decisions list
scripts/test-crowdsec.sh
```

## Malware analysis

[Specimen](https://github.com/Unskilled0ne/defense-stack/tree/main/specimen) analyses each file captured by the honeypot. Results go to OpenCTI, Discord and a Wazuh hash list. Wazuh rule 100700 raises an alert if the same file appears on a monitored host.

```bash
python3 -m venv ~/.local/share/specimen/venv
~/.local/share/specimen/venv/bin/pip install "git+https://github.com/Unskilled0ne/defense-stack#subdirectory=specimen"
docker build -t specimen-sandbox:local https://github.com/Unskilled0ne/defense-stack.git#main:specimen/sandbox
mkdir -p ~/.config/specimen ~/.local/state/homelab/specimen/{reports,stix-outbox,wazuh}
cp systemd/user/specimen.env.example ~/.config/specimen/specimen.env
echo "$(printf '0%.0s' {1..64}):placeholder" > ~/.local/state/homelab/specimen/wazuh/specimen-malware
cp systemd/user/specimen.service ~/.config/systemd/user/
systemctl --user daemon-reload && systemctl --user enable --now specimen.service
```

`scripts/specimen-wazuh-reload.sh` loads the hash list into Wazuh after a change.

## Attack tests

The target container has no access to the internet or the local network. The tests are listed in `docker/range/atomics.yml`.

```bash
scripts/range-run.sh
scripts/range-run.sh --only T1136.001 T1053.003
```

Each test is marked as detected, alerted (an alert with a different technique) or missed. The results include a report and a layer for [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/). An alert is sent if coverage falls below 70%.

To run the tests every week:

```bash
cp systemd/user/range-coverage.* ~/.config/systemd/user/
systemctl --user daemon-reload && systemctl --user enable --now range-coverage.timer
```

## OpenCTI

Requires about 8 GB of RAM. It runs at `https://cti.lab`.

```bash
sudo sysctl -w vm.max_map_count=262144
sops exec-env docker/intel/secrets.enc.env 'docker compose -f docker/intel/docker-compose.yml up -d --build'
```

A connector adds new honeypot attackers every five minutes.

## Tailscale

`tailscale/policy.hujson` defines who can reach what. GitHub Actions tests it on pull requests and applies it on `main`, if these repository secrets are set: `TS_OAUTH_ID`, `TS_OAUTH_SECRET` (with the `policy_file` scope) and `TS_TAILNET`.

Tag the devices before adding the secrets, or they lose access:

```bash
sudo tailscale set --advertise-tags=tag:server                  # workstation
ssh scaleless sudo tailscale set --advertise-tags=tag:sensor    # Pi
```

## Signed images

Signed images of `aegis-soar` and `shadowpot` are available. Check the signature before using them instead of local builds:

```bash
cosign verify ghcr.io/unskilled0ne/defense-stack/aegis-soar:latest \
  --certificate-identity-regexp '^https://github.com/Unskilled0ne/defense-stack/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Local AI

Requires the NVIDIA Container Toolkit. Open WebUI runs at `https://ai.lab`.

```bash
docker compose -f docker/ai/docker-compose.yml up -d
docker exec ollama ollama pull qwen3:8b
curl -s http://127.0.0.1:11435/api/tags
```
