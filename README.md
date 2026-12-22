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
            AM --> HERALD["Herald"]
            ALLOY["Alloy"] --> LOKI["Loki"]
            GRAFANA["Grafana"]
        end

        subgraph AI["Local AI (manual)"]
            OLLAMA["Ollama (CUDA)"]
            WEBUI["Open WebUI"]
        end
    end

    HERALD -->|webhooks| DISCORD["Discord"]
    WAZUH --> HERALD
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
│   ├── intel/         OpenCTI threat intelligence + ShadowPot connector (started manually)
│   ├── monitoring/    Prometheus, Alertmanager, Grafana, Loki, Alloy, node-exporter, cAdvisor, Uptime Kuma
│   ├── range/         Isolated Atomic Red Team target and the pinned test selection
│   ├── security/      Falco (eBPF), Aegis-SOAR, ShadowPot, Wazuh single-node + workstation agent (wazuh-docker/)
│   └── services/      Traefik, docker-socket-proxy, Homepage, AdGuard Home
├── ansible/           Workstation and Pi provisioning (Pi: Suricata, Zeek, Wazuh agent)
├── detections/        Replayable test cases for every custom Wazuh rule
├── reports/coverage/  ATT&CK coverage results, one directory per range run
├── scripts/           Backups, health exporter, detection tests, range coverage runner
├── tailscale/         Tailnet access policy, applied from CI
├── systemd/           Host units for backups and the container health exporter
└── docs/              Secrets handling
```

## Bootstrap

```bash
docker network create homelab-net
mkdir -p ~/.local/state/homelab/{textfile,discord,aegis-soar/logs} ~/.local/state/homelab/shadowpot/{logs,data,quarantine}
mkdir -p -m 700 ~/.local/state/homelab/wazuh && (umask 077; openssl rand -hex 24 > ~/.local/state/homelab/wazuh/authd.pass)

docker compose -f docker/gitops/docker-compose.yml up -d
```

Doco-CD polls `main` every two minutes and deploys the `services`, `auth`, `monitoring` and `security` stacks listed in `.doco-cd.yml`. It decrypts each stack's `secrets.enc.env` with the age key at `~/.config/sops/age/keys.txt`. Deployment metrics are scraped by Prometheus and failures raise an alert.

Host-only state stays outside the repository:

| Path | Contents |
| --- | --- |
| `docker/services/traefik/certs/` | `lab-wildcard.crt` / `.key` and the local CA |
| `~/.local/state/homelab/textfile/` | Metrics written by `backup.sh` and `container-health.sh` |
| `~/.local/state/homelab/discord/<channel>` | One Discord webhook URL per channel, read by Herald |
| `~/.local/state/homelab/shadowpot/` | ShadowPot's event log, session database, SSH host key and captured payloads |
| `~/.local/state/homelab/aegis-soar/logs/` | Aegis-SOAR's incident and audit logs |
| `~/.local/state/homelab/wazuh/authd.pass` | Wazuh agent enrolment password, shared by the manager, the workstation agent and the Pi |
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

### Host firewall

`host/firewall/homelab-host.nft` keeps the Wi-Fi uplink untrusted: it only lets in DHCP, Tailscale, mDNS/WS-Discovery and Steam streaming, and stops new connections from it to published containers except the ShadowPot honeypot on 2222. The sensor LAN (`enp4s0`), Tailscale, the CTF VPN (`tun0`) and Docker bridges are trusted. It manages only its own table, so Docker's and NetworkManager's rules are untouched. Drops are logged (rate-limited) with the prefix `host-fw drop`.

```bash
sudo cp systemd/system/host-firewall.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now host-firewall.service
sudo install -Dm644 host/resolved/no-llmnr.conf /etc/systemd/resolved.conf.d/no-llmnr.conf
sudo systemctl restart systemd-resolved
```

Turn it off with `sudo systemctl stop host-firewall`. After editing the ruleset, `sudo systemctl reload host-firewall`.

## Single sign-on

Authentik runs at `https://auth.lab`. Its blueprints create a forward-auth provider for every `*.lab` app and require MFA (passkey or TOTP) on login, so first sign-in as `akadmin` asks you to enrol a second factor. The bootstrap password is in the encrypted auth secrets:

```bash
sops decrypt docker/auth/secrets.enc.env | grep BOOTSTRAP
```

Add `auth.lab` and `alertmanager.lab` to AdGuard Home's DNS rewrites if `*.lab` is not already wildcarded. Every service keeps its `127.0.0.1` port as a break-glass path that bypasses SSO.

#### Opening `*.lab` from a phone

`lab-dns` answers `*.lab` with the workstation's Tailscale address, on `tailscale0` only. One-time setup:

1. Tailscale admin console, **Access controls**: allow members to reach `tag:server` on port 53, as in `tailscale/policy.hujson`.
2. Tailscale admin console, **DNS**: add a custom nameserver, `100.99.161.70`, restricted to the domain `lab`.
3. On the phone: connect Tailscale and install the local root CA, or accept the certificate warning.

If the workstation's Tailscale address changes, update `docker/services/lab-dns/Corefile` and step 2.

## Network visibility

Three Grafana dashboards (folder **Network**, provisioned from
`docker/monitoring/grafana/provisioning/dashboards/`) show which devices are on the
network and what each one is doing:

- **Network — Inventory** lists every device Census knows about: online or
  offline, name, IP, MAC, vendor, network, how it was found, and when it was
  first and last seen. It also shows devices online per network over time and
  the devices that appeared this week. Click an IP to open its DNS and traffic.
- **Network — Devices** lists every device by client IP with its DNS query volume,
  the busiest and most-blocked domains, and queries-per-minute over time. Click a
  row to drill into one device.
- **Network — Device** shows, for the selected device, every domain it looked up
  (with a timeline), its top domains, the TLS server names and destinations it
  connected to, its Suricata alerts, and its raw connections.

Data reaches Loki from two feeds, both read-only:

- **AdGuard Home's DNS query log**, tailed by the workstation's Alloy from the
  `services_adguard-work` volume (`job="adguard-dns"`, one label: `client`). This
  is the feed that sees every device, and it populates once the network's DHCP
  hands out AdGuard as the resolver. HTTPS means you see the domain and time of
  each lookup, not the page or any search terms.
- **The Pi sensor's Zeek and Suricata logs**, tailed by Alloy on the Pi
  (installed by `pi-setup.yml`) and pushed to Loki over the direct `enp4s0` cable
  (`10.42.0.1:3100`). The Zeek connection/TLS panels and the Suricata alert panel
  fill in once the sensor actually sees house traffic — today it only sees the
  PC↔Pi link, so it needs a mirror-port (SPAN) switch between the router and the
  rest of the network, with the Pi on the mirror port. Raw packet capture and
  search (Arkime) is a planned follow-up that also depends on that switch.

The monitoring stack reads AdGuard's log volume, so it depends on the `services`
stack having created `services_adguard-work`.

### Census (device inventory)

`docker/monitoring/census/` is a small stdlib-only service that keeps the
inventory behind **Network — Inventory**. Every minute it combines:

- the workstation's **ARP table**, for every device it can see on the sensor LAN
  and the Wi-Fi;
- an **active sweep of `CENSUS_SWEEP_CIDRS` only** (default `10.42.0.0/24`, the
  sensor LAN): one empty UDP packet per address makes the kernel ARP-resolve
  it. Networks larger than /22 are refused. The Wi-Fi uplink is shared, so it
  is never swept, only observed;
- **passive mDNS**, for the names and services (AirPlay, Chromecast, printing)
  that phones, laptops, consoles and TVs announce;
- the **Tailscale local API**, for tailnet devices and when they were last online.

Names come from `names.json`, then Tailscale, mDNS and reverse DNS; vendors from
the host's IEEE OUI table (`/usr/share/hwdata/oui.txt`, from `hwdata`), with
private (randomised) MACs marked as such. Name your own devices by MAC or IP:

```sh
mkdir -p ~/.local/state/homelab/census
cat > ~/.local/state/homelab/census/names.json <<'JSON'
{"d8:3a:dd:55:7f:a0": "scaleless (Pi sensor)"}
JSON
```

Census runs with host networking (to read the host's neighbour table and hear
mDNS) but as UID 1000 with no capabilities and a read-only root. It listens only
on docker0's address, `172.17.0.1:9330`; Prometheus reaches it through
`host.docker.internal`. Open `https://census.lab`, or
`http://172.17.0.1:9330/` on the workstation, for the inventory without Grafana; `/devices` and `/flows` return JSON and `/metrics`
the Prometheus series. Devices unseen for 30 days are forgotten.

The page has two views. **Devices** groups addresses by network. **Traffic** shows
who talks to whom, how many packets, and whether it worked, with port scans folded
into one row. Traffic comes from the Pi's Zeek logs, so it only covers the PC-Pi
cable. `flows.py` follows those logs over SSH (host alias `scaleless`, key login)
and writes `flows.json` next to `names.json`; nothing new runs on the Pi:

```sh
cp systemd/user/census-flows.service ~/.config/systemd/user/
systemctl --user daemon-reload && systemctl --user enable --now census-flows
```

`look.py` shows the same inventory in a terminal, along with the Wi-Fi networks
in range (signal, access points, band, security). It needs NetworkManager and,
for port scans, `nmap`:

```sh
cd docker/monitoring/census
./look.py               # networks, devices, nearby Wi-Fi; --all, --json
./look.py own enp4s0    # mark the network on this interface as yours
./look.py --scan        # add open ports, on networks marked as yours only
```

A network that is not marked is never probed. The mark covers the connection,
address range and gateway MAC, so another network that also uses
`192.168.1.0/24` does not inherit it, and networks larger than /22 cannot be
marked. A service name ending in `?` is nmap's guess from the port number.

Alerts (`network` group): `NewDeviceOnNetwork` posts a new device on the sensor
LAN or tailnet to `#sentinels-of-anor-londo` (Wi-Fi devices are inventoried but
not alerted on, since the network is shared), and `CensusStale` /
`CensusSourceFailing` report a stuck scan or a broken source.

## Alerting

Prometheus rules in `docker/monitoring/prometheus/rules/` cover unreachable targets (including the Pi sensor), unhealthy or stopped containers, low and fast-filling disks, failed or stale backups, failed offsite copies and Doco-CD deployment errors. Alertmanager hands them to Herald (`docker/monitoring/herald`), a small relay that also receives Wazuh alerts, CrowdSec bans, Doco-CD deployments, backup results, attack-range runs and new OpenCTI indicators, and posts each to its channel on a Dark Souls themed Discord server:

| Channel | Source |
| --- | --- |
| `you-died` | Critical alerts |
| `hollowing` | Warnings |
| `bonfire-lit` | Resolved alerts |
| `dark-spirit-invaded` | Wazuh level 10+ detections (Falco, FIM, auth) |
| `sentinels-of-anor-londo` | Pi sensor: Suricata severity 1-2 and Zeek notices, sensor down |
| `mimic-chests` | CrowdSec bans from the ShadowPot scenario |
| `forest-hunters` | All other CrowdSec bans |
| `orange-soapstone` | ShadowPot attackers imported into OpenCTI |
| `andre-of-astora` | Doco-CD deployments and GitOps alerts |
| `estus-flask` | Every backup run and backup alerts |
| `oolacile-arena` | Attack-range coverage runs and detection regressions |
| `bell-of-awakening` | Lernie: a new CVE tied to an active bug-bounty program |
| `boss-soul` | Lernie: hunter write-up and PoC links |
| `undead-burg` | Lernie: per-scan CVE summary |
| `the-abyss` | Lernie: its own errors |

Create one webhook per channel and store each URL under the channel's name:

```bash
mkdir -p -m 700 ~/.local/state/homelab/discord
printf '%s' 'https://discord.com/api/webhooks/...' > ~/.local/state/homelab/discord/you-died
chmod 600 ~/.local/state/homelab/discord/*
```

Herald also listens on `127.0.0.1:9095/event` for host scripts (`{"channel": ..., "title": ..., "description": ..., "fields": {...}}`).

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

Credentials live only in the git-ignored `.env`. The manager re-applies `API_PASSWORD` to `wazuh-wui` on every start and the dashboard writes it into its config volume on first start. The indexer users (`admin`, `kibanaserver`) are bcrypt hashes in `config/wazuh_indexer/internal_users.yml`. To change one, hash the new password with the indexer's `plugins/opensearch-security/tools/hash.sh`, replace the hash, apply it with `securityadmin.sh -f …/internal_users.yml -t internalusers`, update `.env` and recreate the stack.

The `wazuh.agent` service monitors the workstation (`/etc` integrity, pacman and ufw logs). The Pi agent is installed by `ansible-playbook -i ansible/inventory.yml ansible/playbooks/pi-setup.yml`; it ships Suricata `eve.json` and Zeek JSON notices, which the manager matches with its stock Suricata rules and `config/wazuh_rules/zeek_rules.xml`. Upgrade the manager before the agents.

## Detection engineering

Detections are code, and every change to them is tested.

- **Falco** (`docker/security/falco/`) watches every container syscall through modern eBPF. Nine custom rules cover cron persistence, account creation, setuid and file capabilities, history tampering, base64 staging, obfuscated shells and hidden files, each tagged with its ATT&CK technique. Events reach Wazuh through the workstation agent and Loki through Alloy.
- **nightjar** (`docker/security/nightjar/`) is a custom eBPF sensor ([source](https://github.com/Unskilled0ne/defense-stack/tree/main/nightjar)) that watches exec, outbound TCP, credential changes outside exec, module loads, ptrace, memfd execution and BPF program loads. Its JSON alerts are shipped by the workstation agent and graded by `nightjar_rules.xml` (rules 100801-100812, with ATT&CK IDs); Prometheus scrapes its counters. Deployed manually: `docker build -t nightjar:local <nightjar checkout> && docker compose -f docker/security/nightjar/docker-compose.yml up -d`.
- **Wazuh rules** (`config/wazuh_rules/`) grade Falco events by priority and attach ATT&CK IDs so they appear in Wazuh's MITRE dashboard; Zeek notices from the Pi are mapped the same way.
- **Sigma rules** (`config/wazuh_rules/sigma_shadowpot_rules.xml`) are compiled by [detection-forge](https://github.com/Unskilled0ne/defense-stack/tree/main/detection-forge) from 109 SigmaHQ Linux rules and 5 custom honeypot rules, and run against every command typed in ShadowPot (shipped by the workstation agent). `scripts/sync-sigma-rules.sh` copies the compiled rules in and stamps the forge commit; every compiled branch is proven in a real Wazuh engine before it ships.
- **Detection tests** (`detections/tests/`) replay sample events through a throwaway Wazuh 4.14.11 manager and assert the exact rule and level; `detections/fim/` does the same for file-integrity rules with real files. CI runs them on every push alongside `falco -V`.

```bash
python3 -I scripts/test_detections.py
```

### Response

High-severity Wazuh alerts (level 10+, which includes every ATT&CK-mapped Falco and Zeek detection) are forwarded by the `custom-aegis-soar` integration to Aegis-SOAR's `/api/v1/alerts/wazuh` endpoint for LLM triage and the containment approval gate. Delivery attempts are logged to `/var/ossec/logs/integrations.log` in the manager.

Aegis-SOAR requires a bearer token per client on every API route and fails closed without one. Wazuh reads its token from `config/wazuh_integrations/secrets/token` (git-ignored), the Pi forwarder from `/etc/pi4-ndr/forwarder.env` written by Ansible from `ansible/secrets.enc.yaml`, and browser traffic through `soar.lab` carries a proxy secret that Traefik injects only after CrowdSec and Authentik have passed the request.

CrowdSec reads Traefik access logs through the socket proxy and ShadowPot's event log. Any public IP that touches the honeypot trips `homelab/shadowpot-touch` and is banned from every `*.lab` service by the Traefik bouncer, which runs before Authentik. ShadowPot itself is never blocked, so attackers keep feeding it. Private ranges are whitelisted. Enrol the instance in the CrowdSec console to share signals and receive the community blocklist:

```bash
docker exec crowdsec cscli console enroll <enrollment-key>
docker exec crowdsec cscli decisions list
```

`scripts/test-crowdsec.sh` replays honeypot fixtures through a throwaway CrowdSec and asserts the ban and the whitelist; CI runs it on every push.

### Malware analysis

Every payload an attacker downloads into ShadowPot is analysed by [Specimen](https://github.com/Unskilled0ne/defense-stack/tree/main/specimen), which runs as the `specimen.service` user unit. For each new capture it:

1. joins the file to the honeypot event that fetched it (URL, attacker IP, session);
2. runs static analysis and YARA-X;
3. detonates the payload in a throwaway container with no network, a read-only root and no capabilities, under `qemu-user` when it targets ARM, MIPS or another CPU;
4. maps the observed syscalls to ATT&CK, quoting the line that proves each technique.

Results go to OpenCTI (the ShadowPot connector imports the STIX bundles from `~/.local/state/homelab/specimen/stix-outbox`), to `#orange-soapstone`, and into the `specimen-malware` CDB list. Wazuh rule 100700 checks every file-integrity event against that list, so a payload first seen on the honeypot raises a level 13 alert if it appears on a monitored host. `scripts/specimen-wazuh-reload.sh` pushes the list into the manager after it changes.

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

The FIM cases in `detections/fim/` test rule 100700 end to end. `wazuh-logtest` does not run the FIM decoder, so the test harness writes real files into a directory the throwaway manager monitors and asserts on the alert that results.

### Attack range and coverage

`docker/range/` is an Ubuntu target on an `internal: true` Docker network with no route to the LAN or internet. `docker/range/atomics.yml` pins 19 Atomic Red Team tests across 14 techniques to an exact upstream commit. The runner refuses to execute unless the target is attached only to internal networks.

```bash
scripts/range-run.sh               # build, run every test, tear down
scripts/range-run.sh --only T1136.001 T1053.003
```

Each test is scored **detected** (an alert carried the right technique), **alerted** (something fired under a different technique) or **missed**. Every run writes to `reports/coverage/<timestamp>/`:

| File | Purpose |
| --- | --- |
| `navigator-layer.json` | Load into [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) for the heatmap |
| `report.md` | Per-test verdicts and the alerts that fired |
| `results.json` | Raw results for trend analysis |

The coverage ratio and per-test scores are exported to Prometheus, which alerts when coverage falls below 70%, when a previously detected test regresses, or when the weekly run is overdue. Enable the weekly run with:

```bash
cp systemd/user/range-coverage.* ~/.config/systemd/user/
systemctl --user daemon-reload && systemctl --user enable --now range-coverage.timer
```

## Threat intelligence

`docker/intel/` runs OpenCTI with the MITRE ATT&CK and OpenCTI datasets, STIX import/export, and a custom ShadowPot connector. Every five minutes the connector reads new honeypot events, aggregates them per public source IP and publishes an IPv4/IPv6 observable plus a STIX indicator labelled with the ATT&CK techniques the attacker used. IDs are deterministic, so re-imports update instead of duplicating.

OpenCTI needs roughly 8 GB of RAM and is not deployed by Doco-CD:

```bash
sudo sysctl -w vm.max_map_count=262144   # persisted by pc-setup.yml
sops exec-env docker/intel/secrets.enc.env 'docker compose -f docker/intel/docker-compose.yml up -d --build'
```

It is served at `https://cti.lab` behind CrowdSec and Authentik. The admin login is in the encrypted env file.

## Zero-trust networking

`tailscale/policy.hujson` defines the tailnet as code: the workstation is `tag:server`, the Pi is `tag:sensor`, and grants allow only the flows the lab needs (sensor to SOAR and Wazuh, server to the Pi's exporters and SSH, your devices to HTTPS and SSH). Tailscale SSH requires re-authentication (`check`). Embedded tests assert both allowed and denied flows; Tailscale rejects any policy whose tests fail.

The `Tailscale policy` workflow tests the policy on pull requests and applies it on `main` once these repository secrets exist: `TS_OAUTH_ID`, `TS_OAUTH_SECRET` (an OAuth client with the `policy_file` scope) and `TS_TAILNET`. Tag the nodes before adding the secrets, or untagged devices lose access:

```bash
sudo tailscale set --advertise-tags=tag:server            # workstation
ssh scaleless sudo tailscale set --advertise-tags=tag:sensor
```

## Supply chain

`aegis-soar` and `shadowpot` publish images to GHCR from their own CI with a BuildKit SBOM, SLSA provenance, a keyless cosign signature and a GitHub build attestation. Verify before switching the security stack from local builds:

```bash
cosign verify ghcr.io/unskilled0ne/defense-stack/aegis-soar:latest \
  --certificate-identity-regexp '^https://github.com/Unskilled0ne/defense-stack/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Local AI

Not deployed by Doco-CD.

```bash
docker compose -f docker/ai/docker-compose.yml up -d
docker exec ollama ollama pull qwen3:8b
curl -s http://127.0.0.1:11435/api/tags
```

Open WebUI is served at `https://ai.lab`. Ollama joins `homelab-net` as `ollama-gateway`, which Aegis-SOAR uses for triage. Requires the NVIDIA Container Toolkit.

## CI

Every push validates all compose stacks, Prometheus rules, Alertmanager and Alloy configs, Falco rules, shell and Python scripts and Ansible, replays the detection tests through Wazuh, then scans every pinned image with Trivy and uploads the results to GitHub code scanning. Actions are pinned to commit SHAs; Dependabot proposes image and action updates weekly.
