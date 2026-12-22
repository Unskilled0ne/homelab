# homelab

My home servers, set up as code. They run monitoring, attack detection and single sign-on for my own services.

It runs on an Arch Linux workstation and a Raspberry Pi 4. The workstation runs the services in Docker, and the Pi watches network traffic.

## What it does

| Area | Tools | Purpose |
|---|---|---|
| Deployment | Doco-CD, SOPS | Deploys changes from this repository. Secrets are encrypted |
| Access | Traefik, Authentik, CrowdSec, Tailscale | Single sign-on with MFA, blocking of attackers, remote access |
| Monitoring | Prometheus, Grafana, Loki, Alertmanager | Metrics, logs and alerts to Discord |
| Detection | Wazuh, Falco, nightjar, Suricata, Zeek | Finds suspicious activity on the hosts, containers and network |
| Response | aegis-soar | Investigates serious alerts and asks for approval before acting |
| Honeypot | ShadowPot, Specimen | Records attackers and analyses the files they download |
| Threat intelligence | OpenCTI | Stores what the honeypot finds |
| Devices | Census | Lists the devices on my network and their traffic |
| Local AI | Ollama, Open WebUI | Runs language models on the workstation |

## Architecture

```mermaid
graph LR
    GH["GitHub"] --> DOCO["Doco-CD"]
    DOCO --> SERVICES["Docker services"]
    USER["User"] --> TRAEFIK["Traefik"]
    TRAEFIK --> AUTH["Authentik"]
    AUTH --> SERVICES
    PI["Raspberry Pi<br/>Suricata, Zeek"] --> WAZUH["Wazuh"]
    HOST["Workstation<br/>Falco, nightjar"] --> WAZUH
    POT["ShadowPot"] --> WAZUH
    WAZUH --> SOAR["aegis-soar"]
    WAZUH --> DISCORD["Discord"]
    PROM["Prometheus"] --> DISCORD
```

## Tests

Every push checks the configuration files and scripts, replays sample attacks through Wazuh to confirm that the right alert fires, and scans the container images for vulnerabilities.

A separate script runs 19 Atomic Red Team tests, covering 14 ATT&CK techniques, on an isolated container. The results are in `reports/coverage/`.

## Folders

| Path | Contents |
|---|---|
| `docker/` | Services, grouped by purpose |
| `ansible/` | Setup of the workstation and the Pi |
| `detections/` | Tests for the detection rules |
| `reports/coverage/` | Attack test results |
| `scripts/` | Backups, tests and maintenance |
| `systemd/`, `host/` | Host services and firewall |
| `tailscale/` | Remote access rules |
| `docs/` | [Setup](docs/SETUP.md) and [secrets](docs/SECRETS.md) |

## Limits

- It is a personal lab on two machines, with no failover.
- The Pi currently sees only the traffic between itself and the workstation.
- Wazuh, OpenCTI, nightjar and the AI tools are started by hand.

## License

[MIT](LICENSE)
