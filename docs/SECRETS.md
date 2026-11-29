# Zero-Knowledge Secrets Management: SOPS + Age

This homelab utilizes [SOPS](https://github.com/getsops/sops) backed by modern [Age](https://github.com/FiloSottile/age) asymmetric cryptography to store sensitive secrets directly in Git repository without exposing plaintext credentials.

## Architecture

- **Private Key**: `~/.config/sops/age/keys.txt` (Mode `600`, kept offsite / on host only, never committed).
- **Public Recipient**: Configured declaratively in `.sops.yaml`.
- **Encryption Scope**: Values are encrypted using AES-GCM; YAML/JSON keys and structure remain intact for Git diffs.

## Setup & Key Generation

1. Install `age` and `sops`:
   ```bash
   age --version
   sops --version
   ```

2. Generate host keypair (if not present):
   ```bash
   mkdir -p ~/.config/sops/age
   age-keygen -o ~/.config/sops/age/keys.txt
   chmod 600 ~/.config/sops/age/keys.txt
   ```

3. Export the Age recipient key into `.sops.yaml`:
   ```bash
   age-keygen -y ~/.config/sops/age/keys.txt
   ```

## Encrypting Files

To encrypt a plaintext `.env` or YAML file:
```bash
sops --encrypt --in-place secrets.enc.env
sops --encrypt --in-place secrets.enc.yaml
```

To edit an encrypted file inline using your default `$EDITOR`:
```bash
sops secrets.enc.env
```

## Decrypting for Deployment

To decrypt to plaintext or export to environment:
```bash
# Export variables directly to Docker Compose
export SOPS_AGE_KEY_FILE=~/.config/sops/age/keys.txt
sops --decrypt secrets.enc.env > .env
```

Or piped directly into `docker compose`:
```bash
sops exec-env secrets.enc.env "docker compose up -d"
```
