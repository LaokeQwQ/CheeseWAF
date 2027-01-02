<p align="center">
  <img src="web/public/cheesewaf-logo.png" alt="CheeseWAF Logo" width="128">
</p>

<h1 align="center">CheeseWAF</h1>

<p align="center"><em>You hold the keys. AI keeps the cheese.</em></p>

<p align="center">
  <strong>Self-hosted web application firewall</strong><br>
  Local request inspection with optional background model review (ALAP)
</p>

<p align="center">
  <a href="README.md">English</a> ·
  <a href="README_CN.md">简体中文</a>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/github/license/LaokeQwQ/CheeseWAF?style=flat-square" alt="License"></a>
  <a href="go.mod"><img src="https://img.shields.io/github/go-mod/go-version/LaokeQwQ/CheeseWAF?style=flat-square&label=Go" alt="Go Version"></a>
  <a href="https://github.com/LaokeQwQ/CheeseWAF/releases"><img src="https://img.shields.io/github/v/release/LaokeQwQ/CheeseWAF?include_prereleases&style=flat-square" alt="Release"></a>
  <a href="https://github.com/LaokeQwQ/CheeseWAF/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/LaokeQwQ/CheeseWAF/ci.yml?branch=master&style=flat-square&label=CI" alt="CI"></a>
  <a href="https://github.com/LaokeQwQ/CheeseWAF/stargazers"><img src="https://img.shields.io/github/stars/LaokeQwQ/CheeseWAF?style=flat-square&color=f5c542" alt="Stars"></a>
  <a href="https://github.com/LaokeQwQ/CheeseWAF/issues"><img src="https://img.shields.io/github/issues/LaokeQwQ/CheeseWAF?style=flat-square" alt="Issues"></a>
</p>

---

<p align="center">
  <a href="#why-cheesewaf">⚡ Why CheeseWAF</a> ·
  <a href="#quick-start">🚀 Quick Start</a> ·
  <a href="#deployment">📦 Deployment</a> ·
  <a href="#gateways--adapters">🔌 Gateways & Adapters</a> ·
  <a href="#configuration-reference">⚙️ Configuration</a>
</p>

<details>
<summary><strong>📑 Table of Contents (Click to expand)</strong></summary>

- **Overview**: [Why CheeseWAF](#why-cheesewaf) · [Core Mechanism (ALAP)](#core-mechanism) · [Architecture & Ecosystem](#architecture--ecosystem) · [Features](#features) · [Request Pipeline](#request-processing-pipeline)
- **Setup & Operations**: [Hardware Recommendations](#hardware-recommendations) · [Quick Start](#quick-start) · [Linux Systemd](#1-linux-deployment-systemd-production) · [Docker Compose](#2-docker-deployment-docker-compose) · [Windows](#3-windows-deployment-cli-zip-nsis) · [macOS](#4-macos-deployment-dmg--portable-tarball)
- **Gateway & Ecosystem**: [Paranoia Levels (0–5)](#paranoia-levels) · [Gateway Adapters (adapterd)](#gateways--adapters) · [CRP Offline Security Plugins](#security-plugins--resource-packages) · [Management UI](#management-interfaces)
- **Reference & Dev**: [Configuration](#configuration-reference) · [Tech Stack](#tech-stack) · [Production Build](#production-build-guidelines) · [Development & Testing](#development--testing) · [Corpus Governance](#corpus-governance--security-evaluation) · [Documentation](#documentation)

</details>

---

## Why CheeseWAF

CheeseWAF checks requests against each site’s policy without waiting for a model. You can run it as a reverse proxy or keep your existing gateway and send inspection requests through `adapterd`.

### Comparison Overview

| Deployment | Who forwards traffic? | What to check before rollout |
| :--- | :--- | :--- |
| [Standalone reverse proxy](#quick-start) | CheeseWAF forwards allowed requests to the origin. | Configure the site domain and upstream address. Set the per-site origin concurrency limit according to upstream capacity. |
| [Gateway adapter](#gateways--adapters) | Your gateway asks `adapterd` for a decision and handles forwarding itself. | Verify which fields the gateway sends for inspection. The NGINX example below omits the request body. |

Before enabling blocking, try [level 0](#paranoia-levels) to log semantic matches. Use representative requests from your site to check for false positives and measure latency. Other controls, such as rate limits, still follow their own settings.

---

## Core Mechanism

1. **Inspect the request.** The semantic engine examines decoded parameters in context. The site’s policy determines whether to log a match or block the request.
2. **Review selected samples.** When you enable model review (ALAP), a background worker sends selected samples to the configured model endpoint. The verdict does not change the response to the original request.
3. **Apply rules to future requests.** With `auto_agree` enabled for the site, eligible pending samples rated `high` or `critical` by the model can become site-specific block rules. This does not create global IP or fingerprint bans.

> **Storage:** The default `storage.profile: temporary` uses embedded SQLite. For `storage.profile: production`, configure separate PostgreSQL DSNs for management and control, Redis, a cluster ID and native Raft. If a required dependency is unavailable, startup fails (`ErrProductionStorageUnavailable`) rather than falling back to SQLite.

---

## Architecture & Ecosystem

The following diagram shows the inspection path when you keep your existing gateway. A standalone reverse proxy does not need `adapterd`.

```text
Client Request
      │
      ▼
Reverse Proxy / API Gateway (NGINX / Envoy / Kubernetes Ingress)
      │
      ├─ auth_request / ext_authz (HTTP Protocol)
      ▼
Gateway Adapter (CheeseWAF-Adapters / adapterd)
      │
      ├─ X-CheeseWAF-Adapter-Token
      ▼
CheeseWAF Core Engine
  ├─ Data Plane: AST analysis, rate limiting, bot challenges
  ├─ Management Plane: Web Console, REST API, CLI (waf-cli)
  ├─ Background Queue: Optional ALAP review and site rule updates
  ├─ Plugin Management: CRP v1 offline verification and local staging
  └─ Storage State: Embedded SQLite / optional PostgreSQL log sink
```

- **Core Engine (CheeseWAF)**: Handles reverse proxying, AST inspection, rate limiting, administrative operations, and background ALAP auditing.
- **Gateway Adapters ([CheeseWAF-Adapters](https://github.com/LaokeQwQ/CheeseWAF-Adapters))**: A standalone `adapterd` daemon. Deploys via `auth_request` or `ext_authz` alongside existing NGINX, Envoy, or Kubernetes Ingress setups without replacing gateways.
- **Security Resource Packages ([CheeseSec_Plugin](https://github.com/LaokeQwQ/CheeseSec_Plugin))**: Implements the CRP v1 specification. Packages use ML-DSA-65 multi-signatures and monotonic version sequences to support fully offline verification.

---

## Features

- **AST Semantic Analysis**: Uses syntax and request context to detect SQL injection, XSS and command execution.
- **Exploit probe guard**: Checks targeted combinations of headers, paths and parameters. A CVE label describes a request pattern, not the state of the origin.
- **Origin concurrency limit**: Caps in-flight origin work per site without relying on IP addresses, fingerprints or traffic history.
- **ALAP background review**: Review selected samples with a model and control automatic rule creation per site.
- **0–5 Paranoia Levels**: Distinguishes between isolated exploit payloads and attacks embedded inside long text fields, with temporary escalation windows (`promote_seconds`).
- **Access Control & Bot Defense**: Built-in IP allow/block lists, GeoIP blocking, client soft fingerprinting, slider CAPTCHAs, and sharded sliding-window rate limiting.
- **Flexible Gateway Integration**: Operates as a standalone reverse proxy or sidecar integration for NGINX, Envoy, and Kubernetes Ingress via `adapterd`.
- **Offline Security Plugins**: Supports CRP v1 offline packages with ML-DSA-65 signature checks and rollback protection.
- **Experimental EDR**: An optional local process correlates redacted events and proposes responses. It collects no host telemetry and never enforces a block.
- **Tri-Interface Management**: Responsive Web UI, interactive terminal CLI (`waf-cli`), and REST API.
- **Storage options**: Use embedded SQLite for the default profile and optionally send access logs to PostgreSQL.

---

## Request Processing Pipeline

The diagram shows reverse proxy mode. Dashed arrows mark samples sent for background review and rules applied to later requests.

```mermaid
flowchart TB
  Client[Client Request] --> Ingress[HTTP / HTTPS / HTTP3 Listener]
  Ingress --> IP{IP / Geo / Fingerprint Filter}
  IP -->|Matched Blocklist| Block[Block & Return Security Response]
  IP -->|Pass| Bot{Bot Defense / Rate Limit / Queue}
  Bot -->|Threshold Exceeded| Challenge[CAPTCHA Challenge / Queue]
  Challenge -->|Verified| AttackGuard[High-confidence Exploit Probe Guard]
  Bot -->|Pass| AttackGuard
  AttackGuard -->|No match or log only| Sem[Semantic Analyzer Engine]
  AttackGuard -->|Policy blocks| Block
  Sem --> Shape{Payload Shape & Level Check}
  Shape -->|Isolated Attack Level 2-5| Block
  Shape -->|Embedded Payload Level 5| Block
  Shape -->|Embedded Payload Level 2-4| Pass[Allow and enqueue for review]
  Shape -->|Needs origin| Slots{Site origin capacity}
  Pass --> Slots
  Slots -->|Available or unlimited| Origin[Forward to origin]
  Slots -->|Full| Busy[503 Retry later]
  Pass -.->|Async Enqueue| Queue[ALAP Review Queue]
  Shape -.->|Level 5 blocked sample| Queue
  Queue --> LLM[Model review if enabled]
  LLM --> Review{Review outcome}
  Review -->|Eligible high or critical verdict with auto_agree| Rule[Create site block rule]
  Review -->|Otherwise| Manual[Operator review]
  Rule -.->|Later requests| Sem
```

### Site protection and origin concurrency

In the site detail page, start with logging and set the limit according to your origin's capacity. For YAML, merge the fields below into the existing site configuration, keeping `waf.enabled`, `mode`, `semantic_engines` and your other settings. The limit of `64` is an example.

```yaml
waf:
  attack_guard: monitor
  performance:
    max_origin_inflight: 64
```

- `attack_guard` defaults to `inherit` (follow the site WAF). `monitor` logs matches, and `off` disables just this guard. At paranoia level 0 the guard only logs. Semantic detectors, custom rules and route policies remain independent. Look for `protection.attackguard.*` in detection logs when reviewing matches.
- The guard checks selected request shapes associated with Log4Shell, Spring4Shell, Struts, Apache/Citrix traversal, ProxyShell, PHP-CGI and PHPUnit, as well as sensitive deployment files and cloud metadata URLs. It inspects up to 64 KiB each of the path, query and decoded body, and 8 KiB total of header values (4 KiB per value). Above 64 header names, only prioritized fields and the reserved header are inspected. The guard treats the [Next.js middleware header](https://github.com/vercel/next.js/security/advisories/GHSA-f82v-jwr5-mffw) as internal-only. If legitimate internal calls cross the same ingress, start with `monitor`. Keep patching the origin.
- `max_origin_inflight` is unlimited if omitted or `0`. Values from 1 to 65536 apply per proxy instance and site ID, shared across site aliases. Cache hits and local responses do not count. Retries share one slot; WebSockets hold it until disconnect. When full, the proxy returns `503` with `Retry-After: 1` and `Cache-Control: no-store` and logs `origin_capacity`. The limit applies even with the WAF off.
- A full origin is an availability issue, not an attack. Look for `action=error` and `category=origin_capacity` in access logs. Monitoring and the `cheesewaf_origin_capacity_rejections_recent` gauge count these rejections in the most recent sample of up to 1,000 log entries across all sites. The gauge is omitted when there is no sample. It is not a cumulative counter.
- Samples can overlap; do not apply `rate()` to this gauge. Scheduled collection uses `monitor.remote_write.interval` (minimum one minute). With exact log totals, the scheduler only reads the sample and includes this gauge in remote writes if alerts and a rule for this metric are enabled. Scrapes and the console sample independently.

### Experimental EDR 1.1.0

Linux release archives include `experimental/cheesewaf-edr-sidecar`. The installer neither installs nor starts it. From the extracted archive, run `./experimental/cheesewaf-edr-sidecar --describe` to see the protocol and six rules. Processing events requires a host that provides the data plane on file descriptors 3 and 4. A standard proxy does not automatically stream events to it. The [plugin repository](https://github.com/LaokeQwQ/CheeseSec_Plugin) provides the matching descriptor, not an installer.

The correlator separates tenants, sites, hashed subjects and policy epochs. Two new five-minute rules correlate injection and protocol hits, or at least three rule hits and two failed challenges. Repeating an event ID within the retained window does not increase counts. Hints are drafts: even a `contain` suggestion changes no policy by itself.

### Default Network Listeners

| Plane | Default Address | Description |
| :--- | :--- | :--- |
| **Data Plane** | Configuration-defined (sample: `http://127.0.0.1:8080`) | Ingress listener for incoming Web traffic and reverse proxying |
| **Admin Plane** | Configuration-defined (installer defaults to `127.0.0.1:9443`; public binding requires explicit opt-in) | Web UI, RESTful API, and setup wizard; use the installer output or `server.admin_listen` |
| **Cluster Plane** | `https://127.0.0.1:9444` | Optional TLS/mTLS node interconnect when `cluster.enabled: true` for health checks and topology discovery |

---

## Paranoia Levels

The paranoia level is configured per site via `waf.paranoia_level` (valid values: **0–5**, default: **3**).

> **Configuration Roles:**
> - `waf.paranoia_level` (0–5): controls how strictly the **semantic engine** evaluates input structures.
> - `protection_policy.web_attack` (`off` / `low` / `smart` / `high` / `strict`): sets the **response strategy**, including risk score aggregation and timeout fallback.
> - Access logs record these in `waf_policy_decision.paranoia_level` and `waf_policy_decision.policy_tier` respectively.

The analyzer inspects **individual decoded parameter values** (paths and parameter names remain visible) and categorizes attack patterns into two structural shapes:
- **Isolated Payload**: The inspected parameter value consists almost entirely of exploit syntax (e.g., `UNION SELECT 1,2,3` in a search parameter).
- **Embedded Payload**: Attack patterns appear inside ordinary text, user comments, or descriptions (e.g., discussing code snippets in a technical forum).

### Paranoia Level Matrix

| Level | Name | Isolated Payload | Embedded Payload | Dynamic Elevation | Target Scenario |
| :---: | :--- | :--- | :--- | :---: | :--- |
| **0** | Record Only | Log only | Log only | No | Initial baseline profiling and traffic discovery |
| **1** | Low Monitoring | Log only | Log only | No | Staging environments, rule dry-runs, and allowlist tuning |
| **2** | Low-Medium | **Block immediately** | **Pass to origin**, async review | No | Forums and editors where posts may contain code snippets |
| **3** | Standard (Default) | **Block immediately** | **Pass to origin**, async review | No | General web applications and corporate sites |
| **4** | Medium-High | **Block immediately** | **Pass to origin**, async review | **Supported** (elevates to Level 5) | Critical systems under probing; temporarily elevates via `promote_seconds` |
| **5** | Strict Mitigation | **Block immediately** | **Block immediately**, async review | N/A (Highest level) | Financial APIs, payment backends, and active emergency mitigation |

> **Notes:**
> 1. **Dynamic Elevation (`promote_seconds`)**: Under Level 4, detecting embedded attack patterns triggers temporary elevation to Level 5 for a specified window (e.g., 300 seconds). The deadline is persisted locally across restarts.
> 2. **Level 5 Constraints**: Samples blocked under Level 5 enter the audit queue with status `blocked` and cannot be retroactively allowed, but can be converted into permanent block rules.

---

## Hardware Recommendations

The setup wizard tests system performance and recommends an operational tier, which can also be adjusted anytime in the admin settings:

| Tier | Hardware Baseline | Description |
| :--- | :--- | :--- |
| **Low (`low`)** | 1–2 CPU cores / 1–2 GB RAM | Lightweight cloud hosts or small VPSs; requests that exceed inspection budgets automatically fall back here |
| **Smart (`smart`, default)** | 2–4 CPU cores / 4–8 GB RAM | Recommended for standard servers; dynamically tunes inspection depth based on request risk |
| **Medium (`medium`)** | Explicit selection | Semantic depth 2 with a 50 ms inspection budget |
| **High (`high`)** | 4+ CPU cores / 8+ GB RAM | Core gateways; full deep semantic analysis |
| **Custom (`custom`)** | Explicit selection | Manual configuration of inspection depth and timeout budgets |

### Optional External Components

In addition to built-in features, CheeseWAF connects to external monitoring and storage services (testable during setup or configured later):
- **PostgreSQL**: Centralized access logs and audit trails.
- **VictoriaLogs**: Access log storage and search.
- **Grafana Loki**: Label-indexed log shipping and LogQL queries for existing Loki stacks.
- **Prometheus**: Metrics scraping endpoint.

---

## Deployment

CheeseWAF provides flexible deployment models across major operating systems.

### 1. Linux Deployment (Systemd Production)

For project-built DEB and RPM preview packages, see [Linux packages and images](docs/release.md#linux-软件包与容器镜像). The packages use a separate service and state directory; they do not migrate an installer-managed instance.

Recommended for Linux physical servers and virtual machines requiring minimal resource overhead.

#### Recommended: One-command installation

Use the official website entry point on the target Linux host. The installer prompts for a language, detects the CPU architecture, downloads the latest stable release, verifies SHA256, installs and starts the systemd service, then prints public/private addresses, the one-time setup URL, paths, and service status:

```bash
curl --proto '=https' --proto-redir '=https' -fsSL https://cheesesec.com/install.sh -o install-linux.sh && sudo bash ./install-linux.sh
```

Or use GNU wget:

```bash
wget --max-redirect=0 -O install-linux.sh https://cheesesec.com/install.sh && sudo bash ./install-linux.sh
```

If the website entry point is unavailable, download the installer from [GitHub Releases](https://github.com/LaokeQwQ/CheeseWAF/releases) instead:

```bash
curl --proto '=https' --proto-redir '=https' -fsSL https://github.com/LaokeQwQ/CheeseWAF/releases/latest/download/install-linux.sh -o install-linux.sh && sudo bash ./install-linux.sh
```

The installer uses curl or GNU wget. For official releases, it prefers the software metadata at `https://ota.cheesesec.com/v1/software/channels/stable/index.json` and assets at `https://res.cheesesec.com/releases/{tag}/{asset}`. If an official download is unavailable, it falls back to GitHub; after a release tag is selected, asset fallback keeps that same tag. A checksum or signature verification failure stops installation rather than retrying another source to bypass the failure.

Set `CHEESEWAF_RELEASE` on the command after `sudo` to pin a release tag, for example `sudo env CHEESEWAF_RELEASE=vX.Y.Z bash ./install-linux.sh`. Setting `CHEESEWAF_REPO` to a non-official repository downloads from that GitHub fork instead of the official servers.

Official installs verify the release signature with `cosign` and stop if it is missing, including when the official index falls back to GitHub for the same tag. Install a pinned `cosign` first, or rerun with `CHEESEWAF_VERIFY_SIGNATURE=0` on a host where that is not possible. Only an explicit non-official `CHEESEWAF_REPO` (a fork) skips signature verification by default.

The installer generates an ASCII alphanumeric security entry. Press Enter for a random value or enter a custom 8-64 character value. The admin surface uses HTTPS and a one-time setup token; it binds to loopback unless public access is explicitly enabled. Browsers warn about the self-signed certificate on first access, so production deployments should replace it with a trusted certificate or reverse proxy. It reports RFC1918/private interface addresses separately from a public candidate; set `CHEESEWAF_ADMIN_PUBLIC_HOST` when the public IP is provided by NAT or a DNS name. Expose only TCP 9443 in the cloud firewall when public access is enabled. Secrets are shown only on an interactive terminal and are also saved in a root-only receipt.

The interactive installer also accepts an application root directory. For example, `/opt/cheesewaf` derives `bin`, `web`, `config`, `data`, and `logs` beneath that root. Press Enter to keep the FHS layout under `/usr/local`, `/usr/share`, `/etc`, `/var/lib`, and `/var/log`; automation can set `CHEESEWAF_INSTALL_DIR` or override individual `CHEESEWAF_*_DIR` variables.

#### Offline/manual installation

Choose a release tag and the archive matching your server architecture. Prefer the official asset URL `https://res.cheesesec.com/releases/{tag}/{asset}`; if unavailable, use `https://github.com/LaokeQwQ/CheeseWAF/releases/download/{tag}/{asset}` for the same tag and filename. The [GitHub Releases](https://github.com/LaokeQwQ/CheeseWAF/releases) page lists tags and filenames. Download `SHA256SUMS` from the same release and verify the archive before extracting it:

| Archive Name | Architecture |
| :--- | :--- |
| `cheesewaf-amd64-linux-*.tar.gz` | Linux x86_64 |
| `cheesewaf-arm64-linux-*.tar.gz` | Linux ARM64 |
| `cheesewaf-loong64-linux-*.tar.gz` | Linux LoongArch |

```bash
# Example for Linux x86_64
tar -xzf cheesewaf-amd64-linux-*.tar.gz
cd cheesewaf-*
```

#### Step 2: Install Binary and Web Assets

Use the bundled automated installer:

```bash
sudo ./install-linux.sh
```

Upgrades preserve existing configuration. An existing public management listener still requires confirmation for each upgrade, even with `server.admin_public: true`. Keep the original installation's directory overrides and run:

```bash
sudo env CHEESEWAF_ADMIN_PUBLIC=1 ./install-linux.sh
```

To upgrade through the website entry point, pass the variable after `sudo`:

```bash
curl --proto '=https' --proto-redir '=https' -fsSL https://cheesesec.com/install.sh -o install-linux.sh && sudo env CHEESEWAF_ADMIN_PUBLIC=1 bash ./install-linux.sh
```

You can use GNU wget or the GitHub installer URL as shown above. Without confirmation, the installer exits before stopping the service.

For manual installation, copy both the binary executable and the Web administration assets:

```bash
sudo install -m 0755 cheesewaf /usr/local/bin/cheesewaf
sudo ln -sf /usr/local/bin/cheesewaf /usr/local/bin/waf-cli
sudo mkdir -p /usr/share/cheesewaf/web /etc/cheesewaf /var/lib/cheesewaf /var/log/cheesewaf
sudo cp -R web/dist/. /usr/share/cheesewaf/web/
# Initialize the runtime copy only when it does not already exist; edit this
# runtime file afterwards, never the tracked configs/cheesewaf.yaml template.
if ! sudo test -e /etc/cheesewaf/cheesewaf.yaml; then
  sudo install -m 0640 configs/cheesewaf.yaml /etc/cheesewaf/cheesewaf.yaml
fi
sudo groupadd --system cheesewaf 2>/dev/null || true
sudo useradd --system --gid cheesewaf --home /var/lib/cheesewaf --shell /usr/sbin/nologin cheesewaf 2>/dev/null || true
# Keep root-owned environment/receipt files protected while the service owns
# and atomically replaces its runtime configuration. Data and logs stay service-owned.
sudo chown -R root:cheesewaf /etc/cheesewaf
sudo chmod 01770 /etc/cheesewaf
sudo chown cheesewaf:cheesewaf /etc/cheesewaf/cheesewaf.yaml
sudo chmod 0600 /etc/cheesewaf/cheesewaf.yaml
sudo chown -R cheesewaf:cheesewaf /var/lib/cheesewaf /var/log/cheesewaf
```

#### Step 3: Register Systemd Service

Copy the service unit file to the system directory:

```bash
sudo cp systemd/cheesewaf.service /etc/systemd/system/cheesewaf.service
```

The service runs under a non-root user (`cheesewaf`) with `CAP_NET_BIND_SERVICE` capabilities to bind ports 80 and 443 safely.

#### Step 4: Start and Manage Service

```bash
# Reload service definitions and enable at boot
sudo systemctl daemon-reload
sudo systemctl enable --now cheesewaf

# Inspect status
sudo systemctl status cheesewaf
```

The systemd unit permits atomic replacement inside `/etc/cheesewaf`. Keep that directory owned by `root:cheesewaf` with sticky mode `01770`, which lets the service create temporary files but prevents it from unlinking root-owned environment and receipt files. Keep `cheesewaf.yaml` owned by `cheesewaf:cheesewaf` with mode `0600`; the service account can then atomically replace its own runtime configuration. Data and logs should remain owned by `cheesewaf`. After installation, complete setup, save one system setting, and restart once to verify that the configuration survives the service sandbox.

The installer checks the archive against the `SHA256SUMS` file shipped in the same release. That checksum detects transfer corruption but does not independently authenticate a compromised release account, so official installs additionally verify the keyless GitHub Actions signature bundle for `SHA256SUMS` with a pinned `cosign` before running any release code. Set `CHEESEWAF_VERIFY_SIGNATURE=0` only when `cosign` cannot be installed. The management interface binds to `127.0.0.1:9443` by default. Set `CHEESEWAF_ADMIN_LISTEN=0.0.0.0:9443 CHEESEWAF_ADMIN_PUBLIC=1` only when a public listener is intentional; use a reverse proxy or SSH tunnel for remote access. The setup URL and token expire after 10 minutes; completing the wizard revokes the token, and the admin API then requires the generated security-entry cookie:

```bash
# View the initial setup URL containing the one-time access token:
cat /var/lib/cheesewaf/setup.url

# Reset the token if lost (valid only before creating the primary administrator):
sudo -u cheesewaf cheesewaf setup token reset
```

---

### 2. Docker Deployment (Docker Compose)

For the prebuilt [GHCR image and standalone Compose file](docs/release.md#ghcr), no local build is needed. The following steps build from source.

Use Docker Compose to deploy quickly in containerized environments. Containers run as a non-privileged non-root user (UID `10001`) with a read-only root filesystem.

#### Step 1: Prepare Compose File

Create `docker-compose.yml`:

```yaml
services:
  cheesewaf:
    image: cheesewaf:latest
    build:
      context: .
      dockerfile: deploy/docker/Dockerfile
    user: "10001:10001"
    restart: unless-stopped
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    tmpfs:
      - /tmp:size=32m,mode=1777,noexec,nosuid,nodev
    ports:
      - "8080:8080"
      - "127.0.0.1:9443:9443"
    volumes:
      - cheesewaf-data:/var/lib/cheesewaf
      - cheesewaf-logs:/var/log/cheesewaf
    healthcheck:
      test: ["CMD", "/usr/local/bin/cheesewaf-entrypoint", "healthcheck"]
      interval: 30s
      timeout: 5s
      retries: 3

volumes:
  cheesewaf-data:
  cheesewaf-logs:
```

#### Step 2: Start Container

```bash
docker compose up -d
docker compose logs -f cheesewaf
docker compose exec cheesewaf cat /var/lib/cheesewaf/setup.url
```

#### Step 3: Access Setup Wizard

Open `https://127.0.0.1:9443/setup` in your browser to complete initialization (self-signed certificates are generated automatically). The `cheesewaf-data` volume persists configuration and rules across container upgrades. The setup token is in the volume and can be read with `docker compose exec cheesewaf cat /var/lib/cheesewaf/setup.url`.

---

### 3. Windows Deployment (CLI, Zip, NSIS)

Supports local development and running as a native Windows service:

- **Single Binary CLI**: Download `cheesewaf-amd64-windows-*.exe`, then run `.\cheesewaf.exe setup` and `.\cheesewaf.exe serve` in PowerShell.
- **Portable Zip**: Extract the archive and launch `.\cheesewaf.exe serve --data-dir .\data`.
- **NSIS Installer**: Registers CheeseWAF as a Windows background service and includes a system tray controller.

---

### 4. macOS Deployment (DMG & Portable Tarball)

Provides a status bar utility and command-line tools:

1. Download the installer for your architecture: `cheesewaf-arm64-darwin-*.dmg` (Apple Silicon) or `cheesewaf-amd64-darwin-*.dmg` (Intel).
2. Open the disk image and drag **CheeseWAF** into the Applications folder.
3. Launch the app to access tray controls for starting, stopping, and opening the Web Console.
4. Data is stored in `~/Library/Application Support/CheeseWAF`. Headless environments can run the CLI directly.

---

## Quick Start

### 1. Initial Setup

Open the installer-provided `https://PUBLIC_IP:9443/setup` URL (or its private address) for initial setup; afterwards use `https://PUBLIC_IP:9443/<security-entry>` to enter the console:
1. Enter the access token displayed in your terminal or `setup.url`.
2. Follow the on-screen prompts to create the primary administrator account.

### 2. Add Reverse Proxy Site

Log into the Web Console and navigate to **Sites** -> **New Site**:
1. Enter your domain (e.g., `demo.example.com`).
2. Enter the upstream server address and port (e.g., `192.168.1.100:8080`).
3. Select a paranoia level (Level 3 recommended for general production).
4. Save the configuration. Site, edge, protection, API security, block page, and time-sync changes hot-reload; listener addresses, admin TLS, traffic TLS, storage, logging, scheduler, and ACME runtime changes require a service restart. The system API returns `restart_required` and the affected sections.

### 3. Configure Model Endpoint (ALAP)

This step is optional. To enable model review, open **AI Analysis → Connection**:
1. Choose an assistant model provider and enter its API URL. For an OpenAI-compatible endpoint, use a base URL such as `https://api.example.com/v1`. Enable private network access only for a trusted local gateway.
2. Enter the API key and model name, test the connection, then enable AI and save. Review uses the assistant model unless you configure a separate reasoning model.
3. To let the site create block rules automatically, turn on **Auto-agree high-confidence verdicts** in the site settings. Otherwise, review the findings manually.

---

## Gateways & Adapters

If your infrastructure already uses a reverse proxy or API gateway, you can integrate CheeseWAF without replacing your gateway by using [CheeseWAF-Adapters](https://github.com/LaokeQwQ/CheeseWAF-Adapters).

### Architecture

`CheeseWAF-Adapters` provides a lightweight daemon (`adapterd`) deployed as a sidecar alongside your gateway. The gateway forwards request metadata to `adapterd` via standard subrequests or auth filters (such as NGINX `auth_request` or Envoy `ext_authz`), which queries the versioned adapter contract endpoint at `/api/v1/adapter/inspect` (override with `CHEESEWAF_CORE_INSPECT_PATH`). The core serves `/api/v1/adapter/inspect`, `/api/v1/adapter/telemetry`, and `/healthz` on the **proxy, TLS, and HTTP/3 listeners**, authenticated by `server.adapter_token` (or loopback when the token is empty). The **admin listener** is different: it exposes only `/healthz` from the adapter handler, while `/api/v1/adapter/inspect` stays behind the management JWT with the `write:protection` scope and `/api/v1/adapter/telemetry` is not mounted there. Point `adapterd` at the proxy listener with `CHEESEWAF_CORE_TOKEN`; use the admin port only for JWT-authenticated calls.

### NGINX Integration Example

Start `adapterd`:

```bash
adapterd --listen 127.0.0.1:9080 --core-url http://127.0.0.1:8080
```

Add the following directives to your NGINX configuration:

```nginx
location / {
    auth_request /cheesewaf-check;
    proxy_pass http://backend_upstream;
}

location = /cheesewaf-check {
    internal;
    proxy_pass http://127.0.0.1:9080/nginx/auth;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header X-Original-URI $request_uri;
    proxy_set_header X-Original-Method $request_method;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Host $host;
    proxy_connect_timeout 100ms;
    proxy_read_timeout 1s;
    # If CHEESEWAF_ADAPTER_TOKEN is configured, inject
    # X-CheeseWAF-Adapter-Token from a secret-backed variable here.
}
```

### Security & Fault Tolerance

- **Token Authentication**: When `CHEESEWAF_ADAPTER_TOKEN` is configured, requests must include the `X-CheeseWAF-Adapter-Token` header.
- **Fail-Closed Protection**: If the CheeseWAF core engine is unreachable, `adapterd` returns `503 Service Unavailable` by default, preventing uninspected traffic from reaching upstreams.

---

## Security Plugins & Resource Packages

CheeseWAF loads external security rules via [CheeseSec_Plugin](https://github.com/LaokeQwQ/CheeseSec_Plugin). Packages follow the CRP v1 (CheeseWAF Resources Package) specification using standard ZIP archives with ML-DSA-65 digital signatures.

> **Upgrade:** provision new public keys and re-sign packages before switching. Legacy signatures are not accepted for admission. Back up the audit journal and its matching key before the first start. See the [signature migration guide](docs/architecture/crp-contract.md#signature-migration).

### CRP v1 Specification

- **Package Structure**: A valid `.crp` archive contains `manifest.json`, `signatures/manifest.json`, and `artifact/<file>`.
- **Digital Signatures**: Uses ML-DSA-65 signatures and supports threshold policies (such as 2-of-3 signatures for official releases).
- **Integrity Validation**: Manifests declare a unique SHA-256 payload hash and a monotonic `release_sequence` to prevent version rollbacks and replay attacks.

### CLI Operations

The CheeseWAF CLI provides offline verification and staging commands:

For high-risk operations, add `--high-risk` to **both** commands. Compare the reported algorithm, valid signature count and required threshold before staging.

```bash
# 1. Verify signatures and trust roots offline
cheesewaf crp verify \
  --package ./rules-pack.crp \
  --trust-roots ./trust-roots.json \
  --sources ./sources.json \
  --now "$(date -u +%Y-%m-%dT%H:%M:%SZ)"

# 2. Stage verified package into the protected runtime directory
cheesewaf crp stage \
  --package ./rules-pack.crp \
  --trust-roots ./trust-roots.json \
  --sources ./sources.json \
  --runtime-dir /var/lib/cheesewaf/crp-runtime \
  --now "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
```

Packages that fail signature checks or originate from unregistered sources are rejected by the security engine.

---

## Management Interfaces

CheeseWAF provides three administrative interfaces:

| Interface | Best For | Authentication & Interaction |
| :--- | :--- | :--- |
| **Web Console** | Routine monitoring, rule adjustments, dashboard, log search | Web browser with responsive UI and step-by-step wizard |
| **Terminal CLI** | Automation scripts, headless servers, quick troubleshooting | Run `waf-cli`, supporting subcommands and full-screen TUI |
| **RESTful API** | CI/CD automation, internal DevOps platforms | Standard HTTP endpoints authenticated via Bearer tokens |

---

## Configuration Reference

### Capability Boundaries

| Capability | Current behavior |
| :--- | :--- |
| ACME issue | Available through the site certificate wizard when `acme.enabled` is true; issuance is manual and audited. |
| ACME automatic renewal | Available through the in-process hourly renewal worker. It scans enabled ACME sites, renews certificates within 30 days of expiry, validates SAN/key permissions, persists status, and reloads the site; failures are retained in site status and notifications. |
| OTA updates | Read-only candidate checks; no updater worker installs binaries. |
| Vulnerability feeds | Configuration is retained for compatibility, but no feed worker runs. |
| Diagnostic uploads | Not exposed by the serving composition: no trusted external upload adapter is configured. |
| KMS recovery | Not exposed by the serving composition: no external key provider is configured. |
| Scoped management tokens | The standalone token-service package is not composed into the serving API. |
| Tamper-evident audit signing | Critical events fail closed without a configured signer; the serving composition does not configure one. |
| Request shared state | `storage.redis` is control-plane coordination only. Rate-limit and bot challenge state remain per process; Redis challenge mode is unavailable. |
| gRPC / gRPC-Web | HTTP/2 pass-through is available only after explicit site opt-in. Five-byte message frames, protobuf fields, and `grpc-encoding` are not decoded; request trailers are rejected, while responses retain only `grpc-status`, `grpc-message`, and `grpc-status-details-bin`. Other trailers are removed and their names are logged. |

The console exposes these boundaries in its capabilities response so an unavailable worker is not presented as an active feature.

WebSocket, gRPC, and other streaming upgrades do not enter the semantic WAF after the connection is established. They are bounded transport pass-through capabilities, not protocol-level message protection. Deploy a protocol-aware gateway upstream when protobuf or frame-level inspection is required.

`ai.knowledge.file` must name a readable regular file, not a symlink, no larger than 2 MiB. A load failure logs a diagnostic and falls back to builtin knowledge when `ai.knowledge.builtin` is `true`, or an empty knowledge base otherwise.

On first launch, the daemon generates `data/config/cheesewaf.yaml` in the data directory (reference template: [configs/cheesewaf.yaml](configs/cheesewaf.yaml)). Core configuration structure:

```yaml
server:
  listen: "127.0.0.1:8080"       # Data plane ingress listener
  admin_listen: "127.0.0.1:9443" # Private management listener; public binding is opt-in
  admin_public: false
  admin_tls:
    enabled: true
  # The installer writes a random security entry after bootstrap

sites:
  - id: "site-demo"
    name: "Demo Site"
    domains: ["demo.example.com"]
    upstreams:
      - address: "192.168.1.100:8080"
        weight: 1
    waf:
      enabled: true
      mode: "block"              # block / monitor / off
      paranoia_level: 3          # Paranoia level (0–5)
      semantic_policy:
        auto_agree: true         # Automatically adopt high-risk findings
      access_control:
        trusted_cidrs: []        # Trusted proxy CIDRs

protection:
  ratelimit:
    enabled: true
    default:
      requests: 100
      window: 60s
      burst: 20
  ip:
    blacklist: []
    whitelist: ["127.0.0.1", "::1"]

ai:
  enabled: true
  provider: "openai"
  api_base: "https://api.example.com/v1"
  model: "provider-default"
```

### Rule Batch Import & Export

Custom rules are stored under `sites[].waf.custom_rules`. You can manage them via the console or CLI:

```bash
# View rule YAML template
waf-cli --config ./data/config/cheesewaf.yaml rules example --format yaml

# Import custom rules (validates and deduplicates automatically)
waf-cli --config ./data/config/cheesewaf.yaml rules import --site default --file custom_rules.yaml

# Export the saved rules for this site
waf-cli --config ./data/config/cheesewaf.yaml rules export --site default --format json
```

After a CLI import or a direct edit to the main configuration file, restart the service and verify the active rules. The service does not watch that file or reload it on `SIGHUP`. To update site rules without restarting, save them in the console. For system settings, check the `restart_required` field in the API response.

---

## Tech Stack

| Module | Technologies |
| :--- | :--- |
| **Networking** | Go 1.27, `chi` router, quic-go (HTTP/3 support) |
| **Inspection Engine** | In-process AST semantic parser, client soft fingerprinting, sharded sliding-window rate limiting |
| **Asynchronous Review** | Memory and persistent queues, standard-compatible protocol adapters |
| **Storage** | Embedded SQLite state storage; optional asynchronous PostgreSQL log sink |
| **Frontend** | React 18, TypeScript, Vite, Tailwind CSS, shadcn/ui, TanStack Query |
| **Terminal Tooling** | Cobra CLI, Bubble Tea TUI framework |

---

## Production Build Guidelines

Production frontend assets must be built using `bash scripts/ci/build-web.sh`. This script excludes local debugging tools and developmental scripts, verifying artifact purity and failing if non-production markers are detected.

---

## Development & Testing

### Prerequisites

- Go `1.27.5` or higher
- Node.js `24.x` and npm

### Build Commands

```bash
# 1. Clone repository
git clone https://github.com/LaokeQwQ/CheeseWAF.git
cd CheeseWAF

# 2. Build Web static assets
bash scripts/ci/build-web.sh

# 3. Build backend executable
go build -o bin/cheesewaf ./cmd/cheesewaf

# 4. Create runtime configuration and start service
mkdir -p ./data/config
cp ./configs/cheesewaf.yaml ./data/config/cheesewaf.yaml
./bin/cheesewaf serve --config ./data/config/cheesewaf.yaml --data-dir ./data
```

### Automated Testing

```bash
# Backend unit tests
go test -v ./cmd/... ./internal/...
go vet ./cmd/... ./internal/...

# Frontend type checks and component tests
cd web && npm run typecheck && npm test && cd ..

# Acceptance smoke checks
bash scripts/acceptance/get-started.sh
```

---

## Corpus Governance & Security Evaluation

CheeseWAF maintains a governed test corpus pipeline. Datasets follow a strict progression: global deduplication -> structural triage -> semantic curation -> dual-stage cross-review.

```bash
# Audit available corpora and generate triage reports
make corpus-governance

# Build hash-pinned regression snapshots and run evaluation
make security-corpus
```

The repository's current evaluation gate uses snapshots of at least 250 benign requests and 10,000 attack samples with an internal baseline of **FPR < 0.8%** and **TPR >= 99%**. These are CI corpus thresholds, not a production guarantee; results vary with traffic, site policy, and detector profile.

---

## Documentation

- [ACME Certificate Reload Profiles](docs/acme.md)
- [Protection Policy Specification](docs/protection-policy-roadmap.md)
- [Corpus Governance & Evaluation Platform](docs/semantic-corpus-governance.md)
- [Paranoia Level Code Mapping](docs/paranoia-level-implementation.md)
- [Performance Optimization Notes](docs/performance-optimization.md)
- [Windows Packaging Guide](deploy/windows/README.md)

---

## License

This project is licensed under the [Apache License 2.0](LICENSE).

---

<p align="center">Made with ❤️ by CheeseSec Team</p>
