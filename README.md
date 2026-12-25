# NixGuard Free Agent Setup — Wazuh agent installer with group-based enrollment

Wazuh agent installers for NixGuard, the AI-native SOC platform. Enroll Linux and Windows endpoints into a NixGuard agent group with a group label, no API key.

## What is it

This repository holds endpoint onboarding scripts for [NixGuard](https://nixguard.com), an AI-native active security operations center (SOC) and continuous compliance platform built on Wazuh open-source SIEM/XDR telemetry.

It is the group-label variant of [nixguard-agent-setup](https://github.com/thenexlabs/nixguard-agent-setup). On Linux and Windows the setup script takes a **group label** instead of an API key and enrolls the agent into that group on your NixGuard manager, which suits a shared, multi-tenant manager. Each script installs the official [Wazuh](https://wazuh.com) agent, applies a tuned file integrity monitoring (FIM) profile and deploys NixGuard active-response scripts for threat remediation. Matching removal scripts uninstall the agent cleanly.

## Features

- **Cross-platform endpoint security agent**: Linux (Debian, Ubuntu, Kali, CentOS, RHEL, Fedora, Amazon Linux 2 and 2023), macOS (Intel and Apple silicon) and Windows.
- **Group-based enrollment**: the agent is registered with an agent group (`<groups>` in the enrollment block), so endpoints land in the right tenant or policy group.
- **Clean reinstall**: any existing Wazuh agent is stopped and removed before the new one is installed.
- **Tuned file integrity monitoring**: rate-limited, low-priority syscheck scans on a 12-hour baseline. On Linux, `/root` is watched in real time, `/home` on a schedule, and per-user cache and config folders are ignored.
- **Compliance-driven checks**: the NixGuard app adds `--requires-encryption` (Windows: `-requiresEncryption`) when your compliance standards include SOC 2, NIST SP 800-53, ISO 27001, GDPR, HIPAA, PCI DSS, PIPEDA or CIS Controls, and `--soc2` (`-soc2`) for SOC 2. The scripts then install a disk-encryption status check (LUKS, FileVault or BitLocker) and the NixGuard SOC 2 SCA policy (`sca/`) locally on the endpoint. The scripts never call the NixGuard API.
- **Per-agent keys**: the NixGuard app registers each free endpoint itself and adds `--agent-key <key>` (Windows: `-agentKey`) to the command. The script writes that one agent's key to `client.keys` and turns self-enrollment off, so knowing an account's group label is not enough to join its group. Without a key the old self-enrollment path still runs (until the shared manager closes it).
- **Tenant-unique agent names**: the scripts append a 6-character suffix derived from the group label (`web-01` becomes `web-01-f23132`), so a reinstall replaces only your own earlier agent on a shared manager.
- **Active response for threat detection and remediation**: installs `remove-threat` (quarantine or delete a flagged file) and `nixguard-remediate` (block an IP, restart a service, or upgrade a package).
- **Linux audit support**: installs and enables `auditd`.

## Requirements

| Platform | Requirements |
| --- | --- |
| Linux | Debian, Ubuntu or Kali (apt/dpkg) or CentOS, RHEL, Fedora or Amazon Linux 2 or 2023 (yum/rpm); x86_64 or aarch64; systemd; root via `sudo` |
| macOS | Intel (x86_64) or Apple silicon (arm64); root via `sudo` |
| Windows | 64-bit Windows; PowerShell run as Administrator |

You also need the **address of your NixGuard manager**, an **agent name** for this machine, and your **group label** (all three platforms).

## Quick start / Installation

Download the script for your platform, review it, then run it with administrator rights. Replace the placeholders in angle brackets.

### Linux

```bash
curl -fsSLO https://raw.githubusercontent.com/thenexlabs/nixguard-free-agent-setup/main/linux/agent-automatic-setup.sh
sudo bash agent-automatic-setup.sh <manager_address> <agent_name> <group_label> [--requires-encryption] [--soc2]
```

### Windows (PowerShell as Administrator)

```powershell
Invoke-WebRequest -Uri https://raw.githubusercontent.com/thenexlabs/nixguard-free-agent-setup/main/windows/agent-automatic-setup.ps1 -OutFile agent-automatic-setup.ps1
powershell -ExecutionPolicy Bypass -File .\agent-automatic-setup.ps1 -agentName <agent_name> -ipAddress <manager_address> -groupLabel <group_label> [-requiresEncryption] [-soc2]
```

### macOS

The macOS script takes the group label as its third argument (it used to take an API key and enroll into the `default` group):

```bash
curl -fsSLO https://raw.githubusercontent.com/thenexlabs/nixguard-free-agent-setup/main/mac/agent-automatic-setup.sh
sudo bash agent-automatic-setup.sh <manager_address> <agent_name> <group_label> [--requires-encryption] [--soc2]
```

With `--requires-encryption` it also installs FileVault monitoring. With `--soc2` it also installs the SOC 2 checks for
macOS (`sca/sca_soc2_macos.yml`).

## Usage

### Uninstall the agent

Run from a clone of this repository (`git clone https://github.com/thenexlabs/nixguard-free-agent-setup.git`):

| Platform | Command |
| --- | --- |
| Linux | `sudo bash linux/agent-automatic-remove.sh` |
| macOS | `sudo bash mac/agent-automatic-remove.sh` |
| Windows | `.\windows\agent-automatic-remove.ps1` (PowerShell as Administrator) |

### Verify the agent is running

- Linux: `systemctl status wazuh-agent`
- macOS: `sudo /Library/Ossec/bin/wazuh-control status`
- Windows: `Get-Service WazuhSvc`

### What the scripts change

| | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Wazuh agent | 4.9.1 (`.deb` / `.rpm`), service `wazuh-agent` | 4.7.4 (`.pkg`), installed under `/Library/Ossec` | 4.9.1 (`.msi`), service `WazuhSvc` |
| Extra packages | `auditd` and `audispd-plugins` (`audit` on RHEL family), `jq`; runs `apt-get -f install` on Debian family | None. Removing malware and blocking an address need `jq` (macOS 15 and later have it); the setup says so if it is missing | Python 3.12.4 (all users) and PyInstaller, used to build the active-response `.exe` files |
| Encryption check | `luks_check.sh` via root cron every 10 minutes (if required) | `filevault_check.sh` via LaunchDaemon `com.nixguard.filevaultcheck` every 5 minutes (if required) | `bitlocker_check.ps1` via scheduled task `Wazuh-BitLocker-Check` every 5 minutes, as SYSTEM (if required) |
| Active response | `remove-threat.sh`, `nixguard-remediate.sh`, `nixguard-unblock-ip.sh`, `nixguard-harden.sh` | `remove-threat.sh`, `nixguard-remediate.sh`, `nixguard-unblock-ip.sh` | `remove-threat.exe`, `nixguard-remediate.exe`, `nixguard-unblock-ip.exe` |
| Config | Replaces FIM `<directories>` in `ossec.conf` (backup saved as `ossec.conf.bak`), sets manager address and group | Appends [`mac/config/fim.conf`](mac/config/fim.conf) to `ossec.conf` (see [What NixGuard watches on a Mac](#what-nixguard-watches-on-a-mac)) | Adds FIM directories, tuning and group to `ossec.conf` |

If a download fails, the setup tries again, finishes what it can, and ends with a list of what is missing instead of
saying that it worked. If the agent's own installer can't be downloaded, it stops with exit code 1 before it touches the
agent that is there.

### Amazon Linux

Amazon Linux 2 and 2023. Older versions are refused before anything changes. Setup installs only what the machine lacks: `curl`, `wget`, `jq`, `audit`,
`iptables` (it adds no rules) and, for the disk encryption check, `cronie`, with cron switched on.
Amazon Linux 2023 ships the audit rule `-a task,never`, which stops the kernel from auditing any program. Setup
comments it out in `/etc/audit/rules.d/audit.rules` and loads the rules again; uninstalling does not put it back.

`bash tests/amazon-linux.sh` (Docker, about 3 minutes) runs the setup, a failed setup, a second setup and the uninstall on both versions
against a real Wazuh manager, and checks the scans, an SSH alert and an IP block. It uses Amazon's container images on x86_64.
**Not tried yet:** a real EC2 machine, ARM64 (Graviton), SELinux, and `auditd` running with the audit rules loaded in Amazon's own kernel.

### What NixGuard watches on a Mac

Besides Wazuh's own list (`/etc` and the system's programs), the setup adds:

| What | Where | When |
|---|---|---|
| Start-up items: new, changed, deleted | `/Library/LaunchAgents`, `/Library/LaunchDaemons`, every person's `~/Library/LaunchAgents` | When the agent starts and every 12 hours |
| The names of all start-up items | The same folders | Every 10 minutes |
| AI tools' settings | Cursor, Windsurf, VS Code (`mcp.json`), Claude Desktop, Claude Code, Gemini, Codex | When the agent starts and every 12 hours |
| Downloads: only programs, installers, archives, scripts and Office files with macros, at most 4 folders deep | Every person's `~/Downloads` | When the agent starts and every 12 hours |

NixGuard gets names, sizes, owners, dates and hashes, never what is in a file. Wazuh has no real-time watching on macOS.

macOS hides Downloads from background programs until a person allows it: System Settings > Privacy & Security > Full Disk
Access > +, then Command-Shift-G and `/Library/Ossec/bin/wazuh-syscheckd`. The setup says so at the end; the rest works
without it. Macs enrolled before this file existed don't have the list: run the setup again.

**Network:** the agent connects outbound to your NixGuard manager using the standard Wazuh agent ports (1514/TCP for events, 1515/TCP for enrollment; the scripts do not change them). During setup the scripts also make HTTPS requests to `packages.wazuh.com`, `raw.githubusercontent.com` (this repository and [nixguard-agent-setup](https://github.com/thenexlabs/nixguard-agent-setup), which hosts the shared active-response scripts) and on Windows `python.org` and PyPI. No inbound ports are opened.

**IP block results and unblock:** `nixguard-remediate` and `nixguard-unblock-ip` come from
[nixguard-agent-setup](https://github.com/thenexlabs/nixguard-agent-setup) on every platform, the same copies the paid installer
uses. Each IP block or unblock writes one result line that the NixGuard app reads back, so the app can show the block as
verified and offer Undo. See that repository's README, "IP block results and unblock".

**Updating an enrolled endpoint:** setup downloads the active-response scripts once. To get the current block and unblock
scripts onto an endpoint that is already enrolled, without re-enrolling it, run the update script for its platform from
nixguard-agent-setup (as root or Administrator). It replaces only those scripts; the agent keeps its ID and group.

| Platform | Command |
| --- | --- |
| Linux | `curl -fsSLO https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/linux/update-active-response.sh && sudo bash update-active-response.sh` |
| macOS | `curl -fsSLO https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/mac/update-active-response.sh && sudo bash update-active-response.sh` |
| Windows | `Invoke-WebRequest -Uri https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/windows/update-active-response.ps1 -OutFile update-active-response.ps1; powershell -ExecutionPolicy Bypass -File .\update-active-response.ps1` |

**Warning:** setup removes any existing Wazuh agent on the machine first. On macOS the whole `/Library/Ossec` directory is deleted.

## Repository layout

```text
linux/    agent-automatic-setup.sh, agent-automatic-remove.sh, active-response/
mac/      agent-automatic-setup.sh, agent-automatic-remove.sh, active-response/
windows/  agent-automatic-setup.ps1, agent-automatic-remove.ps1, active-response/
```

## Security

The setup scripts run with root or Administrator rights, so read them before running. To report a vulnerability, please use the security contact listed on [nixguard.com](https://nixguard.com) rather than opening a public issue.

## About NEX Level Labs

NixGuard is built by NEX Level Labs Inc., a deeptech cybersecurity company. Learn more about the [NixGuard AI SOC platform](https://nixguard.com) and [NEX Level Labs](https://thenex.world).
