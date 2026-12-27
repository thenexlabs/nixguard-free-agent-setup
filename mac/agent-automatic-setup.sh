#!/bin/bash
#
# NixGuard/Wazuh Agent Setup Script for macOS
# This script is idempotent, uses modern API-based registration, and includes
# an intelligent, compliance-driven feature installation based on user preferences.
#
# Usage (as a single command):
# curl -sS https://.../agent-automatic-setup.sh | sudo bash -s -- <MANAGER_IP> <AGENT_NAME> <GROUP_LABEL> [--requires-encryption]
#

# Exit immediately if any command fails for robust error handling.
set -e
# Ensure the ERR trap is inherited by functions, command substitutions, and subshells.
set -E

# --- 1. Validate Input & Define Variables ---
# Positional arguments, then optional flags set by the NixGuard app from the account's compliance standards:
#   --requires-encryption  install the disk-encryption status check
#   --soc2                 install the NixGuard SOC 2 SCA policy locally on this endpoint
REQUIRES_ENCRYPTION=false
SOC2=false
#   --agent-key <key>      the key of the one agent the NixGuard app registered for this command; the agent
#                          uses it instead of enrolling itself (shared managers no longer accept self-enrollment)
AGENT_KEY=""
POSITIONAL=()
while [ "$#" -gt 0 ]; do
    case "$1" in
        --requires-encryption) REQUIRES_ENCRYPTION=true ;;
        --soc2) SOC2=true ;;
        --agent-key) AGENT_KEY="${2:-}"; shift ;;
        --*) echo "Unknown option: $1" >&2; exit 1 ;;
        *) POSITIONAL+=("$1") ;;
    esac
    shift
done
set -- "${POSITIONAL[@]}"

if [ "$#" -ne 3 ]; then
    echo "Error: Invalid number of arguments." >&2
    echo "Usage: sudo bash -s -- <MANAGER_IP> <AGENT_NAME> <GROUP_LABEL> [--requires-encryption]" >&2
    exit 1
fi

MANAGER_IP=$1
AGENT_NAME=$2
# The account's agent group on the shared manager (the NixGuard app passes it). Agents used to enroll
# into "default", where customers' agents were mixed and the group cleanup removed all but one.
GROUP_LABEL=$3

# Agent names are global on the shared manager. A short suffix derived from the group label makes this
# name unique to this account, so a reinstall replaces only this account's own agent.
NAME_SUFFIX=$(printf '%s' "$GROUP_LABEL" | shasum -a 256 | cut -c1-6)
case "$AGENT_NAME" in *"-$NAME_SUFFIX") ;; *) AGENT_NAME="$AGENT_NAME-$NAME_SUFFIX" ;; esac

# URLs
# FIXED: Pointing directly to raw.githubusercontent.com
REPO_BASE_URL="https://raw.githubusercontent.com/thenexlabs/nixguard-free-agent-setup/main/mac"
WAZUH_PKG_URL_INTEL="https://packages.wazuh.com/4.x/macos/wazuh-agent-4.7.4-1.intel64.pkg"
WAZUH_PKG_URL_ARM="https://packages.wazuh.com/4.x/macos/wazuh-agent-4.7.4-1.arm64.pkg"

# FIXED: Appended /active-response/ subfolder to the download URLs
AR_SCRIPT_URL="${REPO_BASE_URL}/active-response/remove-threat.sh"
# The IP block and unblock scripts are shared with the paid installer: one copy, in nixguard-agent-setup.
SHARED_AR_BASE_URL="https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/mac/active-response"
REMEDIATE_SCRIPT_URL="${SHARED_AR_BASE_URL}/nixguard-remediate.sh"
UNBLOCK_SCRIPT_URL="${SHARED_AR_BASE_URL}/nixguard-unblock-ip.sh"
FILEVAULT_SCRIPT_URL="${REPO_BASE_URL}/active-response/filevault_check.sh"
SOC2_POLICY_URL="https://raw.githubusercontent.com/thenexlabs/nixguard-free-agent-setup/main/sca/sca_soc2_macos.yml"

FIM_CONF_URL="${REPO_BASE_URL}/config/fim.conf"

# --- Downloads ---
# What could not be downloaded or done; said at the end instead of a green tick.
MISSED=()

# How long the setup has spent on downloads that failed, waits included. Up to 4 minutes for the whole setup: a server that
# is busy (GitHub answers "too many requests" to a whole office at once) mostly answers again within one or two.
WAITED=0
patient() { # <command that downloads>: again until it works or the time is up
    local wait=3 since
    while :; do
        since=$SECONDS
        "$@" && return 0
        if [ $((WAITED + SECONDS - since + wait)) -gt 240 ]; then WAITED=$((WAITED + SECONDS - since)); return 1; fi
        echo "The download server did not answer. Trying again in $wait seconds..." >&2
        sleep "$wait"
        WAITED=$((WAITED + SECONDS - since)); wait=$((wait * 2 > 60 ? 60 : wait * 2))
    done
}

# <address> <file> <mode> <what is missing without it>. A failed download never leaves a half-written file or an error
# page in place, and never ends the setup.
fetch() {
    local tmp
    tmp=$(mktemp)
    if patient curl -fsSL --connect-timeout 30 -o "$tmp" "$1" && [ -s "$tmp" ] && { [[ "$2" != *.sh ]] || bash -n "$tmp"; } \
        && install -m "$3" -o root -g wazuh "$tmp" "$2"; then
        rm -f "$tmp"
    else
        rm -f "$tmp"
        echo "ERROR: could not download $1" >&2
        MISSED+=("$(basename "$2"): $4")
        return 1
    fi
}

# Before the old agent goes, so a Mac without a connection keeps the agent it has.
download_agent() {
    local arch
    arch=$(uname -m)
    case "$arch" in
        x86_64) WAZUH_PKG_URL=$WAZUH_PKG_URL_INTEL ;;
        arm64) WAZUH_PKG_URL=$WAZUH_PKG_URL_ARM ;;
        *) echo "Error: Unsupported architecture: $arch" >&2; exit 1 ;;
    esac
    AGENT_PKG=$(mktemp -d)/wazuh-agent.pkg
    echo "Downloading the agent..."
    if ! patient curl -fsSL --connect-timeout 30 -o "$AGENT_PKG" "$WAZUH_PKG_URL"; then
        echo "ERROR: could not download the agent from packages.wazuh.com. Nothing on this Mac was changed." >&2
        echo "Check the internet connection, then run the same command again." >&2
        exit 1
    fi
}

say_result() {
    if [ "${#MISSED[@]}" -gt 0 ]; then
        echo "⚠️  The NixGuard agent is installed, but the setup is not complete:"
        printf '   - %s\n' "${MISSED[@]}"
        echo "   If a download failed, check that this Mac can reach raw.githubusercontent.com. Then run the same command again."
    else
        echo "✅ NixGuard agent setup complete and running."
    fi
    echo "One switch only you can turn on: macOS hides Downloads from every security tool until you allow it."
    echo "   System Settings > Privacy & Security > Full Disk Access > +, then press Command-Shift-G and paste"
    echo "   /Library/Ossec/bin/wazuh-syscheckd"
    echo "   Without it NixGuard still watches everything else on this Mac."
}


# Writes the agent key issued by the NixGuard app (base64 of "<id> <name> <ip> <key>") to client.keys.
import_agent_key() {
    local keysFile="$1" decoded
    decoded=$(printf '%s' "$AGENT_KEY" | base64 --decode 2>/dev/null || true)
    if ! printf '%s' "$decoded" | grep -qE '^[0-9]{3,8} [A-Za-z0-9._-]+ [^ ]+ [0-9a-f]{32,128}$'; then
        echo "Error: the agent key is not valid. Create a new install command in NixGuard." >&2
        exit 1
    fi
    printf '%s\n' "$decoded" | sudo tee "$keysFile" >/dev/null
    sudo chown root:wazuh "$keysFile"
    sudo chmod 640 "$keysFile"
    echo "Agent key installed for $(printf '%s' "$decoded" | cut -d' ' -f2)."
}

# --- 4. Uninstall Existing Agent (for Idempotency) ---
uninstall_wazuh_agent() {
    echo "--- Checking for existing Wazuh Agent installation ---"
    if [ -f "/Library/Ossec/bin/wazuh-control" ]; then
        echo "Stopping any running Wazuh agent services..."
        /Library/Ossec/bin/wazuh-control stop >/dev/null 2>&1 || true
    fi
    if [ -f "/Library/Ossec/bin/wazuh-uninstall.sh" ]; then
        echo "Found existing agent. Running official uninstaller..."
        /Library/Ossec/bin/wazuh-uninstall.sh >/dev/null 2>&1 || true
    fi
    if [ -d "/Library/Ossec" ]; then
        echo "Forcibly removing Wazuh agent directory for a clean installation..."
        rm -rf /Library/Ossec
        echo "Previous installation completely removed."
    else
        echo "Wazuh Agent not found. No uninstallation needed."
    fi
}

# --- 5. Install New Agent and Register via API ---
install_and_register_agent() {
    echo "--- Installing and Registering Wazuh Agent ---"
    
    # Note: We no longer pass WAZUH_MANAGER here as it's unreliable.
    WAZUH_AGENT_NAME="${AGENT_NAME}" WAZUH_AGENT_GROUP="${GROUP_LABEL}" \
    installer -pkg "$AGENT_PKG" -target /
    
    rm -rf "$(dirname "$AGENT_PKG")"
    echo "Agent package installed."

    if [ -n "$AGENT_KEY" ]; then
        # Registered by the NixGuard app: use its key, no self-enrollment.
        import_agent_key /Library/Ossec/etc/client.keys
    else
        echo "Registering agent '${AGENT_NAME}' with manager..."
        if /Library/Ossec/bin/agent-auth -m "${MANAGER_IP}" -A "${AGENT_NAME}" -G "${GROUP_LABEL}"; then
            echo "Agent successfully registered."
        else
            MISSED+=("registration: this Mac could not register with $MANAGER_IP; it needs to reach ports 1514 and 1515 there")
        fi
    fi
}

# --- 6. Apply Custom FIM and Log Collection Configuration ---
configure_ossec_conf() {
    echo "--- Applying custom NixGuard configuration ---"
    local ossecConfPath="/Library/Ossec/etc/ossec.conf"
    local timeout=30
    local counter=0
    echo "Waiting for configuration file to be created and populated..."

    set +e
    while [ ! -s "$ossecConfPath" ]; do
        if [ $counter -ge $timeout ]; then break; fi
        sleep 1
        counter=$((counter+1))
    done
    set -e

    if [ ! -s "$ossecConfPath" ]; then
        echo "Error: Timed out waiting for '$ossecConfPath' to be created and populated." >&2
        exit 1
    fi
    echo "Configuration file found and is not empty."

    # What NixGuard watches on a Mac: start-up items, AI tools' settings, programs in Downloads. The file says it all.
    local list="/Library/Ossec/etc/nixguard-fim.conf"
    if fetch "$FIM_CONF_URL" "$list" 640 "NixGuard's list of watched folders; only the system's own folders are watched"; then
        cat "$list" >> "$ossecConfPath"
        rm -f "$list"
        echo "Added NixGuard's list of watched folders."
    fi
}

# --- ADDED: CPU/IO Performance Optimization Function (macOS) ---
optimize_syscheck_performance() {
    echo "--- Optimizing Syscheck (FIM) performance to prevent high CPU/IO usage ---"
    local ossecConfPath="/Library/Ossec/etc/ossec.conf"
    
    # The agent's own folders too: with file numbers (inodes) it reports even /bin/bash as changed at every look, because
    # it can't hold the long ones of macOS. A changed file still shows by its hash.
    perl -i -pe 's|<directories([^>]*)>|<directories$1 check_inode="no">| unless /check_inode/' "$ossecConfPath"
    # -0 and no g: only the first <syscheck> block (the agent's own), not the one NixGuard adds.
    # Use perl for robust, cross-platform in-place XML manipulation (bypasses macOS sed quirks)
    perl -0 -i -pe 's|<syscheck>|<syscheck>\n    <max_eps>50</max_eps>\n    <frequency>43200</frequency>\n    <process_priority>10</process_priority>|' "$ossecConfPath"
    perl -0 -i -pe 's|</syscheck>|    <nodiff>/bin</nodiff>\n    <nodiff>/sbin</nodiff>\n    <nodiff>/usr/bin</nodiff>\n    <nodiff>/usr/sbin</nodiff>\n  </syscheck>|' "$ossecConfPath"
    
    echo "Syscheck performance optimized."
}

# --- 7. Install Active Response Scripts ---
install_ar_script() {
    echo "--- Installing Active Response scripts for threat remediation ---"
    local destDir="/Library/Ossec/active-response/bin"
    mkdir -p "$destDir"

    fetch "$AR_SCRIPT_URL" "$destDir/remove-threat.sh" 750 "removing malware NixGuard finds" || true
    fetch "$REMEDIATE_SCRIPT_URL" "$destDir/nixguard-remediate.sh" 750 "blocking an attacker's address" || true
    fetch "$UNBLOCK_SCRIPT_URL" "$destDir/nixguard-unblock-ip.sh" 750 "unblocking an address" || true
    command -v jq >/dev/null 2>&1 || MISSED+=("jq: blocking an address and removing malware need this program (macOS 15 and later have it; before that: brew install jq)")

    echo "Active Response scripts installed."
}

# Wazuh's macOS installer writes an ossec.conf that does not read active-responses.log (its Linux and Windows ones do),
# so without this the manager, and NixGuard, never hear how a fix on this Mac went.
forward_active_responses() {
    local ossecConfPath="/Library/Ossec/etc/ossec.conf"
    if ! grep -q "<location>/Library/Ossec/logs/active-responses.log</location>" "$ossecConfPath"; then
        printf '%s\n' '<ossec_config>' '  <localfile>' '    <location>/Library/Ossec/logs/active-responses.log</location>' '    <log_format>syslog</log_format>' '  </localfile>' '</ossec_config>' >> "$ossecConfPath"
    fi
    echo "Agent reports the result of every fix to the manager."
}

# --- 8. Install and Schedule FileVault Encryption Monitoring ---
install_filevault_monitoring() {
    echo "--- Installing and scheduling FileVault encryption monitoring ---"
    local scriptPath="/Library/Ossec/bin/filevault_check.sh"
    local plistPath="/Library/LaunchDaemons/com.nixguard.filevaultcheck.plist"
    local ossecConfPath="/Library/Ossec/etc/ossec.conf"

    fetch "$FILEVAULT_SCRIPT_URL" "$scriptPath" 750 "the disk encryption check your compliance standards ask for" || return 0

    LAUNCHD_PLIST="<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<plist version=\"1.0\">
<dict>
    <key>Label</key>
    <string>com.nixguard.filevaultcheck</string>
    <key>ProgramArguments</key>
    <array><string>/bin/bash</string><string>${scriptPath}</string></array>
    <key>RunAtLoad</key><true/>
    <key>StartInterval</key><integer>300</integer>
    <key>StandardErrorPath</key><string>/dev/null</string>
    <key>StandardOutPath</key><string>/dev/null</string>
</dict>
</plist>"
    echo "$LAUNCHD_PLIST" > "$plistPath"
    chown root:wheel "$plistPath"
    chmod 644 "$plistPath"
    
    # --- FINAL FIX: Suppress the harmless "Unload failed" error message ---
    # We redirect stderr (2) to /dev/null to keep the logs clean for the user.
    launchctl unload "$plistPath" 2>/dev/null || true
    # --- END FIX ---
    
    launchctl load "$plistPath"
    
    echo "Configuring agent to monitor FileVault status log by downloading config..."
    if ! grep -q "filevault_status.log" "$ossecConfPath"; then
        printf '%s\n' '<ossec_config>' '  <localfile>' '    <location>/Library/Ossec/logs/filevault_status.log</location>' '    <log_format>json</log_format>' '  </localfile>' '</ossec_config>' >> "$ossecConfPath"
    fi

    echo "FileVault monitoring script installed and scheduled."
}

# --- 9. Install the NixGuard SOC 2 SCA Policy ---
# A local policy, so it checks this Mac only and may run its own commands (policies the manager sends may not). It is
# written beside its final name and moved into place only when complete. A failed download is a warning: it never stops
# the setup, so this always returns 0.
install_soc2_policy() {
    echo "--- Installing the NixGuard SOC 2 policy ---"
    local scaDir="/Library/Ossec/ruleset/sca"
    local tmp
    if tmp=$(mktemp "$scaDir/.sca_soc2_macos.XXXXXX") \
        && patient curl -fsSL --connect-timeout 30 -o "$tmp" "$SOC2_POLICY_URL" && grep -q '^policy:' "$tmp" \
        && chown root:wazuh "$tmp" && chmod 640 "$tmp" && mv -f "$tmp" "$scaDir/sca_soc2_macos.yml"; then
        echo "Installed the NixGuard SOC 2 policy."
    else
        [ -z "$tmp" ] || rm -f "$tmp" || true
        echo "WARNING: could not install the SOC 2 policy." >&2
        MISSED+=("sca_soc2_macos.yml: the SOC 2 checks")
    fi
}

configure_manager_ip() {
    echo "--- Manually configuring manager IP to ensure correctness ---"
    local ossecConfPath="/Library/Ossec/etc/ossec.conf"
    # Use sed to replace the placeholder with the actual manager IP.
    # This is a fallback for when the installer fails to use the env var.
    # The '' after -i is required for macOS compatibility.
    sed -i '' "s|<address>MANAGER_IP</address>|<address>${MANAGER_IP}</address>|g" "$ossecConfPath"
    echo "Manager IP configured in ossec.conf."
}

# --- Main Execution ---
cleanup_on_failure() {
    echo "❌ An error occurred during setup." >&2
    echo "--- Running automatic cleanup ---" >&2
    if [ -f "/Library/Ossec/bin/wazuh-control" ]; then
        /Library/Ossec/bin/wazuh-control stop >/dev/null 2>&1
    fi
    if [ -d "/Library/Ossec" ]; then
        rm -rf /Library/Ossec
    fi
    echo "Cleanup complete. The agent has been removed from this machine." >&2
}

trap cleanup_on_failure ERR

echo "Starting NixGuard Agent Setup for macOS..."

download_agent
uninstall_wazuh_agent
install_and_register_agent
configure_ossec_conf
optimize_syscheck_performance # Added FIM CPU/IO optimizations
install_ar_script
forward_active_responses

# --- Intelligent Feature Deployment ---

# The NixGuard app passes --requires-encryption when the account's compliance standards require it,
# so the installer never needs an account token.
ENCRYPTION_REQUIRED=$REQUIRES_ENCRYPTION
if [ "$SOC2" = true ]; then
    install_soc2_policy
fi

# 3. Make the final decision.
if [ "$ENCRYPTION_REQUIRED" = true ]; then
    install_filevault_monitoring
else
    echo "User's compliance standards do not require encryption monitoring. Skipping." >&2
fi

# --- End of Intelligent Feature Deployment block ---

configure_manager_ip

echo "--- Restarting Wazuh Agent to apply all changes ---"
# By macOS itself, as after a restart of the Mac. Started from Terminal, the agent would have Terminal's rights: it would
# see Downloads now and lose it at the next restart.
/Library/Ossec/bin/wazuh-control stop >/dev/null 2>&1 || true
launchctl kickstart -k system/com.wazuh.agent || true
for _ in $(seq 20); do sleep 3; ! pgrep -x wazuh-agentd >/dev/null || break; done
pgrep -x wazuh-agentd >/dev/null || /Library/Ossec/bin/wazuh-control restart

# Disable the error trap on success
trap - ERR

say_result
