#!/bin/bash
# ./scriptname.sh "your_manager_ip" "your_agent_name" "group_label" [--requires-encryption] [--soc2] [--agent-key <key>]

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

# Check if three arguments are passed
if [ "$#" -ne 3 ]; then
    echo "Usage: ./scriptname.sh <manager_ip> <agent_name> <group_label> [--requires-encryption] [--soc2]"
    exit 1
fi

# Define the manager IP agent name, group label from command-line arguments
MANAGER_IP=$1
AGENT_NAME=$2
GROUP_LABEL=$3

# Agent names are global on the shared manager. A short suffix derived from the group label makes this
# name unique to this account, so a reinstall replaces only this account's own agent.
NAME_SUFFIX=$(printf '%s' "$GROUP_LABEL" | sha256sum | cut -c1-6)
case "$AGENT_NAME" in *"-$NAME_SUFFIX") ;; *) AGENT_NAME="$AGENT_NAME-$NAME_SUFFIX" ;; esac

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

# What could not be downloaded; said at the end instead of a plain success.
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

get() { # <address> <file>: with whichever program this machine has
    if command -v wget >/dev/null 2>&1; then patient wget -q --tries=1 --timeout=30 -O "$2" "$1"; else patient curl -fsSL --connect-timeout 30 -o "$2" "$1"; fi
}

# <address> <file> <mode> <what is missing without it>. A failed download never leaves an empty file in place, and never
# ends the setup.
fetch() {
    local tmp
    tmp=$(mktemp)
    if get "$1" "$tmp" && [ -s "$tmp" ] && { [[ "$2" != *.sh ]] || bash -n "$tmp"; } \
        && sudo install -m "$3" -o root -g wazuh "$tmp" "$2"; then
        rm -f "$tmp"
    else
        rm -f "$tmp"
        echo "ERROR: could not download $1" >&2
        MISSED+=("$(basename "$2"): $4")
        return 1
    fi
}

say_missed() {
    [ "${#MISSED[@]}" -gt 0 ] || return 0
    echo "WARNING: the NixGuard agent is installed, but the setup is not complete. Could not download:" >&2
    printf '   - %s\n' "${MISSED[@]}" >&2
    echo "   Check that this machine can reach raw.githubusercontent.com, then run the same command again." >&2
}

# Before the old agent goes, so a machine without a connection keeps the agent it has.
download_agent() {
    local pkg url
    case "$distro" in
        debian|ubuntu|kali)
            pkg="wazuh-agent_4.9.1-1_${arch/aarch64/arm64}.deb"; url="https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/$pkg" ;;
        centos|rhel|fedora|amzn)
            pkg="wazuh-agent-4.9.1-1.${arch/amd64/x86_64}.rpm"; url="https://packages.wazuh.com/4.x/yum/$pkg" ;;
        *) echo "Unsupported distribution: $distro" >&2; exit 1 ;;
    esac
    AGENT_PKG=$(mktemp -d)/$pkg
    if ! get "$url" "$AGENT_PKG"; then
        echo "ERROR: could not download the agent from packages.wazuh.com. The agent that was here, if any, is untouched." >&2
        echo "Check the internet connection, then run the same command again." >&2
        exit 1
    fi
}

# Function to detect the distribution and architecture
detect_distro_arch() {
    if [ -f /etc/os-release ]; then
        . /etc/os-release
        distro=$ID
    else
        echo "Cannot detect distribution."
        exit 1
    fi

    if [ "$distro" = amzn ] && [ "${VERSION_ID:-}" != 2 ] && [ "${VERSION_ID:-}" != 2023 ]; then
        echo "Error: Amazon Linux ${VERSION_ID:-(unknown version)} is not supported. NixGuard needs Amazon Linux 2 or 2023. Nothing was changed." >&2
        exit 1
    fi

    arch=$(uname -m)
    if [ "$arch" == "x86_64" ]; then
        arch="amd64"
    elif [ "$arch" == "aarch64" ]; then
        arch="aarch64"
    else
        echo "Unsupported architecture: $arch"
        exit 1
    fi
}

# In the system's own folders: the agent runs as root and never sees a copy in somebody's home folder.
has_system_tool() { sudo env PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin sh -c 'command -v "$1"' _ "$1" >/dev/null 2>&1; }

# Amazon Linux: only what this machine lacks. Its own "curl-minimal" clashes with the curl package, and version 2023
# comes without cron and without a firewall tool. Runs before the old agent goes, so a failure here changes nothing.
install_amazon_packages() {
    local missing=()
    has_system_tool curl || missing+=(curl)
    has_system_tool wget || missing+=(wget)
    has_system_tool jq || missing+=(jq)
    has_system_tool auditctl || missing+=(audit)
    # Blocking an attacker's address and isolating a hacked machine need it. Installing it adds no rules.
    has_system_tool iptables || missing+=(iptables)
    # The disk encryption check runs from cron.
    [ "$REQUIRES_ENCRYPTION" != true ] || has_system_tool crontab || missing+=(cronie)
    if [ "${#missing[@]}" -gt 0 ] && ! sudo yum install -y -q "${missing[@]}"; then
        echo "ERROR: could not install ${missing[*]} from Amazon's package repositories. The agent that was here, if any, is untouched." >&2
        echo "Check that this machine can reach the internet (in a private subnet it needs a NAT gateway), then run the same command again." >&2
        exit 1
    fi
    if [ "$REQUIRES_ENCRYPTION" = true ] && ! sudo systemctl enable --now crond; then
        echo "WARNING: cron did not start, so the disk encryption check will not run. Look at: systemctl status crond" >&2
    fi
}

# Amazon Linux 2023 ships "-a task,never", which keeps the kernel from auditing any program. Commented out, not deleted.
# auditd refuses "systemctl restart" there, so the rules are loaded again instead.
allow_amazon_auditing() {
    local rules=/etc/audit/rules.d/audit.rules off='^[[:space:]]*-a[[:space:]]+(task,never|never,task)'
    sudo grep -qsE "$off" "$rules" || return 0
    sudo sed -i -E "s/$off/# Turned off by NixGuard, it stops all auditing: &/" "$rules"
    # Rules locked with "-e 2" stay as they are until a restart, and augenrules may not say so.
    if ! sudo augenrules --load >/dev/null 2>&1 || sudo auditctl -l 2>/dev/null | grep -qE "$off"; then
        echo "WARNING: could not load the audit rules now; they load at the next restart." >&2
    fi
}

# Function to uninstall Wazuh agent
uninstall_wazuh_agent() {
    if [ "$distro" == "debian" ] || [ "$distro" == "ubuntu" ] || [ "$distro" == "kali" ]; then
        if systemctl list-units --full --all | grep -Fq 'wazuh-agent'; then
            sudo systemctl stop wazuh-agent
            sudo dpkg -r wazuh-agent
        else
            echo "wazuh-agent is not installed"
        fi
    elif [ "$distro" == "centos" ] || [ "$distro" == "rhel" ] || [ "$distro" == "fedora" ] || [ "$distro" == "amzn" ]; then
        if systemctl list-units --full --all | grep -Fq 'wazuh-agent'; then
            sudo systemctl stop wazuh-agent
            sudo rpm -e wazuh-agent
        else
            echo "wazuh-agent is not installed"
        fi
    else
        echo "Unsupported distribution: $distro"
        exit 1
    fi
}

# Function to fix broken dependencies and ensure auditd is installed and running
fix_dependencies() {
    echo "Starting dependency fix process..."

    if [ "$distro" == "debian" ] || [ "$distro" == "ubuntu" ] || [ "$distro" == "kali" ]; then
        # Update the package lists
        sudo DEBIAN_FRONTEND=noninteractive apt-get update
        if [ $? -ne 0 ]; then
            echo "Failed to update package lists. Please check your network connection."
            return 1
        fi

        # Attempt to fix broken dependencies
        sudo DEBIAN_FRONTEND=noninteractive apt-get -f install -y
        if [ $? -ne 0 ]; then
            echo "Failed to fix broken dependencies. Please check the logs for more details."
            return 1
        fi

        sudo apt-get install -y auditd audispd-plugins
        if [ $? -ne 0 ]; then
            echo "Failed to install auditd on $distro. Please check the logs for more details."
            return 1
        fi
        sudo systemctl enable auditd
        sudo systemctl start auditd
        if [ $? -ne 0 ]; then
            echo "Failed to start auditd on $distro. Please check the logs for more details."
            return 1
        fi
    elif [ "$distro" == "centos" ] || [ "$distro" == "rhel" ] || [ "$distro" == "fedora" ] || [ "$distro" == "amzn" ]; then
        # On Amazon Linux install_amazon_packages already did this.
        [ "$distro" == "amzn" ] || sudo yum install -y audit
        if [ $? -ne 0 ]; then
            echo "Failed to install auditd on $distro. Please check the logs for more details."
            return 1
        fi
        [ "$distro" != amzn ] || allow_amazon_auditing
        sudo systemctl enable auditd
        sudo systemctl start auditd
        if [ $? -ne 0 ]; then
            echo "Failed to start auditd on $distro. Please check the logs for more details."
            return 1
        fi
    else
        echo "Unsupported distribution: $distro"
        return 1
    fi

    # Ensure auditd is not disabled by default
    if [ "$distro" != "amzn" ] && auditctl -l | grep -q '^-a never,task'; then
        sudo sed -i '/^-a never,task/d' /etc/audit/rules.d/audit.rules
        sudo systemctl restart auditd
    fi

    echo "Dependency fix process completed successfully."
    return 0
}

remove_directories_tags() {
    local ossecConfPath=$1

    # Backup the original file
    sudo cp $ossecConfPath ${ossecConfPath}.bak

    # Remove all <directories> tags and their content
    sudo sed -i '/<directories>/,/<\/directories>/d' $ossecConfPath

    echo "All <directories> tags have been removed."
}

add_new_directories() {
    local ossecConfPath=$1
    shift
    local directories=("$@")

    # Check if the syscheck section exists
    if ! sudo grep -q "<syscheck>" $ossecConfPath; then
        # If syscheck section does not exist, create it
        sudo sed -i '/<\/ossec_config>/i \ \ <syscheck>\n\ \ </syscheck>' $ossecConfPath
    fi

    # Find the line number of the comment containing the word "Directories"
    local line_number=$(sudo grep -n "Directories" $ossecConfPath | cut -d: -f1)

    # Insert the new directories after the comment containing the word "Directories"
    for (( i=${#directories[@]}-1 ; i>=0 ; i-- )); do
        sudo sed -i "${line_number}a \ \ ${directories[$i]}" $ossecConfPath
    done

    echo "New <directories> tags have been added after the comment containing the word 'Directories'."
}

add_ignore_directories() {
    local ossecConfPath=$1
    shift
    local ignore_directories=("$@")

    # Check if the syscheck section exists
    if ! sudo grep -q "<syscheck>" $ossecConfPath; then
        # If syscheck section does not exist, create it
        sudo sed -i '/<\/ossec_config>/i \ \ <syscheck>\n\ \ </syscheck>' $ossecConfPath
    fi

    # Find the line number of the comment containing the words "Files/directories to ignore"
    local line_number=$(sudo grep -n "<!-- Files/directories to ignore -->" $ossecConfPath | cut -d: -f1)

    # Insert the new ignore directories after the comment
    for (( i=${#ignore_directories[@]}-1 ; i>=0 ; i-- )); do
        sudo sed -i "${line_number}a \ \ ${ignore_directories[$i]}" $ossecConfPath
    done

    echo "New <ignore> tags have been added after the comment 'Files/directories to ignore'."
}

# --- ADDED: Duplicate-Safe XML Performance Injection ---
optimize_syscheck_performance() {
    local ossecConfPath=$1
    echo "Optimizing Syscheck (FIM) performance to prevent high CPU/IO usage..."
    
    # Remove any pre-existing performance tags to prevent XML parser errors from duplicates
    sudo sed -i '/<frequency>/d' $ossecConfPath
    sudo sed -i '/<max_eps>/d' $ossecConfPath
    sudo sed -i '/<process_priority>/d' $ossecConfPath
    sudo sed -i '/<sleep>/d' $ossecConfPath
    sudo sed -i '/<nodiff>/d' $ossecConfPath
    
    # Inject clean, optimized parameters right after the <syscheck> tag
    sudo sed -i '/<syscheck>/a \ \ \ \ <max_eps>50</max_eps>\n\ \ \ \ <frequency>43200</frequency>\n\ \ \ \ <process_priority>10</process_priority>\n\ \ \ \ <sleep>20</sleep>' $ossecConfPath
    
    # Add nodiff tags to prevent memory spikes on large binaries
    sudo sed -i '/<\/syscheck>/i \ \ \ \ <nodiff>/bin</nodiff>\n\ \ \ \ <nodiff>/sbin</nodiff>\n\ \ \ \ <nodiff>/usr/bin</nodiff>\n\ \ \ \ <nodiff>/usr/sbin</nodiff>' $ossecConfPath
    
    echo "Syscheck performance optimized."
}

# Function to install Wazuh agent
install_wazuh_agent() {
    local WAZUH_MANAGER="$MANAGER_IP"
    local WAZUH_AGENT_NAME="$AGENT_NAME"
    local WAZUH_AGENT_GROUP="$GROUP_LABEL"

    echo "Private cloud SOC IP: $WAZUH_MANAGER"
    echo "Agent name: $WAZUH_AGENT_NAME"
    echo "Agent group: $WAZUH_AGENT_GROUP"

    # ==========================================
    # STEP 1: DISTRO-SPECIFIC PACKAGE INSTALLATION
    # ==========================================
    if [ "${AGENT_PKG##*.}" == deb ]; then
        sudo DEBIAN_FRONTEND=noninteractive dpkg -i "$AGENT_PKG"
    else
        sudo WAZUH_MANAGER="$WAZUH_MANAGER" WAZUH_AGENT_NAME="$WAZUH_AGENT_NAME" WAZUH_AGENT_GROUP="$WAZUH_AGENT_GROUP" rpm -ihv "$AGENT_PKG"
    fi
    rm -rf "$(dirname "$AGENT_PKG")"

    # Fix dependencies immediately after package installation
    fix_dependencies

    # ==========================================
    # STEP 2: GLOBAL AGENT CONFIGURATION
    # ==========================================
    ossecConfPath="/var/ossec/etc/ossec.conf"

    # Set the manager IP in the ossec.conf file
    sudo sed -i "s/<address>.*<\/address>/<address>${WAZUH_MANAGER}<\/address>/g" "$ossecConfPath"

    # Define the enrollment section
    ENROLLMENT_SECTION="<enrollment>\n\t<enabled>yes</enabled>\n\t<manager_address>${WAZUH_MANAGER}</manager_address>\n\t<agent_name>${WAZUH_AGENT_NAME}</agent_name>\n</enrollment>"

    # Add the enrollment section to the ossec.conf file, in place of the one the .rpm package writes by itself. Taking
    # away only its opening tag left a file the agent could not read. Written back into the same file: owner and mode stay.
    local newConf
    newConf=$(mktemp)
    sudo awk -v enrollment="$ENROLLMENT_SECTION" '
        /<client>/ { print; print enrollment; next }
        /<enrollment>/ { inside = 1 }
        !inside { print }
        /<\/enrollment>/ { inside = 0 }
    ' "$ossecConfPath" > "$newConf" && [ -s "$newConf" ] && sudo tee "$ossecConfPath" < "$newConf" >/dev/null || {
        echo "ERROR: could not write $ossecConfPath. Check that the disk is not full, then run the same command again." >&2
        rm -f "$newConf"; exit 1
    }
    rm -f "$newConf"

    # Ensure the group section exists (Critical for multi-tenant shared servers)
    if ! grep -q '<groups>' "$ossecConfPath"; then
        groupSection="<groups>${GROUP_LABEL}</groups>"
        sudo sed -i "/<\/enrollment>/i $groupSection" "$ossecConfPath"
    fi

    # Define the new directories to monitor (Optimized: /home is scheduled realtime="no" to prevent CPU melt)
    directories=(
        "<directories check_all=\"yes\" realtime=\"yes\">/root</directories>"
        "<directories check_all=\"yes\" realtime=\"no\">/home</directories>"
    )

    # Multi-Tenant Regex Ignores (Covers all users on shared servers dynamically)
    ignore_directories=(
        # "sregex" knows only ^ $ and |, so "[^/]+" and "\." never matched anything. Only storage that nothing runs from:
        # .config holds start-up programs and stays watched.
        "<ignore type=\"sregex\">/node_modules/|/node_modules$|/.git/objects/|/.git/logs/|/.git/refs/|/.local/share/Trash/|/.xsession-errors$|/.xsession-errors.old$</ignore>"
        "<ignore type=\"sregex\">/.cache/google-chrome/|/.cache/chromium/|/.cache/microsoft-edge/|/.cache/BraveSoftware/|/.cache/mozilla/|/.cache/thumbnails/|/.cache/fontconfig/|/.cache/mesa_shader_cache/|/.cache/mesa_shader_cache_db/|/.npm/_cacache/</ignore>"
        "<ignore>/root/.wget-hsts</ignore>"
        "<ignore>/root/.rpmdb</ignore>"
    )

    # Apply FIM directory configurations
    remove_directories_tags $ossecConfPath
    add_new_directories $ossecConfPath "${directories[@]}"
    add_ignore_directories $ossecConfPath "${ignore_directories[@]}"

    # Optimize Syscheck CPU/IO Performance
    optimize_syscheck_performance $ossecConfPath

    echo "Directory monitoring configuration added successfully."

    # ==========================================
    # COMPLIANCE: ENCRYPTION CHECK (LUKS) AND SOC 2 POLICY
    # ==========================================
    if [ "$REQUIRES_ENCRYPTION" = true ]; then
        echo "Compliance standards require endpoint encryption tracking. Installing LUKS monitor..."
        luksScriptPath="/var/ossec/bin/luks_check.sh"
        if fetch "https://raw.githubusercontent.com/thenexlabs/nixguard-free-agent-setup/main/linux/active-response/luks_check.sh" "$luksScriptPath" 750 "the disk encryption check your compliance standards ask for"; then
            (sudo crontab -l 2>/dev/null | grep -v "luks_check.sh" || true; echo "*/10 * * * * $luksScriptPath >/dev/null 2>&1") | sudo crontab -
            if ! sudo grep -q "/var/log/luks_status.log" "$ossecConfPath"; then
                printf '%s\n' '<ossec_config>' '  <localfile>' '    <location>/var/log/luks_status.log</location>' '    <log_format>json</log_format>' '  </localfile>' '</ossec_config>' | sudo tee -a "$ossecConfPath" >/dev/null
            fi
        fi
    fi
    if [ "$SOC2" = true ]; then
        # Local policy: it checks this endpoint only, and may run its own commands (remote policies may not).
        if fetch "https://raw.githubusercontent.com/thenexlabs/nixguard-free-agent-setup/main/sca/sca_soc2_linux.yml" /var/ossec/ruleset/sca/sca_soc2_linux.yml 640 "the SOC 2 checks"; then
            echo "Installed the NixGuard SOC 2 policy."
        fi
    fi

    # ==========================================
    # STEP 3: ACTIVE RESPONSE REMEDIATION DEPLOYMENT
    # ==========================================
    # Install jq dependency
    if [ "$distro" == "debian" ] || [ "$distro" == "ubuntu" ] || [ "$distro" == "kali" ]; then
        sudo apt update -qq
        sudo apt -y install jq
    elif [ "$distro" == "centos" ] || [ "$distro" == "rhel" ] || [ "$distro" == "fedora" ]; then
        sudo yum install -y -q jq
    fi

    destDir="/var/ossec/active-response/bin"
    sudo mkdir -p $destDir

    local base="https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/linux/active-response"
    fetch "$base/remove-threat.sh" "$destDir/remove-threat.sh" 750 "removing malware NixGuard finds"
    fetch "$base/nixguard-remediate.sh" "$destDir/nixguard-remediate.sh" 750 "blocking an attacker's address"
    fetch "$base/nixguard-unblock-ip.sh" "$destDir/nixguard-unblock-ip.sh" 750 "unblocking an address"
    fetch "$base/nixguard-harden.sh" "$destDir/nixguard-harden.sh" 750 "the fixes in the NixGuard app's Hardening tab"

    echo "Active Response remediation configurations added successfully."

    # With a key from the NixGuard app: use it, and never self-enroll.
    if [ -n "$AGENT_KEY" ]; then
        import_agent_key /var/ossec/etc/client.keys
        sudo sed -i '/<enrollment>/,/<\/enrollment>/s|<enabled>yes</enabled>|<enabled>no</enabled>|' "$ossecConfPath"
    fi

    # ==========================================
    # STEP 4: SERVICE STARTUP & VERIFICATION
    # ==========================================
    sudo systemctl daemon-reload
    sudo systemctl enable wazuh-agent
    sudo systemctl restart wazuh-agent

    # Verify if the audit rules for monitoring the selected directories are applied
    auditctl -l | grep wazuh_fim

    if ! systemctl is-active --quiet wazuh-agent; then
        echo "WARNING: the NixGuard agent is installed but not running. Look at: journalctl -u wazuh-agent -n 20" >&2
    elif [ "${#MISSED[@]}" -eq 0 ]; then
        echo "NixGuard agent setup and started successfully."
    fi
    say_missed
}

# Main script execution
if [ $# -lt 2 ]; then
    echo "Usage: $0 <WAZUH_MANAGER> <WAZUH_AGENT_NAME>"
    exit 1
fi

# Function calls
detect_distro_arch
download_agent
[ "$distro" != amzn ] || install_amazon_packages
uninstall_wazuh_agent
install_wazuh_agent
