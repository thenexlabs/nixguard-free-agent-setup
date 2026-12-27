param (
  [string]$agentName,
  [string]$ipAddress,
  [string]$groupLabel,
  # Set by the NixGuard app when the account's compliance standards require endpoint encryption.
  [switch]$requiresEncryption,
  # Set by the NixGuard app when the account's compliance standards include SOC 2.
  [switch]$soc2,
  # The key of the one agent the NixGuard app registered for this command (base64 of "<id> <name> <ip> <key>").
  # The agent uses it instead of enrolling itself; shared managers no longer accept self-enrollment.
  [string]$agentKey
)

if ([string]::IsNullOrWhiteSpace($groupLabel)) {
    Write-Error "Usage: agent-automatic-setup.ps1 -agentName <name> -ipAddress <manager> -groupLabel <group> [-requiresEncryption] [-soc2]"
    exit 1
}

# Agent names are global on the shared manager. A short suffix derived from the group label makes this
# name unique to this account, so a reinstall replaces only this account's own agent.
$sha256 = [System.Security.Cryptography.SHA256]::Create()
$nameSuffix = (-join ($sha256.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($groupLabel)) | ForEach-Object { $_.ToString('x2') })).Substring(0, 6)
if (-not $agentName.EndsWith("-$nameSuffix")) { $agentName = "$agentName-$nameSuffix" }
Write-Host "Agent name: $agentName"

# Check if the system is 64-bit or 32-bit
if ([IntPtr]::Size -eq 8) {
    # For 64-bit Windows
    $ossecAgentPath = "C:\\Program Files (x86)\\ossec-agent"
} else {
    # For 32-bit Windows
    $ossecAgentPath = "C:\\Program Files\\ossec-agent"
}

$configPath = $ossecAgentPath + "\\ossec.conf"

# Open PowerShell as an Administrator to run this script

# What could not be downloaded or built; said at the end instead of a plain success.
$script:missed = @()

# How long the setup has spent on downloads that failed, waits included. Up to 4 minutes for the whole setup: a server that
# is busy (GitHub answers "too many requests" to a whole office at once) mostly answers again within one or two.
$script:waited = 0

# Downloads one file, again until it works or that time is up. $false, and nothing left behind, when it could not.
function Get-NixGuardFile([string]$url, [string]$path) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $wait = 3
    while ($true) {
        $since = Get-Date
        try {
            Invoke-WebRequest -Uri $url -OutFile $path -UseBasicParsing -ErrorAction Stop
            if ((Get-Item -LiteralPath $path).Length -gt 0) { return $true }
            $problem = 'the file is empty'
        } catch { $problem = $_.Exception.Message }
        $lost = ((Get-Date) - $since).TotalSeconds
        if ($script:waited + $lost + $wait -gt 240) { $script:waited += $lost; break }
        Write-Host "The download server did not answer. Trying again in $wait seconds..."
        Start-Sleep -Seconds $wait
        $script:waited += $lost + $wait; $wait = [Math]::Min($wait * 2, 60)
    }
    Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    Write-Warning "Could not download ${url}: $problem"
    return $false
}

# Downloads one of NixGuard's programs and builds its .exe into the agent's folder. $what is what is missing without it.
function Install-NixGuardProgram([string]$name, [string]$what) {
    $source = Join-Path $buildDir "$name.py"
    $built = Join-Path $buildDir "dist\$name.exe"
    $target = Join-Path $destDir "$name.exe"
    Remove-Item -LiteralPath $built -Force -ErrorAction SilentlyContinue
    if (Get-NixGuardFile "https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/windows/active-response/$name.py" $source) {
        & $python -m PyInstaller -F $source | Out-Host
        if (Test-Path -LiteralPath $built) { Move-Item -LiteralPath $built -Destination $target -Force }
    }
    if (-not (Test-Path -LiteralPath $target)) { $script:missed += "$name.exe: $what" }
}

function Uninstall-WazuhAgent {

    Write-Host "--- Starting Wazuh Agent Uninstall Process ---" -ForegroundColor Yellow

    # Step 1: Attempt to stop the service first to release file locks.
    Write-Host "Attempting to stop the Wazuh Agent service (WazuhSvc)..."
    $service = Get-Service -Name "WazuhSvc" -ErrorAction SilentlyContinue
    if ($service.Status -ne 'Stopped') {
        Stop-Service -Name "WazuhSvc" -Force -ErrorAction SilentlyContinue
        # Give the service a few seconds to fully terminate its processes
        Write-Host "Waiting 5 seconds for processes to terminate..."
        Start-Sleep -Seconds 5
    }

    # Step 2: Find the Wazuh Agent installation by checking the registry (much faster and more reliable than Get-WmiObject).
    Write-Host "Searching for Wazuh Agent in the list of installed programs..."
    $uninstallPaths = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"
    )
    $wazuhApp = Get-ItemProperty -Path $uninstallPaths -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like "Wazuh Agent" }

    # Step 3: Check if the agent was found and act accordingly.
    if (-not $wazuhApp) {
        # --- AGENT NOT FOUND ---
        Write-Host "SUCCESS: Wazuh Agent was not found in the list of installed programs. No action needed." -ForegroundColor Green
        # The return command exits the function immediately.
        return
    }

    # --- AGENT WAS FOUND ---
    Write-Host "Found Wazuh Agent. Running the official uninstaller silently..."
    
    # The UninstallString contains the command to run, e.g., "MsiExec.exe /I{PRODUCT-CODE-GUID}"
    # We will modify it to run silently.
    $uninstallCommand = $wazuhApp.UninstallString
    if ($uninstallCommand -like "MsiExec.exe*") {
        # For MSI packages, we replace the interactive flag (/I) with the uninstall flag (/X) and add the quiet flag (/q).
        $productCode = $wazuhApp.PSChildName
        $command = "msiexec.exe"
        $arguments = "/x $productCode /q"
        Write-Host "Executing: $command $arguments"
        Start-Process -FilePath $command -ArgumentList $arguments -Wait -NoNewWindow
    } else {
        # Fallback for non-MSI installers, though Wazuh uses MSI.
        Write-Host "Executing non-MSI uninstaller: $uninstallCommand"
        Start-Process -FilePath $uninstallCommand -ArgumentList "/S" -Wait -NoNewWindow # /S is a common silent flag
    }
    
    Write-Host "Uninstaller process has finished."

    # --- Final Cleanup ---
    # After a proper uninstall, the directory should be gone, but we check just in case.
    $agentDir = "C:\Program Files (x86)\ossec-agent"
    if (Test-Path $agentDir) {
        Write-Host "Performing post-uninstall cleanup of the installation directory..."
        Remove-Item -Recurse -Force $agentDir -ErrorAction SilentlyContinue
        
        # Final check
        if (!(Test-Path $agentDir)) {
            Write-Host "Directory successfully removed." -ForegroundColor Green
        } else {
            # If it still fails, it's likely a stubborn orphaned process.
            Write-Error "FAILED to remove directory: $agentDir. A process may still be locking it. Please remove it manually or reboot."
        }
    } else {
        Write-Host "Wazuh Agent uninstall complete." -ForegroundColor Green
    }
}

# --- Run the function ---
# The installer comes first, so a machine without a connection keeps the agent it has.
if (-not (Get-NixGuardFile "https://packages.wazuh.com/4.x/windows/wazuh-agent-4.9.1-1.msi" "${env:tmp}\wazuh-agent")) {
    Write-Host "ERROR: could not download the agent from packages.wazuh.com. The agent that was here, if any, is untouched." -ForegroundColor Red
    Write-Host "Check the internet connection, then run the same command again."
    exit 1
}
Uninstall-WazuhAgent

# Kill the cached file
Remove-Item -Path (Join-Path -Path $env:TEMP -ChildPath "agent-automatic-setup.ps1") -ErrorAction SilentlyContinue

# Install the Wazuh agent
## loop until file is gone
$fileExists = $true
while ($fileExists) {
    if (Test-Path -Path $configPath) {
        Write-Host ".."
        Start-Sleep -Seconds 3
    } else {
        $fileExists = $false
        Write-Host "."
    }
}

$maxRetries = 4
$retryCount = 0

do {
    # We build the command that we know works manually into a single string.
    # The grave accent (`) is used to escape the inner double quotes around the path.
    $workingCommand = "msiexec.exe /i `"`${env:tmp}\wazuh-agent`" /q WAZUH_MANAGER='$ipAddress' WAZUH_REGISTRATION_SERVER='$ipAddress' WAZUH_AGENT_GROUP='$groupLabel' WAZUH_AGENT_NAME='$agentName'"

    # We now execute this command in a new, clean PowerShell process.
    # This breaks out of the parent script's restricted context and mimics a manual execution.
    $wazuhInstaller = Start-Process powershell.exe -ArgumentList "-ExecutionPolicy Bypass -NoProfile -Command `"$workingCommand`"" -PassThru -Wait

    if ($wazuhInstaller.ExitCode -ne 0) {
        Write-Host "Installer process exited with code $($wazuhInstaller.ExitCode)"
        $retryCount++
        if ($retryCount -le $maxRetries) {
            Write-Host "Retrying installation ($retryCount of $maxRetries)..."
            Start-Sleep -Seconds 10
        } else {
            Write-Host "Installation failed after $maxRetries attempts."
            exit $wazuhInstaller.ExitCode
        }
    } else {
        break
    }
} while ($true)

$counter = 0
$fileExists = $false
while (-not $fileExists) {
    if (Test-Path -Path $configPath) {
        $fileExists = $true
        Write-Host "."
    } else {
        if ($counter -ge 60) {
            Write-Host "ERROR: the agent did not install: $configPath is not there after 3 minutes. Run the same command again." -ForegroundColor Red
            exit 1
        }
        Write-Host ".."
        Start-Sleep -Seconds 3
    }
    $counter++
}

# This acts as a final safeguard to ensure the IP is correct.
$config = Get-Content -Path $configPath
$config = $config -replace '<address>0.0.0.0</address>', "<address>$ipAddress</address>"
Set-Content -Path $configPath -Value $config

# //////////////////////////////////////////////////////////////////////////////////////////////////////////

# Compliance-driven encryption monitoring. The NixGuard app passes -requiresEncryption when the account's
# standards (SOC 2, NIST SP 800-53, ISO 27001, GDPR, HIPAA, PCI DSS, PIPEDA, CIS Controls) require it,
# so the installer never needs an account token.
    if ($requiresEncryption) {
        Write-Host "Compliance standards require endpoint encryption. Configuring BitLocker monitoring for Wazuh." -ForegroundColor Green

        # --- Define Paths and URL ---
        # FIXED: Changed to direct raw.githubusercontent.com URL and added /active-response/ subfolder
        $bitlockerScriptUrl = "https://raw.githubusercontent.com/thenexlabs/nixguard-free-agent-setup/main/windows/active-response/bitlocker_check.ps1"
        $wazuhAgentPath = "C:\Program Files (x86)\ossec-agent"
        $destinationScriptPath = Join-Path $wazuhAgentPath "bitlocker_check.ps1"
        
        # Download the PowerShell check script from GitHub ---
        Write-Host "Downloading BitLocker check script from $bitlockerScriptUrl..."
        if (-not (Get-NixGuardFile $bitlockerScriptUrl $destinationScriptPath)) {
            $script:missed += "bitlocker_check.ps1: the disk encryption check your compliance standards ask for"
        }

        Write-Host "Creating a reliable, repeating Scheduled Task for BitLocker monitoring..."
        try {
            # Define the action with the ExecutionPolicy Bypass flag
            $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-ExecutionPolicy Bypass -File `"$destinationScriptPath`""

            # We create a trigger that starts in one minute and repeats every 5 minutes indefinitely.
            $trigger = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddMinutes(1)) -RepetitionInterval (New-TimeSpan -Minutes 5)

            # Define the principal: run as the SYSTEM account for highest reliability.
            $principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest

            # Define the settings for the task to ensure it runs reliably.
            $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable

            # Register the task with the system, replacing it if it already exists.
            Register-ScheduledTask -TaskName "Wazuh-BitLocker-Check" -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description "Periodically checks BitLocker status for Wazuh monitoring." -Force
            
            Write-Host "Successfully created 'Wazuh-BitLocker-Check' scheduled task." -ForegroundColor Green

            # Explicitly run the task immediately after creating it to guarantee a first run.
            Write-Host "Forcing an immediate run of the scheduled task to generate the first log..."
            Start-ScheduledTask -TaskName "Wazuh-BitLocker-Check"
        }
        catch {
            Write-Error "CRITICAL: Failed to create or run the scheduled task. Error: $($_.Exception.Message)"
            exit 1
        }
        # ====================================================================================

        # Modify ossec.conf to monitor the log file created by the Scheduled Task ---
        try {
            Write-Host "Modifying '$configPath' to monitor the BitLocker status log file..."
            [xml]$ossecConf = Get-Content -Path $configPath

            # A) Add the <localfile> block to monitor the output log
            $logFileToMonitor = 'C:\ProgramData\Wazuh\logs\bitlocker_status.log'
            $existingLocalfile = $ossecConf.ossec_config.localfile | Where-Object { $_.location -eq $logFileToMonitor }
            if (-not $existingLocalfile) {
                $localfileNode = $ossecConf.CreateElement('localfile')

                # Tell Wazuh the location of the log file to watch
                $localfileNode.AppendChild($ossecConf.CreateElement('location')).InnerText = $logFileToMonitor

                # Tell Wazuh that every line in this file is a complete JSON object
                $localfileNode.AppendChild($ossecConf.CreateElement('log_format')).InnerText = 'json'
                
                # Add the block to the configuration
                $ossecConf.ossec_config.AppendChild($localfileNode) | Out-Null
                Write-Host "Configured Wazuh to monitor the BitLocker status log file."
            } else {
                Write-Host "BitLocker log file monitoring is already configured. Skipping."
            }

            # B) Add File Integrity Monitoring (FIM) for the agent's own script
            $syscheckNode = $ossecConf.ossec_config.syscheck
            if ($syscheckNode) {
                # Monitor both the script itself and the log it produces for tampering
                $pathsToMonitor = @(
                    "C:\Program Files (x86)\ossec-agent",
                    "C:\ProgramData\Wazuh\logs"
                )
                foreach ($fimPath in $pathsToMonitor) {
                    $existingFimDir = $syscheckNode.directories | Where-Object { $_.'#text' -eq $fimPath }
                    if (-not $existingFimDir) {
                        $dirNode = $ossecConf.CreateElement('directories')
                        $dirNode.SetAttribute('check_all', 'yes')
                        $dirNode.SetAttribute('report_changes', 'yes')
                        $dirNode.InnerText = $fimPath
                        $syscheckNode.AppendChild($dirNode) | Out-Null
                        Write-Host "Added FIM rule to monitor '$fimPath' for tampering."
                    }
                }
                # What the agent itself writes all day in its own folder. Its programs, settings, keys and logs stay watched.
                # "sregex" knows only ^ $ and |; a backslash is a plain letter.
                # Never end one with a backslash: the agent reads "\<" as a plain "<", so it finds no end tag and does not start.
                foreach ($own in @("\ossec-agent\queue\|\ossec-agent\rids\|\ossec-agent\tmp\|\ossec-agent\wazuh-agent.state$|\ossec-agent\wazuh-logcollector.state$")) {
                    if (-not ($syscheckNode.ignore | Where-Object { $_.'#text' -eq $own })) {
                        $ownNode = $ossecConf.CreateElement('ignore')
                        $ownNode.SetAttribute('type', 'sregex')
                        $ownNode.InnerText = $own
                        $syscheckNode.AppendChild($ownNode) | Out-Null
                    }
                }
            } else {
                Write-Warning "Could not find '<syscheck>' node in ossec.conf to add FIM rule."
            }
            
            # Save the final configuration file ---
            $ossecConf.Save($configPath)
            Write-Host "Successfully saved updated configuration to '$configPath'."

        }
        catch {
            Write-Error "An error occurred while modifying '$configPath'. Error: $($_.Exception.Message)"
        }
    } else {
        Write-Host "Compliance standards do not require endpoint encryption. Skipping BitLocker configuration." -ForegroundColor Yellow
    }

# SOC 2: install the NixGuard SOC 2 SCA policy locally, so it checks this endpoint only.
# Policies in the agent's ruleset\sca folder are loaded by the agent's SCA module.
if ($soc2) {
    try {
        $scaDir = Join-Path $ossecAgentPath "ruleset\sca"
        if (-not (Test-Path $scaDir)) { New-Item -Path $scaDir -ItemType Directory -Force | Out-Null }
        if (Get-NixGuardFile "https://raw.githubusercontent.com/thenexlabs/nixguard-free-agent-setup/main/sca/sca_soc2_windows.yml" (Join-Path $scaDir "sca_soc2_windows.yml")) {
            Write-Host "Installed the NixGuard SOC 2 policy." -ForegroundColor Green
        } else { $script:missed += "sca_soc2_windows.yml: the SOC 2 checks" }
    }
    catch {
        Write-Warning "Could not install the SOC 2 policy: $($_.Exception.Message)"
    }
}

# //////////////////////////////////////////////////////////////////////////////////////////////////////////

# Define the enrollment section
$enrollmentSection = @"
<enrollment>
    <enabled>yes</enabled>
    <manager_address>${ipAddress}</manager_address>
    <agent_name>${agentName}</agent_name>
</enrollment>
"@

# Read the ossec.conf file
$content = Get-Content -Path $configPath -Raw

# Check if the enrollment section already exists
if ($content -notmatch '<enrollment>') {
    # Add the enrollment section to the ossec.conf file
    $content = $content -replace '(?s)(<client>.*?)(</client>)', "`$1`n$enrollmentSection`n`$2"
}

# Ensure the group section exists
if ($content -notmatch '<groups>') {
    $groupSection = "<groups>${groupLabel}</groups>"
    $content = $content -replace '</enrollment>', "$groupSection`n</enrollment>"
}

# With a key from the NixGuard app: install it and never self-enroll.
if ($agentKey) {
    try { $decodedKey = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($agentKey)).Trim() } catch { $decodedKey = '' }
    if ($decodedKey -notmatch '^[0-9]{3,8} [A-Za-z0-9._-]+ [^ ]+ [0-9a-f]{32,128}$') {
        Write-Error "The agent key is not valid. Create a new install command in NixGuard."
        exit 1
    }
    [System.IO.File]::WriteAllText((Join-Path $ossecAgentPath "client.keys"), "$decodedKey`n")
    $content = $content -replace '(?s)(<enrollment>.*?)<enabled>yes</enabled>', '$1<enabled>no</enabled>'
    Write-Host "Agent key installed for $(($decodedKey -split ' ')[1])."
}

# Write the modified content back to the ossec.conf
$content | Set-Content -Path $configPath

# File Integrity Monitoring Configuration
$newDirectory = @"
<directories check_all="yes" whodata="yes" realtime="yes">$env:USERPROFILE\Downloads</directories>
"@
[xml]$ossecConf = Get-Content -Path $configPath

# Wait until the file is found
while (-not $ossecConf) {
    Start-Sleep -Seconds 1
}

$syscheckNode = $ossecConf.ossec_config.syscheck

if (-not $syscheckNode) {
    $syscheckNode = $ossecConf.CreateElement("syscheck")
    $ossecConf.ossec_config.AppendChild($syscheckNode) | Out-Null
}

# Find the comment and add the new directory after it
$commentNode = $ossecConf.ossec_config.syscheck.SelectSingleNode("comment()[contains(.,'<!-- Default files to be monitored. -->')]")
if ($commentNode) {
    $directories = @(
        "$env:WINDIR\System32",  # Critical system files
        "$env:ProgramFiles",  # Installed programs
        "$env:ProgramFiles(x86)",  # 32-bit installed programs
        "HKEY_LOCAL_MACHINE\SYSTEM",  # Registry settings
        "$env:USERPROFILE",  # User profile
        "$env:ProgramData",  # Program data
        "$env:ProgramFiles\Common Files",  # Common program files
        "$env:ProgramFiles(x86)\Common Files",  # 32-bit common program files
        "$env:USERPROFILE\Downloads"  # User Downloads directory
    )

    foreach ($directory in $directories) {
        $newDirectoryNode = $ossecConf.CreateElement("directories")
        $newDirectoryNode.SetAttribute("check_all", "yes")
        
        # OPTIMIZATION: Only apply realtime and whodata to specific, low-noise directories.
        # High-noise system directories (System32, ProgramData, etc.) will fall back to scheduled scans.
        if ($directory -eq "$env:USERPROFILE\Downloads") {
            $newDirectoryNode.SetAttribute("whodata", "yes")
            $newDirectoryNode.SetAttribute("realtime", "yes")
        }
        
        $newDirectoryNode.InnerText = $directory
        $syscheckNode.InsertAfter($newDirectoryNode, $commentNode) | Out-Null
    }
} else {
    $fragment = $ossecConf.CreateDocumentFragment()
    $fragment.InnerXml = $newDirectory
    $syscheckNode.AppendChild($fragment) | Out-Null
}

# ====================================================================================
# --- FIX #1: OPTIMIZE SYSCHECK CPU/IO PERFORMANCE (WINDOWS) ---
# ====================================================================================
Write-Host "Optimizing Syscheck (FIM) performance to prevent high CPU/IO usage..."
if ($syscheckNode) {
    # Add max_eps (Limit events per second to prevent CPU spikes)
    if (-not $syscheckNode.max_eps) {
        $maxEpsNode = $ossecConf.CreateElement("max_eps")
        $maxEpsNode.InnerText = "50"
        $syscheckNode.AppendChild($maxEpsNode) | Out-Null
    }
    # Add frequency (Run baseline scan every 12 hours instead of constantly)
    if (-not $syscheckNode.frequency) {
        $freqNode = $ossecConf.CreateElement("frequency")
        $freqNode.InnerText = "43200"
        $syscheckNode.AppendChild($freqNode) | Out-Null
    }
    # Add process_priority (Lower process priority so user apps get CPU first)
    if (-not $syscheckNode.process_priority) {
        $priorityNode = $ossecConf.CreateElement("process_priority")
        $priorityNode.InnerText = "10"
        $syscheckNode.AppendChild($priorityNode) | Out-Null
    }
    # Add sleep (Sleep for 20ms between reading files to save Disk I/O)
    if (-not $syscheckNode.sleep) {
        $sleepNode = $ossecConf.CreateElement("sleep")
        $sleepNode.InnerText = "20"
        $syscheckNode.AppendChild($sleepNode) | Out-Null
    }
    # Add nodiff for system directories to prevent memory spikes on large binaries
    $nodiffPaths = @(
        "$env:WINDIR\System32",
        "$env:ProgramFiles",
        "$env:ProgramFiles(x86)"
    )
    foreach ($nodiffPath in $nodiffPaths) {
        $existingNodiff = $syscheckNode.nodiff | Where-Object { $_ -eq $nodiffPath }
        if (-not $existingNodiff) {
            $nodiffNode = $ossecConf.CreateElement("nodiff")
            $nodiffNode.InnerText = $nodiffPath
            $syscheckNode.AppendChild($nodiffNode) | Out-Null
        }
    }
}
# ====================================================================================

$ossecConf.Save($configPath)
Write-Host "Directory monitoring configuration added successfully."

###########################################################################################

# Define the URL of the Python installer
$pythonUrl = "https://www.python.org/ftp/python/3.12.4/python-3.12.4-amd64.exe"

# Define the path to save the Python installer
$pythonInstallerPath = Join-Path -Path $env:TEMP -ChildPath "python-installer.exe"

# Download the Python installer
if (-not (Get-NixGuardFile $pythonUrl $pythonInstallerPath)) {
    $script:missed += "Python: Windows needs it to build the programs below (python.org could not be reached)"
}

# Run the Python installer
if (Test-Path -LiteralPath $pythonInstallerPath) {
    Start-Process -FilePath $pythonInstallerPath -ArgumentList "/quiet InstallAllUsers=1 PrependPath=1 Include_test=0" -Wait
}

# Define the destination directory
$destDir = "C:\Program Files (x86)\ossec-agent\active-response\bin"

# Built inside the agent's own folder, which only administrators can change. A file moved on one disk keeps the permissions
# it was made with, so one built in a person's temporary folder stays theirs to change, and the agent runs these as SYSTEM.
$buildDir = Join-Path "C:\Program Files (x86)\ossec-agent" ("nixguard-build-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $buildDir -Force | Out-Null
Set-Location -LiteralPath $buildDir
# The Python that the setup installs for everyone, before one in a person's own folder; and no packages from there either.
$python = 'C:\Program Files\Python312\python.exe'
if (-not (Test-Path -LiteralPath $python)) { $python = 'py' }
$env:PYTHONNOUSERSITE = '1'
& $python -m pip install pyinstaller
Write-Host "Downloading and building NixGuard's programs..."
Install-NixGuardProgram 'remove-threat' 'removing malware NixGuard finds'
Install-NixGuardProgram 'nixguard-remediate' "blocking an attacker's address"
Install-NixGuardProgram 'nixguard-unblock-ip' 'unblocking an address'

# Clean up what the builds left
Set-Location -Path $env:TEMP
Remove-Item -LiteralPath $buildDir -Recurse -Force -ErrorAction SilentlyContinue

###########################################################################################

# Start Wazuh agent
Start-Process -FilePath "NET" -ArgumentList "START WazuhSvc" -Wait

# An agent that cannot read its settings stops again within a second or two, so look twice before saying that it runs.
function Test-NixGuardAgentRunning { (Get-Service -Name WazuhSvc -ErrorAction SilentlyContinue).Status -eq 'Running' }
for ($i = 0; $i -lt 30 -and -not (Test-NixGuardAgentRunning); $i++) { Start-Sleep -Seconds 1 }
Start-Sleep -Seconds 5

if (-not (Test-NixGuardAgentRunning)) {
    Write-Host "ERROR: the NixGuard agent is installed, but it did not start, so this machine is not protected yet." -ForegroundColor Red
    Get-Content (Join-Path $ossecAgentPath "ossec.log") -Tail 50 -ErrorAction SilentlyContinue |
        Where-Object { $_ -match 'ERROR|CRITICAL' } | Select-Object -Last 3 | ForEach-Object { Write-Host "   $_" }
    Write-Host "Run the same command again. If it still does not start, send the lines above to support@nixguard.com."
}
if ($script:missed.Count -gt 0) {
    Write-Host "WARNING: the NixGuard agent is installed, but the setup is not complete. Missing:" -ForegroundColor Yellow
    $script:missed | ForEach-Object { Write-Host "   - $_" }
    Write-Host "Check that this machine can reach raw.githubusercontent.com, python.org and pypi.org, then run the same command again."
}
if ($script:missed.Count -eq 0 -and (Test-NixGuardAgentRunning)) {
    Write-Host "NixGuard agent set up and started successfully." -ForegroundColor Green
}
