# Harkins Log Collector
Write-Host @"

██╗  ██╗ █████╗ ██████╗ ██╗  ██╗██╗███╗   ██╗███████╗
██║  ██║██╔══██╗██╔══██╗██║ ██╔╝██║████╗  ██║██╔════╝
███████║███████║██████╔╝█████╔╝ ██║██╔██╗ ██║███████╗
██╔══██║██╔══██║██╔══██╗██╔═██╗ ██║██║╚██╗██║╚════██║
██║  ██║██║  ██║██║  ██║██║  ██╗██║██║ ╚████║███████║
╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝╚══════╝

 ██████╗  ██████╗ ██╗     ██╗     ███████╗ ██████╗████████╗ ██████╗ ██████╗ 
██╔════╝ ██╔═══██╗██║     ██║     ██╔════╝██╔════╝╚══██╔══╝██╔═══██╗██╔══██╗
██║      ██║   ██║██║     ██║     █████╗  ██║        ██║   ██║   ██║██████╔╝
██║      ██║   ██║██║     ██║     ██╔══╝  ██║        ██║   ██║   ██║██╔══██╗
╚██████╗ ╚██████╔╝███████╗███████╗███████╗╚██████╗   ██║   ╚██████╔╝██║  ██║
 ╚═════╝  ╚═════╝ ╚══════╝╚══════╝╚══════╝ ╚═════╝   ╚═╝    ╚═════╝ ╚═╝  ╚═╝

 
===============================================================
[ HARKINS COLLECTOR v2.3 ]
[ FORENSIC TRIAGE & INCIDENT RESPONSE TOOL ]
===============================================================

[ STATUS ] Initializing forensic collection...
[ USER   ] $env:USERNAME
[ HOST   ] $env:COMPUTERNAME
[ TIME   ] $(Get-Date)

"@ -ForegroundColor Cyan

Start-Sleep -Seconds 1
Write-Host "[*] Initializing Log Collection..." -ForegroundColor Yellow
Start-Sleep -Seconds 1

# -------------------------------------------------------
# Admin check
# -------------------------------------------------------
$IsAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)

if (-not $IsAdmin) {
    Write-Host "[!] Warning: Script is not running elevated. Some artifacts may fail (Firewall, WMI, Security log, Tasks)." -ForegroundColor Yellow
}

$ComputerName = $env:COMPUTERNAME
$CurrentDate  = Get-Date -Format "yyyyMMdd_HHmmss"
$FolderName   = "$ComputerName`_$CurrentDate"
$BaseFolder   = "C:\ForensicLogs\$FolderName"

if (!(Test-Path $BaseFolder)) {
    New-Item -ItemType Directory -Path $BaseFolder | Out-Null
}

# -------------------------------------------------------
# Enable logs that are disabled by default before export
# These will be empty if not enabled prior to collection
# -------------------------------------------------------
Write-Host "`n[*] Enabling logs that may be disabled by default..." -ForegroundColor Cyan

$LogsToEnable = @(
    "Microsoft-Windows-NTLM/Operational",
    "Microsoft-Windows-Kerberos/Operational",
    "Microsoft-Windows-Kerberos-Key-Distribution-Center/Operational",
    "Microsoft-Windows-LSA/Operational",
    "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
    "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Admin",
    "Microsoft-Windows-TerminalServices-ClientActiveXCore/Microsoft-Windows-TerminalServices-RDPClient/Operational",
    "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Admin",
    "Microsoft-Windows-TerminalServices-Gateway/Operational",
    "Microsoft-Windows-TerminalServices-Gateway/Admin",
    "Microsoft-Windows-SMBClient/Security",
    "Microsoft-Windows-SMBServer/Security",
    "Microsoft-Windows-SMBServer/Admin",
    "Microsoft-Windows-CAPI2/Operational",
    "Microsoft-Windows-Security-Mitigations/KernelMode",
    "Microsoft-Windows-Security-Mitigations/UserMode",
    "Microsoft-Windows-TCPIP/Operational",
    "Microsoft-Windows-Kernel-General/Operational",
    "Microsoft-Windows-Kernel-Boot/Operational",
    "Microsoft-Windows-User Account Control/Operational",
    "Microsoft-Windows-TaskScheduler/Admin",
    "Microsoft-Windows-PowerShell/Admin",
    "Microsoft-Windows-PrintService/Admin",
    "Microsoft-Windows-Windows Firewall With Advanced Security/FirewallDiagnostics",
    "Microsoft-Windows-AppLocker/Packaged app-Deployment",
    "Microsoft-Windows-AppLocker/Packaged app-Execution",
    "Microsoft-Windows-DriverFrameworks-UserMode/Operational",
    "Microsoft-Windows-DeviceSetupManager/Admin",
    "Microsoft-Windows-DeviceSetupManager/Operational",
    "Microsoft-Windows-BitLocker/BitLocker Management",
    "Microsoft-Windows-BitLocker-DrivePreparationTool/Operational",
    "Microsoft-Windows-Security-SPP/Operational"
)

foreach ($log in $LogsToEnable) {
    try {
        $logObj = Get-WinEvent -ListLog $log -ErrorAction SilentlyContinue
        if ($logObj -and -not $logObj.IsEnabled) {
            wevtutil sl "$log" /e:true 2>$null
            Write-Host "  [+] Enabled: $log" -ForegroundColor Green
        } else {
            Write-Host "  [=] Already enabled: $log" -ForegroundColor DarkGray
        }
    } catch {
        Write-Host "  [-] Could not enable: $log" -ForegroundColor DarkGray
    }
}

# -------------------------------------------------------
# Define logs to collect
# -------------------------------------------------------
$LogsToCollect = @(

    # Core Windows Logs
    "Security"
    "System"
    "Application"

    # RDP - Full Coverage
    "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"
    "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational"
    "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Admin"
    "Microsoft-Windows-TerminalServices-ClientActiveXCore/Microsoft-Windows-TerminalServices-RDPClient/Operational"
    "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational"
    "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Admin"
    "Microsoft-Windows-TerminalServices-Gateway/Operational"
    "Microsoft-Windows-TerminalServices-Gateway/Admin"

    # PowerShell - Execution & Logging
    "Microsoft-Windows-PowerShell/Operational"
    "Microsoft-Windows-PowerShell/Admin"
    "Windows PowerShell"

    # Process & Execution
    "Microsoft-Windows-Sysmon/Operational"
    "Microsoft-Windows-TaskScheduler/Operational"
    "Microsoft-Windows-TaskScheduler/Admin"

    # Lateral Movement
    "Microsoft-Windows-WinRM/Operational"
    "Microsoft-Windows-WMI-Activity/Operational"
    "Microsoft-Windows-SMBClient/Connectivity"
    "Microsoft-Windows-SMBClient/Security"
    "Microsoft-Windows-SMBServer/Operational"
    "Microsoft-Windows-SMBServer/Security"
    "Microsoft-Windows-SMBServer/Admin"

    # Authentication & Credentials
    "Microsoft-Windows-Kerberos/Operational"
    "Microsoft-Windows-Kerberos-Key-Distribution-Center/Operational"
    "Microsoft-Windows-NTLM/Operational"
    "Microsoft-Windows-LSA/Operational"
    "Microsoft-Windows-Authentication/AuthenticationPolicyFailures-DomainController"
    "Microsoft-Windows-Biometrics/Operational"

    # Network & Firewall
    "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall"
    "Microsoft-Windows-Windows Firewall With Advanced Security/FirewallDiagnostics"
    "Microsoft-Windows-DNS-Client/Operational"
    "Microsoft-Windows-NetworkProfile/Operational"
    "Microsoft-Windows-TCPIP/Operational"

    # Persistence
    "Microsoft-Windows-Bits-Client/Operational"
    "Microsoft-Windows-DriverFrameworks-UserMode/Operational"
    "Microsoft-Windows-DeviceSetupManager/Admin"
    "Microsoft-Windows-DeviceSetupManager/Operational"

    # Defense Evasion
    "Microsoft-Windows-Windows Defender/Operational"
    "Microsoft-Windows-Windows Defender/WHC"
    "Microsoft-Windows-CodeIntegrity/Operational"
    "Microsoft-Windows-Security-Mitigations/KernelMode"
    "Microsoft-Windows-Security-Mitigations/UserMode"
    "Microsoft-Windows-CAPI2/Operational"

    # Privilege Escalation
    "Microsoft-Windows-User Account Control/Operational"
    "Microsoft-Windows-Security-SPP/Operational"

    # AppLocker / Application Control
    "Microsoft-Windows-AppLocker/EXE and DLL"
    "Microsoft-Windows-AppLocker/MSI and Script"
    "Microsoft-Windows-AppLocker/Packaged app-Deployment"
    "Microsoft-Windows-AppLocker/Packaged app-Execution"

    # Data Protection & Encryption
    "Microsoft-Windows-BitLocker/BitLocker Management"
    "Microsoft-Windows-BitLocker-DrivePreparationTool/Operational"

    # Print
    "Microsoft-Windows-PrintService/Operational"
    "Microsoft-Windows-PrintService/Admin"

    # System Integrity
    "Microsoft-Windows-Kernel-General/Operational"
    "Microsoft-Windows-Kernel-Boot/Operational"
    "Microsoft-Windows-Kernel-PnP/Device Management"
)

# -------------------------------------------------------
# Export function
# -------------------------------------------------------
function Export-LogSafely {
    param (
        [string]$LogName,
        [string]$OutputPath
    )
    
    try {
        Write-Host "Exporting $LogName..." -ForegroundColor Yellow
        $sanitizedLogName = $LogName.Replace('/', '-')
        $outputFile = Join-Path $OutputPath "$sanitizedLogName.evtx"
        
        wevtutil epl "$LogName" "$outputFile" 2>$null
        
        if (Test-Path $outputFile) {
            Write-Host "  [+] Successfully exported $LogName" -ForegroundColor Green
        } else {
            Write-Host "  [-] Failed to export $LogName - File not created (log may not exist on this system)" -ForegroundColor Red
        }
    }
    catch {
        Write-Host "  [!] Error exporting $LogName : $_" -ForegroundColor Red
    }
}

# -------------------------------------------------------
# Helper functions
# -------------------------------------------------------
function Get-EventDataValue {
    param($Event, $Name)
    try {
        $xml = [xml]$Event.ToXml()
        return ($xml.Event.EventData.Data | Where-Object { $_.Name -eq $Name }).'#text'
    } catch {
        return $null
    }
}

function Write-SectionHeader {
    param($Path, $Title)
    "=== $Title ===" | Out-File $Path -Append
}

function Get-FileHashSafe {
    param($Path)
    try {
        if ($Path -and (Test-Path $Path)) {
            return (Get-FileHash -Path $Path -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
        }
    } catch {}
    return $null
}

# -------------------------------------------------------
# Run log exports
# -------------------------------------------------------
$LogFolder = Join-Path $BaseFolder "EventLogs"
New-Item -ItemType Directory -Path $LogFolder -Force | Out-Null

Write-Host "`n[*] Starting log export ($($LogsToCollect.Count) logs)..." -ForegroundColor Cyan

foreach ($Log in $LogsToCollect) {
    Export-LogSafely -LogName $Log -OutputPath $LogFolder
}

# -------------------------------------------------------
# System artifacts
# -------------------------------------------------------
Write-Host "`n[*] Collecting system artifacts..." -ForegroundColor Cyan

# System information
Write-Host "Exporting System Information..." -ForegroundColor Yellow
$SystemInfoPath = Join-Path $BaseFolder "SystemInfo.txt"
systeminfo > $SystemInfoPath

# Network configuration
Write-Host "Exporting Network Configuration..." -ForegroundColor Yellow
$NetworkInfoPath = Join-Path $BaseFolder "NetworkInfo.txt"
ipconfig /all > $NetworkInfoPath
Get-NetAdapter | Format-List * >> $NetworkInfoPath
Get-NetIPAddress | Format-List * >> $NetworkInfoPath

# Active network connections
Write-Host "Exporting Active Network Connections..." -ForegroundColor Yellow
$NetstatPath = Join-Path $BaseFolder "Netstat.txt"
netstat -ano > $NetstatPath

# DNS cache
Write-Host "Exporting DNS Cache..." -ForegroundColor Yellow
$DNSCachePath = Join-Path $BaseFolder "DNSCache.txt"
ipconfig /displaydns > $DNSCachePath

# ARP table
Write-Host "Exporting ARP Table..." -ForegroundColor Yellow
$ARPPath = Join-Path $BaseFolder "ARPTable.txt"
arp -a > $ARPPath

# Routing table
Write-Host "Exporting Routing Table..." -ForegroundColor Yellow
$RoutePath = Join-Path $BaseFolder "RoutingTable.txt"
route print > $RoutePath

# Running processes with full path and hashes
Write-Host "Exporting Process List..." -ForegroundColor Yellow
$ProcessPath = Join-Path $BaseFolder "Processes.txt"

Get-Process | ForEach-Object {
    $path = $null
    try { $path = $_.Path } catch {}

    [PSCustomObject]@{
        Id         = $_.Id
        Name       = $_.Name
        Path       = $path
        Company    = $(try { $_.Company } catch {})
        CPU        = $_.CPU
        WorkingSet = $_.WorkingSet
        StartTime  = $(try { $_.StartTime } catch {})
        SHA256     = Get-FileHashSafe -Path $path
    }
} | Format-List * > $ProcessPath
#Write-Host "Exporting Process List..." -ForegroundColor Yellow
#$ProcessPath = Join-Path $BaseFolder "Processes.txt"
#Get-Process | Select-Object Id, Name, Path, Company, CPU, WorkingSet, StartTime | Format-List * > $ProcessPath

# Process to network connection mapping
Write-Host "Exporting Process-Network Mapping..." -ForegroundColor Yellow
$ProcNetPath = Join-Path $BaseFolder "ProcessNetworkMap.txt"
Get-NetTCPConnection | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess |
    ForEach-Object {
        $proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
        $_ | Add-Member -NotePropertyName ProcessName -NotePropertyValue $proc.Name -PassThru
    } | Format-List * > $ProcNetPath

# Service information
Write-Host "Exporting Service Information..." -ForegroundColor Yellow
$ServicesPath = Join-Path $BaseFolder "Services.txt"
Get-Service | Format-List * > $ServicesPath

# Scheduled tasks
# Scheduled tasks
Write-Host "Exporting Scheduled Tasks..." -ForegroundColor Yellow
$TasksPath = Join-Path $BaseFolder "ScheduledTasks.txt"

try {
    Get-ScheduledTask -ErrorAction Stop | Format-List * > $TasksPath
}
catch {
    "Get-ScheduledTask failed: $_" | Out-File $TasksPath
    "" | Out-File $TasksPath -Append

    "Falling back to schtasks.exe output..." | Out-File $TasksPath -Append
    "" | Out-File $TasksPath -Append

    schtasks /query /fo LIST /v | Out-File $TasksPath -Append
}
#Write-Host "Exporting Scheduled Tasks..." -ForegroundColor Yellow
#$TasksPath = Join-Path $BaseFolder "ScheduledTasks.txt"
#Get-ScheduledTask | Format-List * > $TasksPath

# Startup items
Write-Host "Exporting Startup Items..." -ForegroundColor Yellow
$StartupPath = Join-Path $BaseFolder "StartupItems.txt"
Get-CimInstance Win32_StartupCommand | Format-List * > $StartupPath

# Local users and groups
Write-Host "Exporting Local Users and Groups..." -ForegroundColor Yellow
$UsersPath = Join-Path $BaseFolder "LocalUsersGroups.txt"
Get-LocalUser | Format-List * > $UsersPath
Get-LocalGroup | Format-List * >> $UsersPath
Get-LocalGroupMember -Group "Administrators" -ErrorAction SilentlyContinue | Format-List * >> $UsersPath

# Logged on users
Write-Host "Exporting Logged On Users..." -ForegroundColor Yellow
$LoggedOnPath = Join-Path $BaseFolder "LoggedOnUsers.txt"
query user 2>$null > $LoggedOnPath

# -------------------------------------------------------
# Advanced forensic artifacts
# -------------------------------------------------------

# Logon Events (CRITICAL for remote sessions)
Write-Host "Exporting Logon Events..." -ForegroundColor Yellow
$LogonPath = Join-Path $BaseFolder "LogonEvents.txt"

Get-WinEvent -FilterHashtable @{
    LogName='Security'
    ID=4624,4625,4634,4672,4776
} -ErrorAction SilentlyContinue |
ForEach-Object {
    [PSCustomObject]@{
        TimeCreated = $_.TimeCreated
        EventID     = $_.Id
        User        = Get-EventDataValue $_ "TargetUserName"
        Domain      = Get-EventDataValue $_ "TargetDomainName"
        LogonType   = Get-EventDataValue $_ "LogonType"
        SourceIP    = Get-EventDataValue $_ "IpAddress"
        Workstation = Get-EventDataValue $_ "WorkstationName"
    }
} | Format-List * > $LogonPath
#Write-Host "Exporting Logon Events..." -ForegroundColor Yellow
#$LogonPath = Join-Path $BaseFolder "LogonEvents.txt"

#Get-WinEvent -FilterHashtable @{
#    LogName='Security'
#    ID=4624,4625,4634,4672,4776
#} -ErrorAction SilentlyContinue |
#ForEach-Object {
#    [PSCustomObject]@{
#        TimeCreated = $_.TimeCreated
#        EventID     = $_.Id
#        User        = Get-EventDataValue $_ "TargetUserName"
#        Domain      = Get-EventDataValue $_ "TargetDomainName"
#        LogonType   = Get-EventDataValue $_ "LogonType"
#        SourceIP    = Get-EventDataValue $_ "IpAddress"
#        Workstation = Get-EventDataValue $_ "WorkstationName"
#    }
#} | Format-List * > $LogonPath


# PowerShell History (ATTACKERS LOVE THIS)
Write-Host "Exporting PowerShell History..." -ForegroundColor Yellow
$PSHistoryPath = Join-Path $BaseFolder "PowerShellHistory.txt"

Get-ChildItem C:\Users -Directory | ForEach-Object {
    $file = "$($_.FullName)\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
    if (Test-Path $file) {
        Write-SectionHeader $PSHistoryPath $file
        Get-Content $file >> $PSHistoryPath
    }
}


# Defender Status (detect tampering)
Write-Host "Exporting Defender Status..." -ForegroundColor Yellow
$DefenderPath = Join-Path $BaseFolder "DefenderStatus.txt"

try {
    Get-MpComputerStatus | Format-List * > $DefenderPath
    Get-MpPreference | Format-List * >> $DefenderPath
} catch {
    "Defender data not available" > $DefenderPath
}


# Recent Executables (execution timeline clue)
Write-Host "Exporting Recent Executables..." -ForegroundColor Yellow
$RecentExePath = Join-Path $BaseFolder "RecentExecutables.txt"

Get-ChildItem "C:\Windows\Prefetch" -ErrorAction SilentlyContinue |
Sort-Object LastWriteTime -Descending |
Select Name, LastWriteTime, Length |
Format-List > $RecentExePath


# Command History (Run box usage)
Write-Host "Exporting Command History..." -ForegroundColor Yellow
$CmdHistoryPath = Join-Path $BaseFolder "CommandHistory.txt"

Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU -ErrorAction SilentlyContinue |
Format-List * > $CmdHistoryPath


# Network Shares (lateral movement clues)
Write-Host "Exporting Network Shares..." -ForegroundColor Yellow
$SharesPath = Join-Path $BaseFolder "NetworkShares.txt"

net use > $SharesPath
try { Get-SmbShare | Format-List * >> $SharesPath } catch {}


# Firewall Rules (backdoors/persistence)
Write-Host "Exporting Firewall Rules..." -ForegroundColor Yellow
$FirewallPath = Join-Path $BaseFolder "FirewallRules.txt"

try {
    Get-NetFirewallRule | Format-List * > $FirewallPath
} catch {
    "Firewall rules unavailable" > $FirewallPath
}


# WMI Persistence (IMPORTANT stealth persistence)
Write-Host "Exporting WMI Persistence..." -ForegroundColor Yellow
$WMIPath = Join-Path $BaseFolder "WMI_Persistence.txt"

Get-WmiObject -Namespace root\subscription -Class __EventFilter -ErrorAction SilentlyContinue | Format-List * > $WMIPath
Get-WmiObject -Namespace root\subscription -Class CommandLineEventConsumer -ErrorAction SilentlyContinue | Format-List * >> $WMIPath
Get-WmiObject -Namespace root\subscription -Class FilterToConsumerBinding -ErrorAction SilentlyContinue | Format-List * >> $WMIPath


# Service binary paths (persistence detection)
Write-Host "Exporting Service Details..." -ForegroundColor Yellow
$SvcDetailPath = Join-Path $BaseFolder "ServiceDetails.txt"

Get-CimInstance Win32_Service |
Select Name, State, StartMode, PathName |
Format-List > $SvcDetailPath

# Recently modified files in sensitive locations
Write-Host "Exporting Recently Modified Files (Temp/AppData)..." -ForegroundColor Yellow
$RecentFilesPath = Join-Path $BaseFolder "RecentSensitiveFiles.txt"
$SensitivePaths = @("$env:TEMP", "$env:APPDATA", "C:\Windows\Temp", "C:\Users\Public")
foreach ($p in $SensitivePaths) {
    if (Test-Path $p) {
        "=== $p ===" | Out-File $RecentFilesPath -Append
        Get-ChildItem $p -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-7) } |
            Select-Object FullName, LastWriteTime, Length |
            Format-List | Out-File $RecentFilesPath -Append
    }
}

# Prefetch files list
Write-Host "Exporting Prefetch File List..." -ForegroundColor Yellow
$PrefetchPath = Join-Path $BaseFolder "PrefetchList.txt"
Get-ChildItem "C:\Windows\Prefetch" -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending |
    Select-Object Name, LastWriteTime, Length |
    Format-List | Out-File $PrefetchPath

# Installed software
Write-Host "Exporting Installed Software..." -ForegroundColor Yellow
$SoftwarePath = Join-Path $BaseFolder "InstalledSoftware.txt"
Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\* -ErrorAction SilentlyContinue |
    Select-Object DisplayName, DisplayVersion, Publisher, InstallDate |
    Sort-Object DisplayName |
    Format-List | Out-File $SoftwarePath
Get-ItemProperty HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* -ErrorAction SilentlyContinue |
    Select-Object DisplayName, DisplayVersion, Publisher, InstallDate |
    Sort-Object DisplayName |
    Format-List | Out-File $SoftwarePath -Append

# Registry run keys - persistence hotspots
Write-Host "Exporting Registry Run Keys..." -ForegroundColor Yellow
$RegRunPath = Join-Path $BaseFolder "RegistryRunKeys.txt"
$RunKeys = @(
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
    "HKLM:\SYSTEM\CurrentControlSet\Services"
)
foreach ($key in $RunKeys) {
    "=== $key ===" | Out-File $RegRunPath -Append
    Get-ItemProperty $key -ErrorAction SilentlyContinue | Format-List | Out-File $RegRunPath -Append
}

# -------------------------------------------------------
# Collection summary
# -------------------------------------------------------
$SummaryPath = Join-Path $BaseFolder "CollectionSummary.txt"
@"
Forensic Log Collection Summary
================================
Computer Name   : $ComputerName
Collection Date : $(Get-Date)
Collection Path : $BaseFolder

Event Logs Collected:
$($LogsToCollect | ForEach-Object { "  - $_" } | Out-String)

System Artifacts Collected:
  - SystemInfo.txt             (systeminfo output)
  - NetworkInfo.txt            (ipconfig, adapters, IPs)
  - Netstat.txt                (active connections with PIDs)
  - DNSCache.txt               (DNS resolver cache)
  - ARPTable.txt               (ARP table)
  - RoutingTable.txt           (routing table)
  - Processes.txt              (running processes with paths)
  - ProcessNetworkMap.txt      (processes mapped to network connections)
  - Services.txt               (all services)
  - ScheduledTasks.txt         (all scheduled tasks)
  - StartupItems.txt           (startup programs)
  - LocalUsersGroups.txt       (local users, groups, admins)
  - LoggedOnUsers.txt          (currently logged on users)
  - RecentSensitiveFiles.txt   (files modified last 7 days in Temp/AppData)
  - PrefetchList.txt           (prefetch files - execution history)
  - InstalledSoftware.txt      (installed applications)
  - RegistryRunKeys.txt        (persistence registry locations)

Note: Some logs may be empty if not enabled on this system or not applicable.
"@ | Out-File $SummaryPath

Write-Host "`n[+] Collection Complete!" -ForegroundColor Green
Write-Host "    Logs saved to: $BaseFolder" -ForegroundColor Cyan
Write-Host "    Check CollectionSummary.txt for full details." -ForegroundColor Yellow

# -------------------------------------------------------
# Compress the collected folder into ForensicLogs root
# -------------------------------------------------------
$ZipPath = "C:\ForensicLogs\$FolderName.zip"

Write-Host "`n[*] Compressing $FolderName..." -ForegroundColor Cyan

try {
    Compress-Archive -Path $BaseFolder -DestinationPath $ZipPath -CompressionLevel Optimal -Force

    if (Test-Path $ZipPath) {
        $ZipSize = [math]::Round((Get-Item $ZipPath).Length / 1MB, 2)
        Write-Host "[+] Compression complete: $ZipPath ($ZipSize MB)" -ForegroundColor Green

        # Remove uncompressed folder, ForensicLogs root and zip remain intact
        Remove-Item -Path $BaseFolder -Recurse -Force
        Write-Host "[+] Uncompressed folder removed. Zip retained at C:\ForensicLogs\" -ForegroundColor Green
    } else {
        Write-Host "[-] Zip not found after compression - check manually at $ZipPath" -ForegroundColor Red
    }
} catch {
    Write-Host "[-] Compression failed: $_" -ForegroundColor Red
    Write-Host "[!] Uncompressed logs still available at $BaseFolder" -ForegroundColor Yellow
}