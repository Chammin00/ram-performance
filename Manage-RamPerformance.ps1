<#
.SYNOPSIS
    Audits Windows RAM and virtual commit pressure, flags memory leaks, and safely closes idle background apps.

.DESCRIPTION
    Provides three modes:
      - Audit (default): Displays system RAM, commit charge, uptime, top grouped apps, and suspected memory leaks.
      - Clean: Safely stops curated idle background apps (Steam, Xbox, Discord, Phone Link, PredatorSense, overlays, etc.)
               and reports reclaimed RAM and commit charge. Supports -WhatIf.
      - Watch: Continuously monitors RAM and commit charge on an interval and alerts if thresholds are exceeded.

.EXAMPLE
    .\Manage-RamPerformance.ps1
    Runs a full RAM and leak audit.

.EXAMPLE
    .\Manage-RamPerformance.ps1 -Mode Clean -WhatIf
    Previews which background apps would be closed without stopping them.

.EXAMPLE
    .\Manage-RamPerformance.ps1 -Mode Clean
    Closes idle background apps and shows before/after memory recovery.

.EXAMPLE
    .\Manage-RamPerformance.ps1 -Mode Watch -IntervalSeconds 30 -LeakThresholdGB 3
    Monitors memory every 30 seconds and flags processes above 3 GB private memory.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter()]
    [ValidateSet('Audit', 'Clean', 'Watch')]
    [string]$Mode = 'Audit',

    [Parameter()]
    [ValidateRange(0.5, 64.0)]
    [double]$LeakThresholdGB = 4.0,

    [Parameter()]
    [ValidateRange(5, 3600)]
    [int]$IntervalSeconds = 60,

    [Parameter()]
    [ValidateRange(5, 50)]
    [int]$TopCount = 15,

    [Parameter()]
    [string[]]$CustomCleanTargets
)

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $ScriptDir) { $ScriptDir = $PSScriptRoot }
Set-Location -Path $ScriptDir

$ErrorActionPreference = 'Stop'

# Curated non-critical background apps safe to close when idle
$DefaultCleanTargets = @(
    'XboxPcApp',
    'XboxPcAppFT',
    'XboxPcTray',
    'steam',
    'steamwebhelper',
    'Discord',
    'PhoneExperienceHost',
    'CrossDeviceService',
    'PredatorSense',
    'EOSOverlayRenderer-Win64-Shipping',
    'lghub_agent',
    'lghub',
    'lghub_system_tray'
)

# Processes that must never be terminated by automated cleanup
$ProtectedProcesses = @(
    'System',
    'Idle',
    'Registry',
    'Memory Compression',
    'smss',
    'csrss',
    'wininit',
    'services',
    'lsass',
    'svchost',
    'dwm',
    'explorer',
    'Antigravity',
    'language_server',
    'chrome',
    'msedge',
    'firefox',
    'powershell',
    'pwsh',
    'WindowsTerminal'
)

function Get-SystemMemoryStatus {
    [CmdletBinding()]
    param()

    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $totalGB = [math]::Round($os.TotalVisibleMemorySize / 1MB, 2)
    $freeGB = [math]::Round($os.FreePhysicalMemory / 1MB, 2)
    $usedGB = [math]::Round($totalGB - $freeGB, 2)
    $usedPct = if ($totalGB -gt 0) { [math]::Round(($usedGB / $totalGB) * 100, 1) } else { 0 }

    $commitTotalGB = [math]::Round($os.TotalVirtualMemorySize / 1MB, 2)
    $commitFreeGB = [math]::Round($os.FreeVirtualMemory / 1MB, 2)
    $commitUsedGB = [math]::Round($commitTotalGB - $commitFreeGB, 2)
    $commitPct = if ($commitTotalGB -gt 0) { [math]::Round(($commitUsedGB / $commitTotalGB) * 100, 1) } else { 0 }

    $uptime = (Get-Date) - $os.LastBootUpTime

    $health = 'Healthy'
    if ($commitPct -ge 85 -or $usedPct -ge 85) {
        $health = 'Critical'
    }
    elseif ($commitPct -ge 70 -or $usedPct -ge 75) {
        $health = 'Warning'
    }

    [PSCustomObject]@{
        Timestamp      = Get-Date
        Health         = $health
        TotalRAM_GB    = $totalGB
        UsedRAM_GB     = $usedGB
        FreeRAM_GB     = $freeGB
        RAMUsedPercent = $usedPct
        CommitTotal_GB = $commitTotalGB
        CommitUsed_GB  = $commitUsedGB
        CommitPercent  = $commitPct
        UptimeDays     = [math]::Round($uptime.TotalDays, 1)
        LastBootTime   = $os.LastBootUpTime
    }
}

function Get-TopMemoryConsumers {
    [CmdletBinding()]
    param(
        [Parameter()]
        [int]$Count = 15,

        [Parameter()]
        [double]$LeakThresholdGB = 4.0
    )

    $thresholdMB = $LeakThresholdGB * 1024
    $groups = Get-Process -ErrorAction SilentlyContinue | Group-Object -Property ProcessName

    $results = foreach ($group in $groups) {
        $wsMB = [math]::Round(($group.Group | Measure-Object -Property WorkingSet64 -Sum).Sum / 1MB, 1)
        $pmMB = [math]::Round(($group.Group | Measure-Object -Property PrivateMemorySize64 -Sum).Sum / 1MB, 1)
        [PSCustomObject]@{
            ProcessName   = $group.Name
            Instances     = $group.Count
            WorkingSet_MB = $wsMB
            PrivateMem_MB = $pmMB
            LeakFlag      = ($pmMB -ge $thresholdMB)
        }
    }

    @($results | Sort-Object -Property PrivateMem_MB -Descending | Select-Object -First $Count)
}

function Get-MemoryLeakSuspects {
    [CmdletBinding()]
    param(
        [Parameter()]
        [double]$ThresholdGB = 4.0
    )

    $thresholdBytes = [int64]($ThresholdGB * 1GB)
    $procs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.PrivateMemorySize64 -ge $thresholdBytes })

    $suspects = foreach ($proc in ($procs | Sort-Object -Property PrivateMemorySize64 -Descending)) {
        $startTime = $null
        try {
            $startTime = $proc.StartTime
        }
        catch {
            $startTime = $null
        }

        [PSCustomObject]@{
            Id            = $proc.Id
            ProcessName   = $proc.ProcessName
            PrivateMem_GB = [math]::Round($proc.PrivateMemorySize64 / 1GB, 2)
            WorkingSet_GB = [math]::Round($proc.WorkingSet64 / 1GB, 2)
            StartTime     = $startTime
        }
    }

    @($suspects)
}

function Stop-IdleBackgroundApps {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$TargetNames,

        [Parameter(Mandatory = $true)]
        [string[]]$ProtectedNames
    )

    $results = @()

    foreach ($name in $TargetNames) {
        if ($ProtectedNames -contains $name) {
            continue
        }

        $procs = @(Get-Process -Name $name -ErrorAction SilentlyContinue)
        if ($procs.Count -eq 0) {
            continue
        }

        $wsMB = [math]::Round(($procs | Measure-Object -Property WorkingSet64 -Sum).Sum / 1MB, 1)
        $pmMB = [math]::Round(($procs | Measure-Object -Property PrivateMemorySize64 -Sum).Sum / 1MB, 1)

        if ($PSCmdlet.ShouldProcess("$name ($($procs.Count) instance(s), $pmMB MB private)", 'Stop-Process')) {
            try {
                Stop-Process -Name $name -Force -ErrorAction Stop
                $results += [PSCustomObject]@{
                    ProcessName   = $name
                    Instances     = $procs.Count
                    WorkingSet_MB = $wsMB
                    PrivateMem_MB = $pmMB
                    Status        = 'Stopped'
                    Detail        = ''
                }
            }
            catch {
                $results += [PSCustomObject]@{
                    ProcessName   = $name
                    Instances     = $procs.Count
                    WorkingSet_MB = $wsMB
                    PrivateMem_MB = $pmMB
                    Status        = 'Skipped'
                    Detail        = $_.Exception.Message
                }
            }
        }
    }

    @($results)
}

function Write-RamAuditReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$Status,

        [Parameter(Mandatory = $true)]
        [PSCustomObject[]]$TopConsumers,

        [Parameter()]
        [PSCustomObject[]]$LeakSuspects
    )

    $healthColor = switch ($Status.Health) {
        'Critical' { 'Red' }
        'Warning'  { 'Yellow' }
        default    { 'Green' }
    }

    Write-Host ''
    Write-Host ('=== RAM PERFORMANCE AUDIT ({0}) ===' -f $Status.Timestamp.ToString('yyyy-MM-dd HH:mm:ss')) -ForegroundColor Cyan
    Write-Host ('Health Status : {0}' -f $Status.Health) -ForegroundColor $healthColor
    Write-Host ('Physical RAM  : {0} / {1} GB ({2}% used, {3} GB free)' -f $Status.UsedRAM_GB, $Status.TotalRAM_GB, $Status.RAMUsedPercent, $Status.FreeRAM_GB)
    Write-Host ('Commit Charge : {0} / {1} GB ({2}% used)' -f $Status.CommitUsed_GB, $Status.CommitTotal_GB, $Status.CommitPercent) -ForegroundColor $healthColor
    Write-Host ('System Uptime : {0} days (Last boot: {1})' -f $Status.UptimeDays, $Status.LastBootTime)

    if (@($LeakSuspects).Count -gt 0) {
        Write-Host ''
        Write-Host ('[ALERT] Single Processes Above {0} GB Private Memory:' -f $LeakThresholdGB) -ForegroundColor Red
        $LeakSuspects | Format-Table -AutoSize | Out-String | Write-Host
    }

    if ($Status.UptimeDays -ge 7) {
        Write-Host ('[TIP] Uptime is {0} days. A Windows reboot clears kernel/DWM/antivirus memory leaks and Memory Compression bloat.' -f $Status.UptimeDays) -ForegroundColor Yellow
    }

    Write-Host ''
    Write-Host ('Top {0} Apps by Private Committed Memory (MB):' -f $TopConsumers.Count) -ForegroundColor Cyan
    $TopConsumers | Format-Table -AutoSize | Out-String | Write-Host
}

# --- Main Execution ---
$effectiveTargets = if ($null -ne $CustomCleanTargets -and @($CustomCleanTargets).Count -gt 0) {
    $CustomCleanTargets
}
else {
    $DefaultCleanTargets
}

switch ($Mode) {
    'Audit' {
        $status = Get-SystemMemoryStatus
        $top = Get-TopMemoryConsumers -Count $TopCount -LeakThresholdGB $LeakThresholdGB
        $leaks = Get-MemoryLeakSuspects -ThresholdGB $LeakThresholdGB
        Write-RamAuditReport -Status $status -TopConsumers $top -LeakSuspects $leaks
    }

    'Clean' {
        $before = Get-SystemMemoryStatus
        $cleanupResults = Stop-IdleBackgroundApps -TargetNames $effectiveTargets -ProtectedNames $ProtectedProcesses -WhatIf:$WhatIfPreference

        if (-not $WhatIfPreference) {
            Start-Sleep -Seconds 2
        }

        $after = Get-SystemMemoryStatus

        Write-Host ''
        Write-Host '=== CLEANUP SUMMARY ===' -ForegroundColor Cyan
        if (@($cleanupResults).Count -gt 0) {
            $cleanupResults | Format-Table -AutoSize | Out-String | Write-Host
        }
        else {
            Write-Host 'No matching idle background apps were running.' -ForegroundColor Green
        }

        [PSCustomObject]@{
            Before_UsedRAM_GB = $before.UsedRAM_GB
            After_UsedRAM_GB  = $after.UsedRAM_GB
            RAM_Freed_GB      = [math]::Round($before.UsedRAM_GB - $after.UsedRAM_GB, 2)
            Before_Commit_GB  = $before.CommitUsed_GB
            After_Commit_GB   = $after.CommitUsed_GB
            Commit_Freed_GB   = [math]::Round($before.CommitUsed_GB - $after.CommitUsed_GB, 2)
        } | Format-List | Out-String | Write-Host
    }

    'Watch' {
        Write-Host ('Watching RAM every {0}s (Leak threshold: {1} GB). Press Ctrl+C to stop.' -f $IntervalSeconds, $LeakThresholdGB) -ForegroundColor Cyan
        while ($true) {
            $status = Get-SystemMemoryStatus
            $leaks = Get-MemoryLeakSuspects -ThresholdGB $LeakThresholdGB
            $line = '[{0}] {1} | RAM: {2}/{3} GB ({4}%) | Commit: {5}/{6} GB ({7}%) | Leaks: {8}' -f `
                $status.Timestamp.ToString('HH:mm:ss'),
                $status.Health,
                $status.UsedRAM_GB,
                $status.TotalRAM_GB,
                $status.RAMUsedPercent,
                $status.CommitUsed_GB,
                $status.CommitTotal_GB,
                $status.CommitPercent,
                @($leaks).Count

            $color = switch ($status.Health) {
                'Critical' { 'Red' }
                'Warning'  { 'Yellow' }
                default    { 'Green' }
            }
            Write-Host $line -ForegroundColor $color

            if (@($leaks).Count -gt 0) {
                foreach ($leak in $leaks) {
                    Write-Host ('   -> Leak suspect: {0} (PID {1}) = {2} GB private' -f $leak.ProcessName, $leak.Id, $leak.PrivateMem_GB) -ForegroundColor Red
                }
            }

            Start-Sleep -Seconds $IntervalSeconds
        }
    }
}
