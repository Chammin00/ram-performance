<#
.SYNOPSIS
    Configures Windows Command Prompt, PowerShell, and Windows Terminal to open in the top corner
    of the widest (49-inch ultrawide) monitor and optionally snaps new CLI popups there automatically.

.DESCRIPTION
    1. Detects the widest connected monitor using Per-Monitor-V2 DPI-aware Win32 bounds.
    2. With -ApplyDefaults, writes default top-corner coordinates into HKCU:\Console (including
       cmd.exe and powershell.exe subkeys) and Windows Terminal settings.json.
    3. With -MoveExisting, moves any currently visible Command Prompt, PowerShell, or Windows
       Terminal windows to that corner without stealing focus.
    4. With -Watch, runs a low-overhead, event-driven Win32 SetWinEventHook background watcher
       (~0% idle CPU) that snaps newly appearing CLI popups to the configured corner once per window.

.EXAMPLE
    .\Set-ConsoleCornerPosition.ps1 -ApplyDefaults -MoveExisting
    Sets permanent defaults for cmd/PowerShell/Windows Terminal to the top-right corner of the 49" monitor.

.EXAMPLE
    .\Set-ConsoleCornerPosition.ps1 -Corner TopLeft -ApplyDefaults -MoveExisting
    Uses the top-left corner of the 49" monitor instead.

.EXAMPLE
    .\Set-ConsoleCornerPosition.ps1 -MoveExisting -Watch
    Moves existing CLI windows and stays resident to catch new popups automatically.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter()]
    [ValidateSet('TopRight', 'TopLeft')]
    [string]$Corner = 'TopRight',

    [Parameter()]
    [ValidateRange(400, 2000)]
    [int]$Width = 800,

    [Parameter()]
    [ValidateRange(240, 1200)]
    [int]$Height = 420,

    [Parameter()]
    [ValidateRange(60, 200)]
    [int]$Cols = 96,

    [Parameter()]
    [ValidateRange(15, 60)]
    [int]$Rows = 24,

    [Parameter()]
    [switch]$ApplyDefaults,

    [Parameter()]
    [switch]$MoveExisting,

    [Parameter()]
    [switch]$Watch
)

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $ScriptDir) { $ScriptDir = $PSScriptRoot }
Set-Location -Path $ScriptDir

$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName System.Windows.Forms

if (-not ('ConsoleCornerHelper' -as [type])) {
    Add-Type -ReferencedAssemblies 'System.Windows.Forms' -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;

public static class ConsoleCornerHelper
{
    public const uint WINEVENT_OUTOFCONTEXT = 0x0000;
    public const uint WINEVENT_SKIPOWNPROCESS = 0x0002;
    public const uint EVENT_OBJECT_SHOW = 0x8002;
    public const uint SWP_NOZORDER = 0x0004;
    public const uint SWP_NOACTIVATE = 0x0010;
    public const uint SWP_ASYNCWINDOWPOS = 0x4000;

    [StructLayout(LayoutKind.Sequential)]
    public struct RECT
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
    public struct MONITORINFOEX
    {
        public int cbSize;
        public RECT rcMonitor;
        public RECT rcWork;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
        public string szDevice;
    }

    public delegate bool MonitorEnumProc(IntPtr hMonitor, IntPtr hdcMonitor, ref RECT lprcMonitor, IntPtr dwData);
    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
    public delegate void WinEventDelegate(IntPtr hWinEventHook, uint eventType, IntPtr hwnd, int idObject, int idChild, uint dwEventThread, uint dwmsEventTime);

    [DllImport("user32.dll")]
    public static extern bool SetProcessDpiAwarenessContext(IntPtr value);

    [DllImport("user32.dll")]
    public static extern bool EnumDisplayMonitors(IntPtr hdc, IntPtr lprcClip, MonitorEnumProc lpfnEnum, IntPtr dwData);

    [DllImport("user32.dll", CharSet = CharSet.Auto)]
    public static extern bool GetMonitorInfo(IntPtr hMonitor, ref MONITORINFOEX lpmi);

    [DllImport("user32.dll")]
    public static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

    [DllImport("user32.dll")]
    public static extern bool IsWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    public static extern bool IsWindowVisible(IntPtr hWnd);

    [DllImport("user32.dll")]
    public static extern bool IsIconic(IntPtr hWnd);

    [DllImport("user32.dll", CharSet = CharSet.Auto)]
    public static extern int GetClassName(IntPtr hWnd, StringBuilder lpClassName, int nMaxCount);

    [DllImport("user32.dll")]
    public static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int X, int Y, int cx, int cy, uint uFlags);

    [DllImport("user32.dll")]
    public static extern IntPtr SetWinEventHook(uint eventMin, uint eventMax, IntPtr hmodWinEventProc, WinEventDelegate lpfnWinEventProc, uint idProcess, uint idThread, uint dwFlags);

    [DllImport("user32.dll")]
    public static extern bool UnhookWinEvent(IntPtr hWinEventHook);

    private static WinEventDelegate _activeCallback;
    private static HashSet<IntPtr> _handledWindows = new HashSet<IntPtr>();
    private static string _watchCorner = "TopRight";
    private static int _watchWidth = 800;
    private static int _watchHeight = 420;

    public static void EnablePerMonitorDpi()
    {
        try
        {
            SetProcessDpiAwarenessContext(new IntPtr(-4));
        }
        catch { }
    }

    public static MONITORINFOEX GetWidestMonitor()
    {
        EnablePerMonitorDpi();
        MONITORINFOEX best = new MONITORINFOEX();
        int bestWidth = -1;

        EnumDisplayMonitors(IntPtr.Zero, IntPtr.Zero, (IntPtr hMon, IntPtr hdc, ref RECT r, IntPtr data) =>
        {
            MONITORINFOEX mi = new MONITORINFOEX();
            mi.cbSize = Marshal.SizeOf(typeof(MONITORINFOEX));
            if (GetMonitorInfo(hMon, ref mi))
            {
                int w = mi.rcMonitor.Right - mi.rcMonitor.Left;
                if (w > bestWidth)
                {
                    bestWidth = w;
                    best = mi;
                }
            }
            return true;
        }, IntPtr.Zero);

        return best;
    }

    public static int[] ComputeCornerRect(string corner, int width, int height)
    {
        MONITORINFOEX mon = GetWidestMonitor();
        int workLeft = mon.rcWork.Left;
        int workTop = mon.rcWork.Top;
        int workRight = mon.rcWork.Right;
        int workBottom = mon.rcWork.Bottom;

        int maxW = Math.Max(320, workRight - workLeft);
        int maxH = Math.Max(200, workBottom - workTop);
        int w = Math.Min(width, maxW);
        int h = Math.Min(height, maxH);

        int x = string.Equals(corner, "TopLeft", StringComparison.OrdinalIgnoreCase)
            ? workLeft
            : (workRight - w);
        int y = workTop;

        return new int[] { x, y, w, h };
    }

    public static bool IsTargetConsoleWindow(IntPtr hWnd)
    {
        if (hWnd == IntPtr.Zero || !IsWindowVisible(hWnd) || IsIconic(hWnd))
            return false;

        StringBuilder cls = new StringBuilder(128);
        if (GetClassName(hWnd, cls, cls.Capacity) == 0)
            return false;

        string name = cls.ToString();
        return string.Equals(name, "ConsoleWindowClass", StringComparison.OrdinalIgnoreCase)
            || string.Equals(name, "CASCADIA_HOSTING_WINDOW_CLASS", StringComparison.OrdinalIgnoreCase);
    }

    public static int MoveAllConsoleWindows(string corner, int width, int height)
    {
        int[] rect = ComputeCornerRect(corner, width, height);
        int moved = 0;

        EnumWindows((IntPtr hWnd, IntPtr lParam) =>
        {
            if (IsTargetConsoleWindow(hWnd))
            {
                SetWindowPos(hWnd, IntPtr.Zero, rect[0], rect[1], rect[2], rect[3], SWP_NOZORDER | SWP_NOACTIVATE | SWP_ASYNCWINDOWPOS);
                _handledWindows.Add(hWnd);
                moved++;
            }
            return true;
        }, IntPtr.Zero);

        return moved;
    }

    public static void StartWatcher(string corner, int width, int height)
    {
        EnablePerMonitorDpi();
        _watchCorner = corner;
        _watchWidth = width;
        _watchHeight = height;

        _activeCallback = new WinEventDelegate((IntPtr hook, uint evt, IntPtr hwnd, int idObject, int idChild, uint thread, uint time) =>
        {
            if (idObject != 0 || idChild != 0 || hwnd == IntPtr.Zero)
                return;

            if (_handledWindows.Contains(hwnd))
                return;

            if (IsTargetConsoleWindow(hwnd))
            {
                int[] rect = ComputeCornerRect(_watchCorner, _watchWidth, _watchHeight);
                SetWindowPos(hwnd, IntPtr.Zero, rect[0], rect[1], rect[2], rect[3], SWP_NOZORDER | SWP_NOACTIVATE | SWP_ASYNCWINDOWPOS);
                _handledWindows.Add(hwnd);
            }
        });

        IntPtr hHook = SetWinEventHook(EVENT_OBJECT_SHOW, EVENT_OBJECT_SHOW, IntPtr.Zero, _activeCallback, 0, 0, WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS);

        System.Windows.Forms.Timer pruneTimer = new System.Windows.Forms.Timer();
        pruneTimer.Interval = 60000;
        pruneTimer.Tick += (s, e) =>
        {
            _handledWindows.RemoveWhere(h => !IsWindow(h));
        };
        pruneTimer.Start();

        try
        {
            Application.Run();
        }
        finally
        {
            pruneTimer.Stop();
            pruneTimer.Dispose();
            if (hHook != IntPtr.Zero)
            {
                UnhookWinEvent(hHook);
            }
        }
    }
}
"@
}

function ConvertTo-PackedCoordDWord {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [int]$LowWord,

        [Parameter(Mandatory = $true)]
        [int]$HighWord
    )

    $lo = [uint32]([uint16]($LowWord -band 0xFFFF))
    $hi = [uint32]([uint16]($HighWord -band 0xFFFF))
    $packed = ($hi -shl 16) -bor $lo
    return [System.BitConverter]::ToInt32([System.BitConverter]::GetBytes($packed), 0)
}

function Set-LegacyConsoleDefaults {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [int]$X,

        [Parameter(Mandatory = $true)]
        [int]$Y,

        [Parameter(Mandatory = $true)]
        [int]$Cols,

        [Parameter(Mandatory = $true)]
        [int]$Rows
    )

    $posDWord = ConvertTo-PackedCoordDWord -LowWord $X -HighWord $Y
    $sizeDWord = ConvertTo-PackedCoordDWord -LowWord $Cols -HighWord $Rows

    $registryKeys = @(
        'HKCU:\Console',
        'HKCU:\Console\%SystemRoot%_System32_WindowsPowerShell_v1.0_powershell.exe',
        'HKCU:\Console\%SystemRoot%_SysWOW64_WindowsPowerShell_v1.0_powershell.exe',
        'HKCU:\Console\%SystemRoot%_system32_cmd.exe'
    )

    foreach ($keyPath in $registryKeys) {
        if ($PSCmdlet.ShouldProcess($keyPath, "Set WindowPosition=($X,$Y) and WindowSize=($Cols x $Rows)")) {
            if (-not (Test-Path -Path $keyPath)) {
                New-Item -Path $keyPath -Force | Out-Null
            }
            Set-ItemProperty -Path $keyPath -Name 'WindowPosition' -Value $posDWord -Type DWord
            Set-ItemProperty -Path $keyPath -Name 'WindowSize' -Value $sizeDWord -Type DWord
        }
    }
}

function Set-WindowsTerminalDefaults {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [int]$X,

        [Parameter(Mandatory = $true)]
        [int]$Y,

        [Parameter(Mandatory = $true)]
        [int]$Cols,

        [Parameter(Mandatory = $true)]
        [int]$Rows
    )

    $wtSettingsPath = Join-Path -Path $env:LOCALAPPDATA -ChildPath 'Packages\Microsoft.WindowsTerminal_8wekyb3d8bbwe\LocalState\settings.json'
    if (-not (Test-Path -Path $wtSettingsPath)) {
        return $false
    }

    if ($PSCmdlet.ShouldProcess($wtSettingsPath, "Set initialPosition='$X,$Y', initialCols=$Cols, initialRows=$Rows")) {
        $backupPath = "$wtSettingsPath.bak"
        if (-not (Test-Path -Path $backupPath)) {
            Copy-Item -Path $wtSettingsPath -Destination $backupPath -Force
        }

        $json = Get-Content -Path $wtSettingsPath -Raw | ConvertFrom-Json
        $props = @{
            initialPosition = "$X,$Y"
            initialCols     = $Cols
            initialRows     = $Rows
            centerOnLaunch  = $false
        }

        foreach ($entry in $props.GetEnumerator()) {
            if ($null -ne $json.PSObject.Properties[$entry.Key]) {
                $json.($entry.Key) = $entry.Value
            }
            else {
                $json | Add-Member -NotePropertyName $entry.Key -NotePropertyValue $entry.Value
            }
        }

        $serialized = $json | ConvertTo-Json -Depth 12
        [System.IO.File]::WriteAllText($wtSettingsPath, $serialized, [System.Text.UTF8Encoding]::new($false))
    }

    return $true
}

# --- Main Execution ---
$monitor = [ConsoleCornerHelper]::GetWidestMonitor()
$targetRect = [ConsoleCornerHelper]::ComputeCornerRect($Corner, $Width, $Height)
$targetX = $targetRect[0]
$targetY = $targetRect[1]
$targetW = $targetRect[2]
$targetH = $targetRect[3]

if ($ApplyDefaults) {
    Set-LegacyConsoleDefaults -X $targetX -Y $targetY -Cols $Cols -Rows $Rows
    $wtUpdated = Set-WindowsTerminalDefaults -X $targetX -Y $targetY -Cols $Cols -Rows $Rows
}
else {
    $wtUpdated = $false
}

$movedCount = 0
if ($MoveExisting) {
    $movedCount = [ConsoleCornerHelper]::MoveAllConsoleWindows($Corner, $Width, $Height)
}

if (-not $Watch) {
    [PSCustomObject]@{
        TargetMonitor      = $monitor.szDevice
        MonitorResolution  = '{0}x{1}' -f ($monitor.rcMonitor.Right - $monitor.rcMonitor.Left), ($monitor.rcMonitor.Bottom - $monitor.rcMonitor.Top)
        Corner             = $Corner
        Position           = '{0},{1}' -f $targetX, $targetY
        WindowSizePx       = '{0}x{1}' -f $targetW, $targetH
        GridColsRows       = '{0}x{1}' -f $Cols, $Rows
        DefaultsApplied    = [bool]$ApplyDefaults
        TerminalUpdated    = [bool]$wtUpdated
        ExistingMovedCount = $movedCount
    }
    return
}

# Single-instance mutex for background watcher mode
$createdNew = $false
$mutex = New-Object System.Threading.Mutex($true, 'Local\Antigravity_ConsoleCornerGuard', [ref]$createdNew)
if (-not $createdNew) {
    return
}

try {
    [ConsoleCornerHelper]::StartWatcher($Corner, $Width, $Height)
}
finally {
    $mutex.ReleaseMutex()
    $mutex.Dispose()
}
