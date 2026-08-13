$Alpha = 235
$Cols = 116
$Lines = 42
if ($env:STEAMINTEL_ALPHA) { $Alpha = [int]$env:STEAMINTEL_ALPHA }
if ($env:STEAMINTEL_COLS) { $Cols = [int]$env:STEAMINTEL_COLS }
if ($env:STEAMINTEL_LINES) { $Lines = [int]$env:STEAMINTEL_LINES }

try {
    $host.UI.RawUI.WindowTitle = "SteamIntel OSINT"
    $host.UI.RawUI.BufferSize = New-Object Management.Automation.Host.Size($Cols, 9999)
    $host.UI.RawUI.WindowSize = New-Object Management.Automation.Host.Size($Cols, $Lines)
} catch { }

Add-Type -Name W -Namespace P -MemberDefinition @'
[DllImport("kernel32.dll")] public static extern IntPtr GetConsoleWindow();
[DllImport("user32.dll")] public static extern int GetWindowLong(IntPtr hWnd, int nIndex);
[DllImport("user32.dll")] public static extern int SetWindowLong(IntPtr hWnd, int nIndex, int dwNewLong);
[DllImport("user32.dll")] public static extern bool SetLayeredWindowAttributes(IntPtr hWnd, uint crKey, byte bAlpha, uint dwFlags);
'@

$h = [P.W]::GetConsoleWindow()
$ex = [P.W]::GetWindowLong($h, -20)
[P.W]::SetWindowLong($h, -20, ($ex -bor 0x80000)) | Out-Null
[P.W]::SetLayeredWindowAttributes($h, 0, [byte]$Alpha, 2) | Out-Null

& python (Join-Path $PSScriptRoot "steamintel.py") @args

Write-Host ""
Read-Host "Press Enter to close the window..."