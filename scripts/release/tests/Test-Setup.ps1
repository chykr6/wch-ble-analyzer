#Requires -Version 7.3
# Exercise the actual offline installer with private per-child user folders.
param(
    [Parameter(Mandatory)][string]$Setup,
    [Parameter(Mandatory)][string]$Version
)
$ErrorActionPreference = 'Stop'
$box = Join-Path ([IO.Path]::GetTempPath()) ("wch-test-" + [guid]::NewGuid().ToString('N'))
$local = Join-Path $box 'Local'
$roaming = Join-Path $box 'Roaming'
$root = Join-Path $local 'Programs\WCH BLE Analyzer'
$app = Join-Path $root app
$shortcut = Join-Path $roaming 'Microsoft\Windows\Start Menu\Programs\WCH BLE Analyzer.lnk'

function Invoke-IsolatedProgram([string]$File, [string]$Argument, [int]$Expected = 0, [switch]$WithoutOverride) {
    $info = [Diagnostics.ProcessStartInfo]::new($File)
    $info.WorkingDirectory = $box
    $info.Environment['LOCALAPPDATA'] = $local
    $info.Environment['APPDATA'] = $roaming
    $info.Environment['WCH_BLE_NO_UPDATE'] = '1'
    if ($WithoutOverride) { $null = $info.Environment.Remove('WCH_BLE_NO_UPDATE') }
    $info.ArgumentList.Add($Argument)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $child = [Diagnostics.Process]::Start($info)
    try {
        $out = $child.StandardOutput.ReadToEndAsync()
        $err = $child.StandardError.ReadToEndAsync()
        if (!$child.WaitForExit(60000)) { throw "Timeout in $Argument" }
        if ($child.ExitCode -ne $Expected -or $err.Result.Length -or $out.Result.Length) {
            throw "Unexpected output or exit $($child.ExitCode) in $Argument"
        }
    } finally {
        $child.Dispose()
    }
}

try {
    $profileDir = Join-Path $roaming 'wch-ble-analyzer'
    New-Item -ItemType Directory -Path "$profileDir\recovery" -Force | Out-Null
    $personal = "$profileDir\settings.json", "$profileDir\recent.json", "$profileDir\recovery\CURRENT", "$box\saved.wchs"
    foreach ($file in $personal) { [IO.File]::WriteAllText($file, [guid]::NewGuid().ToString()) }
    $before = (Get-FileHash -LiteralPath $personal).Hash
    Invoke-IsolatedProgram $Setup '--invalid' 2
    $broken = Join-Path $box 'broken.exe'
    Copy-Item -LiteralPath $Setup -Destination $broken
    $stream = [IO.File]::OpenWrite($broken)
    try { $stream.SetLength($stream.Length - 1) } finally { $stream.Dispose() }
    Invoke-IsolatedProgram $broken '--quiet' 2
    if (Test-Path -LiteralPath $root) { throw 'Rejected installer created a product directory' }

    Invoke-IsolatedProgram $Setup '--quiet'
    $helper = Join-Path $root "Update-$Version.exe"
    if ((Get-Content -LiteralPath "$app\installed.version" -Raw) -cne $Version -or
        !(Test-Path -LiteralPath $shortcut -PathType Leaf) -or
        (Get-FileHash -LiteralPath $helper).Hash -ne (Get-FileHash -LiteralPath "$app\Update.exe").Hash) {
        throw 'Wrong installed layout'
    }
    Invoke-IsolatedProgram $helper '--background'
    Invoke-IsolatedProgram "$app\Update.exe" '--background' 2
    if (Test-Path -LiteralPath "$root\last-check") { throw 'Disabled check modified state' }
    $disabled = Join-Path $root 'updates.disabled'
    New-Item -Path $disabled -ItemType File | Out-Null
    Invoke-IsolatedProgram $helper '--background' -WithoutOverride
    if (Test-Path -LiteralPath "$root\last-check") { throw 'Ignored the opt-out file' }
    Remove-Item -LiteralPath $disabled
    $stamp = Join-Path $root 'last-check'
    [IO.File]::WriteAllText($stamp, "installed v$Version")
    Invoke-IsolatedProgram $helper '--background' -WithoutOverride
    if ([IO.File]::ReadAllText($stamp) -cne "installed v$Version") { throw 'Ignored a recent legacy stamp' }
    New-Item -Path $disabled -ItemType File | Out-Null
    $guard = [IO.File]::Open("$root\install.lock", 'Open', 'ReadWrite', 'None')
    try { Invoke-IsolatedProgram $Setup '--quiet' 1 } finally { $guard.Dispose() }
    Invoke-IsolatedProgram $Setup '--quiet'
    if (@(Get-ChildItem -LiteralPath $root -Directory -Filter 'previous-*').Count -ne 1) {
        throw 'Unexpected previous app count'
    }
    if (!(Test-Path -LiteralPath $disabled) -or [IO.File]::ReadAllText($stamp) -cne "installed v$Version" -or
        ($before -join ',') -ne ((Get-FileHash -LiteralPath $personal).Hash -join ',')) {
        throw 'Installation modified user data or update preferences'
    }
    Write-Host 'Isolated quiet install, shortcut, helper, opt-out, throttle, file lock, repair, user data and damaged installer checks passed.'
} finally {
    if ((Test-Path -LiteralPath $box) -and
        ([IO.Path]::GetDirectoryName($box) -eq [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetTempPath())) -and
        ([IO.Path]::GetFileName($box) -match '^wch-test-[0-9a-f]{32}$')) {
        Remove-Item -LiteralPath $box -Recurse -Force
    }
}
