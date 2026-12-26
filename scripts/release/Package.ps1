#Requires -Version 7.3
param(
    [Parameter(Mandatory)][string]$Tag,
    [Parameter(Mandatory)][string]$OutDir
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if ($Tag -cnotmatch '\Av(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){2}\z') { throw 'Expected vX.Y.Z' }
$version = $Tag.Substring(1)
$root = (Resolve-Path "$PSScriptRoot/../..").Path
$dest = [IO.Path]::GetFullPath($OutDir, $PWD.Path)
if (Test-Path -LiteralPath $dest) { throw 'Use a new output path.' }
$stage = Join-Path ([IO.Path]::GetTempPath()) ("wch-pkg-" + [guid]::NewGuid().ToString('N'))
$payload = Join-Path $stage 'payload'
$zip = Join-Path $dest "WCH-BLE-Analyzer-$Tag-windows-x64.zip"
$setup = Join-Path $dest 'WCH-BLE-Setup.exe'
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
Push-Location $root
try {
    $meta = cargo metadata --format-version 1 --no-deps --offline --locked | ConvertFrom-Json
    if ($meta.packages.Count -ne 3 -or ($meta.packages | Where-Object version -CNE $version)) {
        throw 'Workspace version mismatch.'
    }
    New-Item -ItemType Directory $payload, $dest | Out-Null
    foreach ($exe in 'wch-ble.exe','wch-ble-gui.exe') {
        $file = Get-Item -LiteralPath (Join-Path $meta.target_directory "release\$exe")
        if ($file.VersionInfo.ProductVersion -cne $version -or $file.VersionInfo.OriginalFilename -cne $exe) {
            throw "Wrong binary version or identity for $exe"
        }
        Copy-Item -LiteralPath $file.FullName -Destination $payload
    }
    Copy-Item -LiteralPath LICENSE, scripts/release/INSTALL.txt -Destination $payload
    New-Item -ItemType Directory "$payload\skills\wch-ble-analyzer" | Out-Null
    Copy-Item -LiteralPath .agents/skills/wch-ble-analyzer/SKILL.md -Destination "$payload\skills\wch-ble-analyzer"
    python -I scripts/release/notices.py --out $payload

    @"
using System.Reflection;
[assembly: AssemblyVersion("$version")]
[assembly: AssemblyInformationalVersion("$version")]
"@ | Set-Content -LiteralPath "$stage\Version.cs" -Encoding ascii
    $common = @('/nologo', '/utf8output', '/platform:x64', '/optimize+', '/codepage:65001', '/win32icon:assets\wch-ble.ico',
        '/r:System.IO.Compression.dll', '/r:System.Web.Extensions.dll', '/r:System.Windows.Forms.dll',
        'tools\windows\Setup.cs', "$stage\Version.cs")
    & $csc /target:winexe "/out:$payload\Update.exe" @common
    [IO.Compression.ZipFile]::CreateFromDirectory($payload, $zip)
    & $csc /target:winexe "/resource:$zip,package.zip" "/out:$setup" @common
    & $csc /target:exe /main:SetupTests "/out:$stage\SetupTests.exe" @common tools\windows\SetupTests.cs
    & "$stage\SetupTests.exe" "$stage\test" $zip
    $sums = foreach ($asset in $setup, $zip) {
        (Get-FileHash -LiteralPath $asset -Algorithm SHA256).Hash.ToLowerInvariant() + '  ' + [IO.Path]::GetFileName($asset)
    }
    $sums | Set-Content -LiteralPath "$dest\SHA256SUMS.txt" -Encoding utf8NoBOM
    $sums
} finally {
    Pop-Location
    if ((Test-Path -LiteralPath $stage) -and ([IO.Path]::GetDirectoryName($stage) -eq [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetTempPath())) -and
        ([IO.Path]::GetFileName($stage) -match '^wch-pkg-[0-9a-f]{32}$')) {
        Remove-Item -LiteralPath $stage -Recurse -Force
    }
}
