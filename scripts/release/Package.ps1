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
$originalZip = $env:WCH_TEST_ZIP
Push-Location $root
try {
    $meta = cargo metadata --format-version 1 --no-deps --offline --locked | ConvertFrom-Json
    if ($meta.packages.Count -ne 4 -or ($meta.packages | Where-Object version -CNE $version)) {
        throw 'Workspace version mismatch.'
    }
    New-Item -ItemType Directory $payload, $dest | Out-Null
    foreach ($exe in 'wch-ble.exe','wch-ble-gui.exe','Update.exe','WCH-BLE-Setup.exe') {
        $file = Get-Item -LiteralPath (Join-Path $meta.target_directory "release\$exe")
        if ($file.VersionInfo.ProductVersion -cne $version -or $file.VersionInfo.OriginalFilename -cne $exe -or
            $file.VersionInfo.ProductName -cne 'WCH BLE Analyzer') {
            throw "Wrong binary version or identity for $exe"
        }
        if ($exe -ceq 'WCH-BLE-Setup.exe') {
            Copy-Item -LiteralPath $file.FullName -Destination $setup
        } else {
            Copy-Item -LiteralPath $file.FullName -Destination $payload
        }
    }
    Copy-Item -LiteralPath LICENSE, scripts/release/INSTALL.txt -Destination $payload
    New-Item -ItemType Directory "$payload\skills\wch-ble-analyzer" | Out-Null
    Copy-Item -LiteralPath .agents/skills/wch-ble-analyzer/SKILL.md -Destination "$payload\skills\wch-ble-analyzer"
    python -I scripts/release/notices.py --out $payload

    [IO.Compression.ZipFile]::CreateFromDirectory($payload, $zip)
    if ((Get-Item -LiteralPath $zip).Length -gt 128MB) { throw 'Package exceeds updater limit.' }
    # The Rust setup reader verifies the exact release ZIP before extraction.
    $data = [IO.File]::ReadAllBytes($zip)
    $stream = [IO.File]::Open($setup, [IO.FileMode]::Append)
    try {
        $stream.Write($data)
        $stream.Write([Security.Cryptography.SHA256]::HashData($data))
        $stream.Write([BitConverter]::GetBytes($data.LongLength))
        $stream.Write([Text.Encoding]::ASCII.GetBytes('WCHZIP01'))
    } finally {
        $stream.Dispose()
    }
    $env:WCH_TEST_ZIP = $zip
    cargo test -p wch-ble-update --lib --release --locked --offline install::tests::packaged_upgrade -- --ignored --exact |
        Tee-Object -Variable results
    if ($LASTEXITCODE -or !($results -match '^test result: ok\. 1 passed;')) {
        throw 'The package installation and rollback test must pass.'
    }
    & "$PSScriptRoot/tests/Test-Setup.ps1" -Setup $setup -Version $version
    $sums = foreach ($asset in $setup, $zip) {
        (Get-FileHash -LiteralPath $asset -Algorithm SHA256).Hash.ToLowerInvariant() + '  ' + [IO.Path]::GetFileName($asset)
    }
    $sums | Set-Content -LiteralPath "$dest\SHA256SUMS.txt" -Encoding utf8NoBOM
    $sums
} finally {
    $env:WCH_TEST_ZIP = $originalZip
    Pop-Location
    if ((Test-Path -LiteralPath $stage) -and ([IO.Path]::GetDirectoryName($stage) -eq [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetTempPath())) -and
        ([IO.Path]::GetFileName($stage) -match '^wch-pkg-[0-9a-f]{32}$')) {
        Remove-Item -LiteralPath $stage -Recurse -Force
    }
}
