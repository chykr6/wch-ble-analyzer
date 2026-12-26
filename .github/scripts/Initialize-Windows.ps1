param([switch]$InstallToolchain)

$ErrorActionPreference = 'Stop'
if ((Test-Path Env:WCH_EXAMPLES) -or (Test-Path Env:GPUI_SHADERS_DIR)) {
    throw 'Unset WCH_EXAMPLES and GPUI_SHADERS_DIR for a clean CI run.'
}

$env:RUSTUP_TOOLCHAIN = 'stable-x86_64-pc-windows-msvc'
if ($InstallToolchain) {
    rustup toolchain install $env:RUSTUP_TOOLCHAIN --profile minimal --component rustfmt,clippy,rust-docs --no-self-update
    if ($LASTEXITCODE -ne 0) { throw 'Failed to install stable Rust with rustfmt, Clippy and notices.' }
}
rustc -vV | Tee-Object -Variable versionInfo
if ($LASTEXITCODE -ne 0 -or $versionInfo -notcontains 'host: x86_64-pc-windows-msvc') {
    throw 'Expected the x86_64-pc-windows-msvc Rust host.'
}

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (!(Test-Path -LiteralPath $vswhere -PathType Leaf)) {
    throw 'Install Visual Studio C++ Build Tools with vswhere.exe.'
}
$compiler = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -find 'VC\Tools\MSVC\**\bin\Hostx64\x64\cl.exe'
if ($LASTEXITCODE -ne 0 -or !$compiler) {
    throw 'Install the Visual Studio Desktop development with C++ workload for x64.'
}
Write-Host "MSVC: $compiler"

$sdk = Get-ItemPropertyValue 'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots' KitsRoot10 -ErrorAction SilentlyContinue
if (!$sdk) { $sdk = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10' }
$versions = Get-ChildItem -LiteralPath (Join-Path $sdk bin) -Directory -ErrorAction SilentlyContinue |
    Where-Object Name -Match '^\d+\.\d+\.\d+\.\d+$' |
    Sort-Object { [version]$_.Name } -Descending

# Test the release shader profile used by gpui_renderer_d3d11.
$probe = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
$selected = $null
try {
    'float4 main() : SV_Target { return float4(0, 0, 0, 1); }' |
        Set-Content -LiteralPath "$probe.hlsl" -Encoding ascii
    foreach ($dir in $versions) {
        $fxc = Join-Path $dir.FullName 'x64\fxc.exe'
        if (!(Test-Path -LiteralPath $fxc -PathType Leaf)) { continue }
        try {
            & $fxc /nologo /T ps_4_1 /E main /Fo "$probe.cso" /O3 "$probe.hlsl"
            if ($LASTEXITCODE -ne 0 -or (Get-Item -LiteralPath "$probe.cso").Length -eq 0) {
                throw 'Shader compilation failed.'
            }
            $selected = $fxc
            break
        } catch {
            Write-Warning "Cannot use $fxc. $_"
        }
    }
    if (!$selected) {
        throw "No working x64 fxc.exe in $sdk\bin\<version>\x64. Install or repair the Windows 10/11 SDK."
    }
} finally {
    foreach ($file in "$probe.hlsl", "$probe.cso") {
        if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file }
    }
}

$env:GPUI_FXC_PATH = $selected
Write-Host "GPUI_FXC_PATH=$env:GPUI_FXC_PATH"
if ($env:GITHUB_ENV) {
    "GPUI_FXC_PATH=$env:GPUI_FXC_PATH", "RUSTUP_TOOLCHAIN=$env:RUSTUP_TOOLCHAIN" |
        Add-Content -LiteralPath $env:GITHUB_ENV -Encoding utf8
}
