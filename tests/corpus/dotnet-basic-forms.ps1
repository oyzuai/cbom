# Build representative Visual Basic forms and produce the SDK's own .vb source.
# Run from a PowerShell session with .NET SDK 10.0.100 on PATH.
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$work = Join-Path $root ('.oyzu/dotnet-basic-forms-' + $PID)
New-Item -ItemType Directory -Path $work | Out-Null
$env:DOTNET_CLI_HOME = $work
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:NUGET_PACKAGES = Join-Path $work 'packages'
$env:TEMP = $work
$env:TMP = $work
$env:TMPDIR = $work
Push-Location $work
try {
    '{"sdk":{"version":"10.0.100","rollForward":"disable"}}' |
        Set-Content -LiteralPath global.json
    @'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net10.0-windows</TargetFramework>
    <EnableWindowsTargeting>true</EnableWindowsTargeting>
    <UseWindowsForms>true</UseWindowsForms>
    <RootNamespace>BasicForms</RootNamespace>
  </PropertyGroup>
</Project>
'@ | Set-Content -LiteralPath BasicForms.vbproj
    Copy-Item -LiteralPath "$PSScriptRoot/src/dotnet/basic-forms/Resources.Designer.vb" .
    Copy-Item -LiteralPath "$PSScriptRoot/src/dotnet/basic-forms/Forms.vb" .
    dotnet build BasicForms.vbproj -c Release -p:MyType=WindowsForms --disable-build-servers
    dotnet build BasicForms.vbproj -c Debug -p:MyType=Empty --disable-build-servers

    $env:CARGO_TARGET_DIR = Join-Path $work 'target'
    cargo build --locked --manifest-path "$root/Cargo.toml"
    $program = Join-Path $env:CARGO_TARGET_DIR 'debug/oyzu-cbom'
    if ($IsWindows) { $program += '.exe' }
    $generated = 'obj/Release/net10.0-windows/BasicForms.AssemblyInfo.vb'
    & $program scan --source $generated
    & $program scan --source Forms.vb
    & $program scan bin/Release/net10.0-windows/BasicForms.dll
    & $program scan bin/Debug/net10.0-windows/BasicForms.dll
} finally {
    Pop-Location
}
