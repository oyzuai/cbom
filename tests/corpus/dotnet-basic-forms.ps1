# Build representative Visual Basic forms and produce the SDK's own .vb source.
# Run from a PowerShell session with .NET SDK 10.0.100 on PATH.
param([string]$VisualStudioFile)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if ($VisualStudioFile) {
    $VisualStudioFile = (Resolve-Path -LiteralPath $VisualStudioFile).Path
}
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$work = Join-Path $root ('.oyzu/dotnet-basic-forms-' + $PID)
New-Item -ItemType Directory -Path $work | Out-Null
$env:DOTNET_CLI_HOME = $work
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:NUGET_PACKAGES = Join-Path $work 'packages'
$env:TEMP = $work
$env:TMP = $work
$env:TMPDIR = $work

function Read-Report($Path, [switch]$Source) {
    if (!(Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Missing scan input $Path"
    }
    $arguments = @('scan', '--format', 'cyclonedx')
    if ($Source) { $arguments += '--source' }
    $report = & $program @arguments $Path | ConvertFrom-Json
    if ($Source) {
        $coverage = @($report.components | Where-Object { $_.'bom-ref' -like 'artifact:*' } |
            ForEach-Object { $_.properties } | Where-Object { $_.name -eq 'oyzu-cbom:coverage' })
        if ($coverage.Count -ne 1 -or $coverage[0].value -cne 'covered') {
            throw "Expected complete source coverage for $Path"
        }
    }
    $report.components | Where-Object type -EQ 'cryptographic-asset'
}

function Assert-Names($Found, [string[]]$Expected, $Path) {
    $actual = @($Found | ForEach-Object { $_.name } | Sort-Object -Unique) -join ', '
    $wanted = @($Expected | Sort-Object -Unique) -join ', '
    if ($actual -cne $wanted) {
        throw "Unexpected findings for ${Path}. Expected [$wanted], got [$actual]."
    }
}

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
    dotnet build BasicForms.vbproj -c Release -p:MyType=WindowsForms -p:DefineDebug=false --disable-build-servers
    dotnet build BasicForms.vbproj -c Debug -p:MyType=Empty -p:DefineDebug=true --disable-build-servers

    $env:CARGO_TARGET_DIR = Join-Path $work 'target'
    $env:CARGO_BUILD_JOBS = '4'
    cargo build --locked --manifest-path "$root/Cargo.toml"
    $program = Join-Path $env:CARGO_TARGET_DIR 'debug/oyzu-cbom'
    if ($IsWindows) { $program += '.exe' }
    $generated = 'obj/Release/net10.0-windows/BasicForms.AssemblyInfo.vb'
    Assert-Names (Read-Report $generated -Source) @() $generated
    if ($VisualStudioFile) {
        Assert-Names (Read-Report $VisualStudioFile -Source) @() $VisualStudioFile
    }

    $expectedLines = @{
        'MD5' = @(25, 32)
        'SHA-1' = @(32)
        'SHA-256' = @(20)
        'SHA-384' = @(23)
        'SHA-512' = @(30)
    }
    $source = @(Read-Report Forms.vb -Source)
    Assert-Names $source @($expectedLines.Keys) Forms.vb
    foreach ($finding in $source) {
        $places = @($finding.evidence.occurrences)
        $locations = @($places | Where-Object { $_.location -ne 'Forms.vb' })
        $actual = @($places.line | Sort-Object) -join ', '
        $expected = $expectedLines[$finding.name] -join ', '
        if ($locations.Count -ne 0 -or $actual -cne $expected) {
            throw "Unexpected source locations for $($finding.name). Expected [$expected], got [$actual]."
        }
    }

    $common = @('MD5', 'SHA-1', 'SHA-512')
    $release = 'bin/Release/net10.0-windows/BasicForms.dll'
    $debug = 'bin/Debug/net10.0-windows/BasicForms.dll'
    Assert-Names (Read-Report $release) ($common + 'SHA-384') $release
    Assert-Names (Read-Report $debug) ($common + 'SHA-256') $debug
    Write-Output 'Generated source, planted locations and both assemblies matched.'
} finally {
    Pop-Location
}
