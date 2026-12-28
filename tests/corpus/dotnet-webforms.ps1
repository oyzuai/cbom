# Build the Web Forms fixtures on Windows with .NET Framework 4.8.1.
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if (-not $IsWindows) { throw 'The Web Forms compiler requires Windows.' }
$release = Get-ItemPropertyValue -LiteralPath 'HKLM:/SOFTWARE/Microsoft/NET Framework Setup/NDP/v4/Full' -Name Release
if ($release -lt 533320) { throw '.NET Framework 4.8.1 is required.' }
$sources = Join-Path $PSScriptRoot 'src/dotnet/pages'
$work = Join-Path $PSScriptRoot '../../.oyzu/dotnet-webforms-fixtures'
New-Item -ItemType Directory -Path (Join-Path $work 'web') | Out-Null
$work = (Resolve-Path -LiteralPath $work).Path
Copy-Item -LiteralPath "$sources/Default.aspx", "$sources/Hash.ascx", "$sources/Hash.ashx" -Destination "$work/web"
$compiler = Join-Path $env:SystemRoot 'Microsoft.NET/Framework64/v4.0.30319/aspnet_compiler.exe'
& $compiler -v / -p "$work/web" "$work/compiled/web"
Compress-Archive -LiteralPath "$work/compiled/web" -DestinationPath "$PSScriptRoot/built/webforms-compiled.zip" -Force
