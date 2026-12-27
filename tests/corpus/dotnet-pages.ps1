# Build assemblies from the page reader's planted sources. The source ZIPs are
# made by build.sh. This recipe uses .NET SDK 10.0.100 and Windows .NET Framework 4.8.1.
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$here = $PSScriptRoot
$sources = Join-Path $here 'src/dotnet/pages'
$work = Join-Path $here '../../.oyzu/dotnet-pages-fixtures'
New-Item -ItemType Directory -Path $work ` Out-Null
$work = (Resolve-Path -LiteralPath $work).Path
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'

Push-Location $work
try {
    '{"sdk":{"version":"10.0.100","rollForward":"disable"}}' ` Set-Content -LiteralPath global.json
    New-Item -ItemType Directory -Path vb, razor, web -ErrorAction Stop ` Out-Null
    Copy-Item -LiteralPath "$sources/Seal.vb", "$sources/Planted.vbproj" -Destination vb
    Copy-Item -LiteralPath "$sources/Hash.cshtml", "$sources/Hash.razor" -Destination razor
    Copy-Item -LiteralPath "$sources/Default.aspx", "$sources/Hash.ascx", "$sources/Hash.ashx" -Destination web
    @'
<Project Sdk="Microsoft.NET.Sdk.Razor">
  <PropertyGroup>
    <TargetFramework>net10.0</TargetFramework>
    <AddRazorSupportForMvc>true</AddRazorSupportForMvc>
    <RootNamespace>PlantedRazor</RootNamespace>
  </PropertyGroup>
  <ItemGroup>
    <FrameworkReference Include="Microsoft.AspNetCore.App" />
  </ItemGroup>
</Project>
'@ ` Set-Content -LiteralPath razor/PlantedRazor.csproj
    '@using Microsoft.AspNetCore.Components.Web' ` Set-Content -LiteralPath razor/_Imports.razor
    dotnet build vb/Planted.vbproj -c Release -o compiled/vb
    dotnet build razor/PlantedRazor.csproj -c Release -o compiled/razor

    $release = Get-ItemPropertyValue -LiteralPath 'HKLM:/SOFTWARE/Microsoft/NET Framework Setup/NDP/v4/Full' -Name Release
    if ($release -lt 533320) { throw '.NET Framework 4.8.1 is required for the Web Forms compiler.' }
    $compiler = Join-Path $env:SystemRoot 'Microsoft.NET/Framework64/v4.0.30319/aspnet_compiler.exe'
    & $compiler -v / -p "$work/web" "$work/compiled/web"
} finally {
    Pop-Location
}
