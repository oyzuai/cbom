# Build Visual Basic and Razor assemblies with .NET SDK 10.0.100.
# The source ZIPs are made by build.sh. Use dotnet-webforms.ps1 for Web Forms.
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$here = $PSScriptRoot
$sources = Join-Path $here 'src/dotnet/pages'
$work = Join-Path $here '../../.oyzu/dotnet-pages-fixtures'
New-Item -ItemType Directory -Path $work | Out-Null
$work = (Resolve-Path -LiteralPath $work).Path
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'

Push-Location $work
try {
    '{"sdk":{"version":"10.0.100","rollForward":"disable"}}' | Set-Content -LiteralPath global.json
    New-Item -ItemType Directory -Path vb, razor -ErrorAction Stop | Out-Null
    Copy-Item -LiteralPath "$sources/Seal.vb", "$sources/Planted.vbproj" -Destination vb
    Copy-Item -LiteralPath "$sources/Hash.cshtml", "$sources/Hash.razor" -Destination razor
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
'@ | Set-Content -LiteralPath razor/PlantedRazor.csproj
    '@using Microsoft.AspNetCore.Components.Web' | Set-Content -LiteralPath razor/_Imports.razor
    dotnet build vb/Planted.vbproj -c Release -o compiled/vb
    dotnet build razor/PlantedRazor.csproj -c Release -o compiled/razor

} finally {
    Pop-Location
}
