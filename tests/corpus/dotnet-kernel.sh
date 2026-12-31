#!/usr/bin/env bash
# Build the source fixtures with .NET SDK 10.0.100. This does not run them.
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source="$here/src/linux-kernel"
mkdir -p "$here/../../.oyzu"
work=$(mktemp -d "$here/../../.oyzu/dotnet-kernel.XXXXXX")
cd "$work"
export DOTNET_CLI_HOME="$work" DOTNET_CLI_TELEMETRY_OPTOUT=1
printf '%s\n' '{"sdk":{"version":"10.0.100","rollForward":"disable"}}' > global.json
test "$(dotnet --version)" = 10.0.100
printf '%s\n' '<configuration><packageSources><clear /></packageSources></configuration>' > NuGet.Config
mkdir vb cs razor
cp "$source/Kernel.vb" vb/
cp "$source/Kernel.cs" cs/
cp "$source/Kernel.razor" razor/

cat > vb/Kernel.vbproj <<'EOF'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup>
</Project>
EOF
cp vb/Kernel.vbproj cs/Kernel.csproj
cat > razor/Kernel.csproj <<'EOF'
<Project Sdk="Microsoft.NET.Sdk.Razor">
  <PropertyGroup>
    <TargetFramework>net10.0</TargetFramework>
    <EmitCompilerGeneratedFiles>true</EmitCompilerGeneratedFiles>
    <RootNamespace>KernelSample</RootNamespace>
  </PropertyGroup>
  <ItemGroup><FrameworkReference Include="Microsoft.AspNetCore.App" /></ItemGroup>
</Project>
EOF

dotnet build vb/Kernel.vbproj -c Release
dotnet build cs/Kernel.csproj -c Release
dotnet build razor/Kernel.csproj -c Release
printf 'Samples and compiler output are in %s\n' "$work"
