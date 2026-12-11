$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$publish = Join-Path $root 'artifacts/publish'
$package = Join-Path $root 'artifacts/package'
$zip = Join-Path $root 'artifacts/sysarmor-windows-etw.zip'
$installer = Join-Path $root 'artifacts/install-windows-etw.ps1'
$project = Join-Path $root 'SysArmor.WindowsEtw.csproj'
$nugetConfig = Join-Path $root 'NuGet.Config'
$packages = Join-Path $root 'artifacts/nuget'

foreach ($path in @($publish, $package, $zip, $installer)) {
    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
}

dotnet restore $project --runtime win-x64 --configfile $nugetConfig --packages $packages
if ($LASTEXITCODE -ne 0) { throw "dotnet restore failed with exit code $LASTEXITCODE" }
dotnet publish $project --no-restore --configuration Release --runtime win-x64 --self-contained true --output $publish
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed with exit code $LASTEXITCODE" }

$bin = Join-Path $package 'bin'
New-Item -ItemType Directory -Path $bin -Force | Out-Null
Copy-Item -Path (Join-Path $publish '*') -Destination $bin -Recurse -Force
Compress-Archive -Path (Join-Path $package '*') -DestinationPath $zip -CompressionLevel Optimal
$hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash.ToLowerInvariant()
$installerTemplate = Get-Content -Raw -LiteralPath (Join-Path $root 'install-windows-etw.ps1')
if (-not $installerTemplate.Contains('__ARCHIVE_SHA256__')) { throw 'installer hash placeholder is missing' }
$installerContents = $installerTemplate.Replace('__ARCHIVE_SHA256__', $hash)
[IO.File]::WriteAllText($installer, $installerContents, [Text.UTF8Encoding]::new($false))
Get-FileHash -Algorithm SHA256 -LiteralPath $zip
