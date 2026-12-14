[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Builder,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$GuestRoot = '/mnt/quartz-lfs',
    [string]$Name = 'Quartz'
)
$ErrorActionPreference = 'Stop'
$OutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $OutputDirectory) { throw "Choose a new output directory." }
$existing = @(wsl.exe --list --quiet) -replace "`0", ''
if ($Name -in $existing) { throw "WSL already has a distribution named $Name." }
$repo = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$linuxRepo = (wsl.exe -d $Builder --exec wslpath -u $repo).Trim()
if ($LASTEXITCODE) { throw "Cannot access repository in $Builder." }
$null = New-Item -ItemType Directory -Path $OutputDirectory
$linuxOut = (wsl.exe -d $Builder --exec wslpath -u $OutputDirectory).Trim()
if ($LASTEXITCODE) { throw "Cannot access the image directory in $Builder." }
wsl.exe -d $Builder -u root --exec bash "$linuxRepo/build/images/build-wsl-image.sh" $GuestRoot "$linuxOut/archive"
if ($LASTEXITCODE) { throw "Packaging failed." }
$tar = Join-Path $OutputDirectory 'archive/quartz.tar.gz'
$sha = ((Get-Content -LiteralPath (Join-Path $OutputDirectory 'archive/SHA256SUMS') -Raw) -split '\s+')[0]
if ((Get-FileHash -LiteralPath $tar).Hash -ne $sha) { throw "Archive checksum mismatch." }
wsl.exe --import $Name (Join-Path $OutputDirectory 'installed') $tar --version 2
if ($LASTEXITCODE) { throw "WSL import failed." }
wsl.exe -d $Name --cd / --exec cat /etc/lfs-release
if ($LASTEXITCODE) { throw "Imported LFS userspace failed to start." }
wsl.exe -d $Name --cd / --exec systemctl is-active quartzd.service
if ($LASTEXITCODE) { throw "Imported guest's diagnostics service is unavailable." }
wsl.exe -d $Name --cd / --exec quartz daemon-status --json
if ($LASTEXITCODE) { throw "Imported guest failed its live IPC check." }
