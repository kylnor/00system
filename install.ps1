# Installs 00system on Windows, then starts setup.
#   irm https://raw.githubusercontent.com/kylnor/00system/main/install.ps1 | iex
# Add -NoSetup to install only (used by AI agents).
# Needs no administrator rights. If Node.js is missing or too old, it downloads a private copy
# from nodejs.org, checks it against the published SHA-256, and leaves other Nodes alone.
# Works in Windows PowerShell 5.1 and later. Keep this file ASCII.
param([switch]$NoSetup)

& {
  param([bool]$NoSetup)
  $ErrorActionPreference = 'Stop'
  $ProgressPreference = 'SilentlyContinue'
  $base = Join-Path $env:LOCALAPPDATA 'Programs\00system'
  $private = Join-Path $base 'node'
  $package = if ($env:ZEROSYSTEM_PACKAGE) { $env:ZEROSYSTEM_PACKAGE } else { '00system@latest' }

  # Native programs write notes to stderr, which PowerShell 5.1 can turn into errors. Judge by exit code.
  function Invoke-Program([string]$File, [string[]]$Arguments) {
    $ErrorActionPreference = 'Continue'
    & $File @Arguments 2>&1 | ForEach-Object { "$_" }
  }

  function Test-Node([string]$File) {
    if (-not $File -or -not (Test-Path -LiteralPath $File)) { return $false }
    $text = "$(Invoke-Program $File @('--version'))"
    if ($text -notmatch '^v(\d+)\.(\d+)\.') { return $false }
    $major = [int]$Matches[1]
    return ($major -ge 24) -or ($major -eq 22 -and [int]$Matches[2] -ge 16)
  }

  function Install-Node {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $cpu = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    $arch = switch ($cpu) { 'AMD64' { 'x64' } 'ARM64' { 'arm64' } default { throw "There is no Node.js 24 for this processor ($cpu)." } }
    $dist = 'https://nodejs.org/dist/latest-v24.x'
    $temp = Join-Path ([IO.Path]::GetTempPath()) ('00system-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $temp | Out-Null
    try {
      $sums = Join-Path $temp 'sums.txt'
      Invoke-WebRequest -UseBasicParsing "$dist/SHASUMS256.txt" -OutFile $sums
      $match = [regex]::Match([IO.File]::ReadAllText($sums), "(?m)^([0-9a-f]{64})  (node-v24\.\d+\.\d+-win-$arch)\.zip\r?$")
      if (-not $match.Success) { throw 'nodejs.org has no Node.js 24 for this computer.' }
      $name = $match.Groups[2].Value
      Write-Host "Downloading Node.js ($name)..."
      $zip = Join-Path $temp 'node.zip'
      Invoke-WebRequest -UseBasicParsing "$dist/$name.zip" -OutFile $zip
      if ((Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash -ne $match.Groups[1].Value) {
        throw 'The Node.js download did not match its published checksum.'
      }
      # Unpack beside the final folder: short paths, and the last step is a rename.
      New-Item -ItemType Directory -Force -Path $base | Out-Null
      $unpacked = Join-Path $base 'new'
      if (Test-Path -LiteralPath $unpacked) { Remove-Item -Recurse -Force -LiteralPath $unpacked }
      New-Item -ItemType Directory -Path $unpacked | Out-Null
      $tar = Join-Path $env:SystemRoot 'System32\tar.exe'
      $done = $false
      if (Test-Path -LiteralPath $tar) {
        Invoke-Program $tar @('-xf', $zip, '-C', $unpacked) | Out-Null
        $done = $LASTEXITCODE -eq 0
      }
      if (-not $done) { Expand-Archive -Force -LiteralPath $zip -DestinationPath $unpacked }
      if (Test-Path -LiteralPath $private) {
        try { Remove-Item -Recurse -Force -LiteralPath $private }
        catch { throw 'An older copy is in use. Close Claude, Codex and T3 Code, then run this again.' }
      }
      Move-Item -LiteralPath (Join-Path $unpacked $name) -Destination $private
      Remove-Item -Recurse -Force -LiteralPath $unpacked
    } finally {
      Remove-Item -Recurse -Force -LiteralPath $temp -ErrorAction SilentlyContinue
    }
  }

  # Edits the saved user PATH without expanding %VARIABLES% other programs put there.
  function Add-UserPath([string]$Folder) {
    $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
    try {
      $value = [string]$key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
      $known = $value -split ';' | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') }
      if ($known -notcontains $Folder.TrimEnd('\')) {
        $kind = if ($key.GetValueNames() -contains 'Path') { $key.GetValueKind('Path') } else { [Microsoft.Win32.RegistryValueKind]::ExpandString }
        $joined = if ($value) { $value.TrimEnd(';') + ';' + $Folder } else { $Folder }
        $key.SetValue('Path', $joined, $kind)
        # Setting any user variable through .NET tells open programs that the environment changed.
        [Environment]::SetEnvironmentVariable('ZEROSYSTEM_PATH_REFRESH', '1', 'User')
        [Environment]::SetEnvironmentVariable('ZEROSYSTEM_PATH_REFRESH', $null, 'User')
      }
    } finally { $key.Close() }
    if (($env:Path -split ';') -notcontains $Folder) { $env:Path = "$env:Path;$Folder" }
  }

  try {
    if ([Environment]::OSVersion.Platform -ne 'Win32NT') { throw 'This installer is for Windows. On macOS or Linux use install.sh.' }
    Write-Host 'Installing 00system...'
    $found = Get-Command node.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    $node = if ($found) { $found.Source } else { $null }
    $npm = if ($node) { Join-Path (Split-Path $node) 'npm.cmd' } else { $null }
    $folder = $null
    # An earlier private install is updated in place, so there is never a second copy.
    $mine = Test-Path -LiteralPath (Join-Path $private '00system.cmd')
    if (-not $mine -and (Test-Node $node) -and (Test-Path -LiteralPath $npm)) {
      $folder = "$(Invoke-Program $npm @('prefix', '-g') | Select-Object -Last 1)".Trim()
      try {
        New-Item -ItemType Directory -Force -Path $folder | Out-Null
        $probe = Join-Path $folder ('.00system-' + [Guid]::NewGuid().ToString('N'))
        [IO.File]::WriteAllText($probe, '')
        Remove-Item -Force -LiteralPath $probe
      } catch { $folder = $null }
    }
    if (-not $folder) {
      if (-not (Test-Node (Join-Path $private 'node.exe'))) { Install-Node }
      $folder = $private
      $node = Join-Path $private 'node.exe'
      $npm = Join-Path $private 'npm.cmd'
    }

    # npm and its scripts look for node on PATH.
    $env:Path = "$(Split-Path $node);$env:Path"
    $log = Invoke-Program $npm @('install', '--global', '--prefix', $folder, '--no-fund', '--no-audit', '--no-update-notifier', '--loglevel=error', $package)
    if ($LASTEXITCODE -ne 0) { throw "npm could not install it.`n$($log -join "`n")" }
    Add-UserPath $folder
    # Windows blocks PowerShell scripts by default. Without npm's .ps1 copy, PowerShell runs the .cmd one.
    Remove-Item -Force -LiteralPath (Join-Path $folder '00system.ps1') -ErrorAction SilentlyContinue

    $app = Join-Path $folder '00system.cmd'
    $version = Invoke-Program $app @('--version')
    if ($LASTEXITCODE -ne 0) { throw "It was copied into place and will not start.`n$($version -join "`n")" }
    Write-Host "Installed 00system $version"
    Write-Host "Command: $app"
  } catch {
    Write-Host ''
    Write-Host "00system was not installed: $($_.Exception.Message)" -ForegroundColor Red
    # Exiting would close the window of someone who pasted the one-line command.
    if ($NoSetup) { exit 1 }
    return
  }
  if ($NoSetup) { return }
  if ([Console]::IsInputRedirected) { Write-Host "Next, run: $app setup"; return }
  # Start-Process hands setup the real console. Through iex, PowerShell could hold back its questions.
  $index = Join-Path $folder 'node_modules\00system\index.js'
  $setup = Start-Process -FilePath $node -ArgumentList @(('"' + $index + '"'), 'setup') -NoNewWindow -Wait -PassThru
  if ($setup.ExitCode -ne 0) { Write-Host "Setup did not finish cleanly. To try again, run: $app setup" -ForegroundColor Yellow }
} ([bool]$NoSetup)
