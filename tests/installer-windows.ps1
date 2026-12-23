# Runs install.ps1 in Windows PowerShell 5.1 with no Node.js on PATH. Changes the user PATH, so CI only.
$ErrorActionPreference = 'Stop'
if (-not $env:CI) { throw 'Runs only in CI' }
$repo = Split-Path $PSScriptRoot
$env:ZEROSYSTEM_PACKAGE = (Get-Item (Join-Path $repo '00system-*.tgz')).FullName
$env:Path = "$env:SystemRoot\System32;$env:SystemRoot;$env:SystemRoot\System32\WindowsPowerShell\v1.0"
if (Get-Command node.exe -ErrorAction SilentlyContinue) { throw 'node is still on PATH' }
foreach ($dir in '.claude', '.codex') { New-Item -ItemType Directory -Force (Join-Path $env:USERPROFILE $dir) | Out-Null }
$script = Join-Path $repo 'install.ps1'
$expected = Join-Path $env:LOCALAPPDATA 'Programs\00system\node\00system.cmd'

function Read-UserPath {
  $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment')
  try { [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames') } finally { $key.Close() }
}
$key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
$key.SetValue('Path', '%USERPROFILE%\keep-me;' + (Read-UserPath), 'ExpandString')
$key.Close()

Write-Host '== the command AI agents run'
$agent = "& ([scriptblock]::Create((Get-Content -Raw '$script'))) -NoSetup"
$out = powershell -NoProfile -ExecutionPolicy Bypass -Command $agent
$out
if ($LASTEXITCODE -ne 0) { throw 'install failed' }
if ($out -notcontains "Command: $expected") { throw 'wrong command path' }
$saved = Read-UserPath
if ($saved -notlike '%USERPROFILE%\keep-me;*' -or $saved -notlike '*Programs\00system\node*') { throw "bad PATH: $saved" }

Write-Host '== setup and fix'
$setup = & $expected setup --name "Ann O'Neil" --capture --json | Select-Object -Last 1
$setup
if ($LASTEXITCODE -ne 0 -or ($setup | ConvertFrom-Json).state -ne 'completed') { throw 'setup failed' }
# Typed by name in a new window with Windows' default script policy.
$env:Path = "$env:Path;$(Split-Path $expected)"
powershell -NoProfile -ExecutionPolicy Restricted -Command '00system fix; exit $LASTEXITCODE'
if ($LASTEXITCODE -ne 0) { throw 'fix failed' }

Write-Host '== the pasted one-liner, with the questions answered by nobody'
$out = '' | powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-Content -Raw '$script' | iex; 'window still open'"
$out
if ("$out" -match 'Downloading' -or $out -notcontains 'window still open') { throw 'second run went wrong' }
if ($out -notcontains "Next, run: $expected setup") { throw 'no next step' }
if ((Read-UserPath) -ne $saved) { throw 'PATH changed twice' }

Write-Host '== a plain-text or missing user PATH'
foreach ($start in 'C:\keep-me', $null) {
  $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
  $key.DeleteValue('Path', $false)
  if ($start) { $key.SetValue('Path', $start, 'String') }
  $out = powershell -NoProfile -ExecutionPolicy Bypass -Command $agent
  if ($LASTEXITCODE -ne 0) { throw "install failed: $out" }
  $want = (@($start, (Split-Path $expected)) | Where-Object { $_ }) -join ';'
  $kind = if ($start) { 'String' } else { 'ExpandString' }
  if ((Read-UserPath) -ne $want -or "$($key.GetValueKind('Path'))" -ne $kind) { throw "bad PATH: $(Read-UserPath)" }
  $key.Close()
}

Write-Host '== a failed install says so'
$env:ZEROSYSTEM_PACKAGE = Join-Path $repo 'missing.tgz'
$out = powershell -NoProfile -ExecutionPolicy Bypass -Command $agent
if ($LASTEXITCODE -eq 0) { throw 'failure was reported as success' }
Write-Host 'INSTALLER_OK'
exit 0
