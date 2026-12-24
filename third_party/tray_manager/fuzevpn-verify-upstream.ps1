# SPDX-License-Identifier: MIT
# Part of the FuzeVPN changes to tray_manager, under the same MIT license as
# the rest of this directory (see LICENSE and FUZEVPN-PATCHES.md).
# Checks that this fork is exactly upstream tray_manager 0.5.3 plus the
# changes listed in FUZEVPN-PATCHES.md. The archive is the one pub.dev serves
# (https://pub.dev/api/archives/tray_manager-0.5.3.tar.gz): pass a downloaded
# copy with -Archive, or -Download to fetch it into a new temporary directory.
# Either way it is refused unless its SHA-256 is the pinned one.
# Exit code 0: no undocumented difference. Windows PowerShell 5.1, and
# PowerShell 7 on Windows, macOS and Linux.
[CmdletBinding()]
param(
  [string]$Archive,
  [switch]$Download,
  [string]$ForkRoot
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
# Windows PowerShell 5.1 leaves $PSScriptRoot empty in parameter defaults.
if (-not $ForkRoot) { $ForkRoot = Split-Path -Parent $MyInvocation.MyCommand.Path }
if ([bool]$Archive -eq [bool]$Download) {
  throw 'Pass either -Archive <tray_manager-0.5.3.tar.gz> or -Download.'
}

$archiveUrl = 'https://pub.dev/api/archives/tray_manager-0.5.3.tar.gz'
$expectedSha256 = '1a659b08baa6e9b91ef8ce16eda37740de398be1c4cf322b8a1ddfef25c68c5a'
# Upstream files carrying FuzeVPN changes: they must differ from upstream.
$modified = @(
  'lib/src/tray_listener.dart',
  'lib/src/tray_manager.dart',
  'macos/tray_manager/Classes/TrayIcon.swift',
  'macos/tray_manager/Classes/TrayManagerPlugin.swift',
  'macos/tray_manager/Classes/TrayMenu.swift',
  'windows/tray_manager_plugin.cpp'
)
# Files that exist only in the fork.
$added = @(
  'FUZEVPN-PATCHES.md',
  'fuzevpn-verify-upstream.ps1',
  'windows/tray_icon_state.h'
)
# Upstream files and directories (trailing /) the app does not need.
$omitted = @('README-ZH.md', 'analysis_options.yaml', 'example/')

$downloadDirectory = $null
if ($Download) {
  # Windows PowerShell 5.1 may still default to TLS 1.0 for this process.
  [Net.ServicePointManager]::SecurityProtocol =
    [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
  $downloadDirectory = Join-Path ([IO.Path]::GetTempPath()) ("tray-manager-archive-" + [Guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Path $downloadDirectory | Out-Null
  $Archive = Join-Path $downloadDirectory 'tray_manager-0.5.3.tar.gz'
  try {
    Invoke-WebRequest -Uri $archiveUrl -OutFile $Archive -UseBasicParsing
  } catch {
    Remove-Item -LiteralPath $downloadDirectory -Recurse -Force -ErrorAction SilentlyContinue
    throw
  }
}

function Remove-Download {
  if ($script:downloadDirectory) {
    Remove-Item -LiteralPath $script:downloadDirectory -Recurse -Force -ErrorAction SilentlyContinue
  }
}

$actualSha256 = (Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualSha256 -cne $expectedSha256) {
  Remove-Download
  throw "Unexpected archive SHA-256 $actualSha256 (expected $expectedSha256)."
}

function Get-RelativeFiles([string]$Root) {
  $full = (Resolve-Path -LiteralPath $Root).ProviderPath.TrimEnd('\', '/')
  Get-ChildItem -LiteralPath $full -Recurse -File -Force | ForEach-Object {
    $_.FullName.Substring($full.Length + 1).Replace('\', '/')
  }
}

# Line endings depend on the checkout (core.autocrlf), not on the content.
function Get-NormalizedText([string]$Path) {
  $bytes = [IO.File]::ReadAllBytes($Path)
  return [Text.Encoding]::UTF8.GetString($bytes).Replace("`r`n", "`n")
}

function Test-Omitted([string]$Path) {
  foreach ($entry in $omitted) {
    if ($entry.EndsWith('/')) {
      if ($Path.StartsWith($entry, [StringComparison]::Ordinal)) { return $true }
    } elseif ($Path -ceq $entry) {
      return $true
    }
  }
  return $false
}

$work = Join-Path ([IO.Path]::GetTempPath()) ("tray-manager-upstream-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
  # On Windows the system tar, never the one of a Git or MSYS shell (GNU tar
  # reads C:\ as a remote host); elsewhere the tar of the system.
  $tar = if ($env:SystemRoot) { Join-Path $env:SystemRoot 'System32\tar.exe' } else { 'tar' }
  & $tar -xzf $Archive -C $work
  if ($LASTEXITCODE -ne 0) { throw "tar failed with exit code $LASTEXITCODE." }

  $upstreamFiles = @(Get-RelativeFiles $work)
  $forkFiles = @(Get-RelativeFiles $ForkRoot)
  $forkSet = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
  foreach ($file in $forkFiles) { [void]$forkSet.Add($file) }
  $upstreamSet = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
  foreach ($file in $upstreamFiles) { [void]$upstreamSet.Add($file) }

  $problems = New-Object 'Collections.Generic.List[string]'
  $identical = 0
  foreach ($file in $upstreamFiles) {
    if (Test-Omitted $file) {
      if ($forkSet.Contains($file)) { $problems.Add("omitted upstream file is present: $file") }
      continue
    }
    if (-not $forkSet.Contains($file)) {
      $problems.Add("upstream file missing from the fork: $file")
      continue
    }
    $same = (Get-NormalizedText (Join-Path $work $file)) -ceq
      (Get-NormalizedText (Join-Path $ForkRoot $file))
    if ($modified -ccontains $file) {
      if ($same) { $problems.Add("listed as modified but identical to upstream: $file") }
    } elseif ($same) {
      $identical++
    } else {
      $problems.Add("undocumented change to an upstream file: $file")
    }
  }
  foreach ($file in $forkFiles) {
    if (-not $upstreamSet.Contains($file) -and -not ($added -ccontains $file)) {
      $problems.Add("undocumented file added to the fork: $file")
    }
  }
  foreach ($file in $added) {
    if (-not $forkSet.Contains($file)) { $problems.Add("listed fork file is missing: $file") }
  }

  if ($problems.Count -gt 0) {
    $problems | ForEach-Object { Write-Error $_ -ErrorAction Continue }
    exit 1
  }
  Write-Output ("tray_manager fork = upstream 0.5.3 ($identical identical files) + " +
    "$($modified.Count) modified + $($added.Count) added, $($omitted.Count) omitted entries.")
  exit 0
} finally {
  Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
  Remove-Download
}
