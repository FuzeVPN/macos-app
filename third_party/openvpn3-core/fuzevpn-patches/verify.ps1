# SPDX-License-Identifier: MPL-2.0
<#
.SYNOPSIS
Verifies that the vendored OpenVPN 3 Core is exactly the pinned upstream
commit plus the FuzeVPN patch series.

.DESCRIPTION
1. Obtains the upstream base commit named in upstream.json, from
   -UpstreamGitDir or by fetching the upstream repository into build/, and
   checks that the signed security release tag (release/3.11.8, object id
   pinned in upstream.json) points at a commit contained in that base.
2. Exports the base tree, applies the *.patch files in the order listed in
   upstream.json, and drops the files that this repository's .gitignore
   excludes (upstream test private keys and *.conf samples).
3. Compares every file that a commit of third_party/openvpn3-core would
   contain (tracked files plus untracked, non-ignored files) with that
   expected tree. Only CRLF/LF differences in text files are tolerated.
   The FuzeVPN-owned paths listed in upstream.json are excluded from the
   comparison; any other addition, removal or edit fails.
4. Checks the metadata: the patch list matches the directory,
   FUZEVPN-PINNED-VERSION.txt names the base commit, no source keeps the
   stale GPLv3 notice, and every file added by the series has an SPDX
   license header.

Exit code 0 means the tree is verified; any discrepancy throws.

.PARAMETER UpstreamGitDir
An existing clone (bare or not) of the upstream repository that contains the
base commit and the release tag. Without it the script fetches them, which
needs network access to github.com.

.PARAMETER KeepWorkDirectory
Keep the temporary directory under build/ for inspection.
#>
[CmdletBinding()]
param(
  [string]$UpstreamGitDir,
  [switch]$KeepWorkDirectory
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Invoke-Git {
  param([Parameter(Mandatory)][string[]]$Arguments, [int[]]$AllowedExitCodes = @(0))
  $saved = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try { $lines = @(& git -c core.quotepath=off @Arguments 2>&1) }
  finally { $ErrorActionPreference = $saved }
  $code = $LASTEXITCODE
  $output = New-Object System.Collections.Generic.List[string]
  $errors = New-Object System.Collections.Generic.List[string]
  foreach ($line in $lines) {
    if ($line -is [System.Management.Automation.ErrorRecord]) { $errors.Add($line.ToString()) }
    else { $output.Add([string]$line) }
  }
  if ($AllowedExitCodes -notcontains $code) {
    throw ("git {0} failed with exit code {1}: {2}" -f ($Arguments -join ' '), $code, ($errors -join ' '))
  }
  return ,$output.ToArray()
}

# Byte-preserving decoding, so that content comparison is exact.
$latin1 = [Text.Encoding]::GetEncoding(28591)
function Test-SameContent {
  param([string]$Actual, [string]$Expected)
  $a = $latin1.GetString([IO.File]::ReadAllBytes($Actual))
  $e = $latin1.GetString([IO.File]::ReadAllBytes($Expected))
  if ($a -ceq $e) { return $true }
  if ($a.Contains([string][char]0) -or $e.Contains([string][char]0)) { return $false }
  return $a.Replace("`r`n", "`n") -ceq $e.Replace("`r`n", "`n")
}

function Get-RelativeFiles {
  param([string]$Directory)
  $base = (Resolve-Path -LiteralPath $Directory).ProviderPath.TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar
  Get-ChildItem -LiteralPath $Directory -Recurse -File -Force |
    Where-Object { $_.FullName -notmatch '[\\/]\.git[\\/]' } |
    ForEach-Object { $_.FullName.Substring($base.Length).Replace('\', '/') }
}

$patchDirectory = $PSScriptRoot
$core = Split-Path -Parent $patchDirectory
$root = (Invoke-Git @('-C', $core, 'rev-parse', '--show-toplevel'))[0]
$root = (Resolve-Path -LiteralPath $root).ProviderPath
$corePath = (Resolve-Path -LiteralPath $core).ProviderPath
$prefix = $corePath.Substring($root.TrimEnd('\', '/').Length + 1).Replace('\', '/') + '/'
$meta = Get-Content -LiteralPath (Join-Path $patchDirectory 'upstream.json') -Raw | ConvertFrom-Json
$problems = New-Object System.Collections.Generic.List[string]

# 1. Metadata consistency that needs no network.
$listed = @($meta.patches)
$present = @(Get-ChildItem -LiteralPath $patchDirectory -Filter '*.patch' -File | Sort-Object Name | ForEach-Object Name)
if (($listed -join "`n") -cne ($present -join "`n")) {
  $problems.Add("upstream.json patches [$($listed -join ', ')] differ from the *.patch files [$($present -join ', ')]")
}
$pinned = Get-Content -LiteralPath (Join-Path $core 'FUZEVPN-PINNED-VERSION.txt') -Raw
if ($pinned -notmatch ('(?m)^Commit: ' + [regex]::Escape($meta.base_commit) + '\s*$')) {
  $problems.Add('FUZEVPN-PINNED-VERSION.txt does not name the base commit ' + $meta.base_commit)
}
foreach ($patch in $listed) {
  $text = [IO.File]::ReadAllText((Join-Path $patchDirectory $patch))
  if ($text.Contains("`r`n")) { $problems.Add("$patch has CRLF line endings; git apply needs the exported bytes") }
  # Files created by the series are FuzeVPN-authored and need a license header.
  $sections = [regex]::Split($text, '(?m)^diff --git ')
  foreach ($section in $sections) {
    if ($section -notmatch '(?m)^new file mode') { continue }
    if ($section -notmatch '^a/\S+ b/(\S+)') { continue }
    $added = $Matches[1]
    # Formats without comments (JSON) cannot carry a header.
    if ($added -notmatch '\.(hpp|h|hh|cpp|cc|c|cmake|ps1|psm1|py|sh)$') { continue }
    $head = @($section -split "`n" | Where-Object { $_.StartsWith('+') -and -not $_.StartsWith('+++') } | Select-Object -First 5)
    if (-not ($head -match 'SPDX-License-Identifier: ')) { $problems.Add("$patch adds $added without an SPDX license header") }
  }
}

$work = Join-Path $root ('build/openvpn3-verify/' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($work)
try {
  # 2. Upstream objects.
  if ($UpstreamGitDir) {
    $upstream = (Resolve-Path -LiteralPath $UpstreamGitDir).ProviderPath
  } else {
    $upstream = Join-Path $work 'upstream.git'
    [void](Invoke-Git @('init', '--quiet', '--bare', $upstream))
    [void](Invoke-Git @('-C', $upstream, 'fetch', '--quiet', '--no-tags', $meta.repository,
        $meta.base_commit, ('+refs/tags/' + $meta.release_tag + ':refs/tags/' + $meta.release_tag)))
  }
  $tagRef = 'refs/tags/' + $meta.release_tag
  $tagObject = (Invoke-Git @('-C', $upstream, 'rev-parse', '--verify', $tagRef))[0]
  if ($tagObject -cne $meta.release_tag_object) {
    $problems.Add("$tagRef is object $tagObject, expected the signed tag object $($meta.release_tag_object)")
  }
  $tagType = (Invoke-Git @('-C', $upstream, 'cat-file', '-t', $tagObject))[0]
  $tagCommit = (Invoke-Git @('-C', $upstream, 'rev-parse', '--verify', ($tagRef + '^{commit}')))[0]
  if ($tagType -cne 'tag' -or $tagCommit -cne $meta.release_commit) {
    $problems.Add("$tagRef does not resolve to the annotated release commit $($meta.release_commit)")
  }
  $baseType = (Invoke-Git @('-C', $upstream, 'cat-file', '-t', $meta.base_commit))[0]
  if ($baseType -cne 'commit') { throw "Upstream base $($meta.base_commit) is not a commit." }
  [void](Invoke-Git @('-C', $upstream, 'merge-base', '--is-ancestor', $meta.release_commit, $meta.base_commit) -AllowedExitCodes @(0, 1))
  if ($LASTEXITCODE -ne 0) {
    $problems.Add("The base commit does not contain $($meta.release_tag) ($($meta.release_commit)); the security release is missing")
  }

  # 3. Expected tree = base + patches - repository-ignored files.
  $expected = Join-Path $work 'expected'
  [void][IO.Directory]::CreateDirectory($expected)
  # The base is checked out by git itself, through a private index, so that
  # no external tar is needed (GNU tar from Git's usr/bin reads 'C:\...' as a
  # remote host) and the index of a caller-supplied clone is never touched.
  $savedIndex = $env:GIT_INDEX_FILE
  $env:GIT_INDEX_FILE = Join-Path $work 'base.index'
  try {
    [void](Invoke-Git @('-C', $upstream, 'read-tree', $meta.base_commit))
    [void](Invoke-Git @('-C', $upstream, ('--work-tree=' + $expected), '-c', 'core.autocrlf=false',
        'checkout-index', '--all', '--force'))
  } finally {
    if ($null -eq $savedIndex) { Remove-Item -LiteralPath Env:GIT_INDEX_FILE -ErrorAction SilentlyContinue }
    else { $env:GIT_INDEX_FILE = $savedIndex }
    Remove-Item -LiteralPath (Join-Path $work 'base.index') -Force -ErrorAction SilentlyContinue
  }
  if (@(Get-ChildItem -LiteralPath $expected -Force).Count -eq 0) { throw 'Could not check out the upstream base commit.' }
  # A private repository keeps git apply from resolving paths against the
  # enclosing FuzeVPN checkout.
  [void](Invoke-Git @('init', '--quiet', $expected))
  foreach ($patch in $listed) {
    [void](Invoke-Git @('-C', $expected, '-c', 'core.autocrlf=false', 'apply', '--whitespace=nowarn', (Join-Path $patchDirectory $patch)))
  }
  Remove-Item -LiteralPath (Join-Path $expected '.git') -Recurse -Force

  $owned = @($meta.fuzevpn_owned_paths)
  $isOwned = {
    param([string]$path)
    foreach ($entry in $owned) {
      if ($entry.EndsWith('/')) { if ($path.StartsWith($entry)) { return $true } }
      elseif ($path -ceq $entry) { return $true }
    }
    return $false
  }

  $expectedFiles = @(Get-RelativeFiles $expected | Sort-Object)
  $ignored = New-Object 'System.Collections.Generic.HashSet[string]'
  for ($index = 0; $index -lt $expectedFiles.Count; $index += 150) {
    $batch = @($expectedFiles[$index..([Math]::Min($index + 149, $expectedFiles.Count - 1))] | ForEach-Object { $prefix + $_ })
    foreach ($line in (Invoke-Git (@('-C', $root, 'check-ignore', '--no-index', '--') + $batch) -AllowedExitCodes @(0, 1))) {
      if ($line) { [void]$ignored.Add($line.Substring($prefix.Length)) }
    }
  }
  $expectedSet = New-Object 'System.Collections.Generic.HashSet[string]'
  foreach ($file in $expectedFiles) {
    if (-not $ignored.Contains($file)) { [void]$expectedSet.Add($file) }
  }
  foreach ($file in $expectedSet) {
    if (& $isOwned $file) { $problems.Add("Upstream or a patch provides $file, which is listed as a FuzeVPN-owned path") }
  }

  # 4. Actual tree as a commit would record it.
  $actualFiles = @(Invoke-Git @('-C', $root, 'ls-files', '--cached', '--others', '--exclude-standard', '--', $prefix) |
    Where-Object { $_ } | ForEach-Object { $_.Substring($prefix.Length) } | Sort-Object -Unique)
  $actualSet = New-Object 'System.Collections.Generic.HashSet[string]'
  foreach ($file in $actualFiles) {
    if (& $isOwned $file) { continue }
    # A tracked file deleted from disk is a pending removal (git add -A
    # records it); a clean checkout never has one.
    if (-not (Test-Path -LiteralPath (Join-Path $corePath $file) -PathType Leaf)) {
      Write-Warning "Tracked file deleted from disk, treated as removed: $file"
      continue
    }
    [void]$actualSet.Add($file)
  }

  foreach ($file in $expectedSet) {
    if (-not $actualSet.Contains($file)) { $problems.Add("Missing from the vendored tree: $file"); continue }
    $actualPath = Join-Path $corePath $file
    if (-not (Test-SameContent $actualPath (Join-Path $expected $file))) {
      $problems.Add("Differs from upstream base + patch series: $file")
    }
  }
  foreach ($file in $actualSet) {
    if (-not $expectedSet.Contains($file)) { $problems.Add("Not in upstream base + patch series: $file") }
  }

  # 5. Licensing notices in the delivered source.
  foreach ($file in $expectedSet) {
    if ($file -notmatch '\.(hpp|h|cpp|c)$') { continue }
    if ([IO.File]::ReadAllText((Join-Path $expected $file)).Contains('GNU General Public License Version 3')) {
      $problems.Add("Stale GPLv3 notice in $file")
    }
  }
} finally {
  if (-not $KeepWorkDirectory) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}

if ($problems.Count) {
  $shown = @($problems | Select-Object -First 60)
  $more = if ($problems.Count -gt $shown.Count) { "`n... and $($problems.Count - $shown.Count) more" } else { '' }
  throw ("OpenVPN 3 Core verification failed ({0} problem(s)):`n - {1}{2}" -f $problems.Count, ($shown -join "`n - "), $more)
}
Write-Host ("OpenVPN 3 Core verified: upstream {0} (contains signed {1}) + {2} FuzeVPN patch(es), {3} files compared." -f
  $meta.base_commit, $meta.release_tag, $listed.Count, $expectedSet.Count)
