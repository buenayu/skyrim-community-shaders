$ErrorActionPreference = 'Stop'
$commonLib = Join-Path $PSScriptRoot '..\extern\CommonLibSSE-NG'
$versionPath = Join-Path $commonLib 'include\SKSE\Version.h'
$interfacesPath = Join-Path $commonLib 'include\SKSE\Interfaces.h'
$modulePath = Join-Path $commonLib 'include\REL\Module.h'
$iddbHeaderPath = Join-Path $commonLib 'include\REL\IDDB.h'
$iddbSourcePath = Join-Path $commonLib 'src\REL\IDDB.cpp'
foreach ($path in @($versionPath, $interfacesPath, $modulePath, $iddbHeaderPath, $iddbSourcePath)) {
    if (!(Test-Path $path)) { throw "Expected updated CommonLib file was not found: $path" }
}
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$module = [System.IO.File]::ReadAllText($modulePath)
$iddbHeader = [System.IO.File]::ReadAllText($iddbHeaderPath)
$iddbSource = [System.IO.File]::ReadAllText($iddbSourcePath)
if ($module -notmatch '_version\[1\]\s*>=\s*6') { throw "CommonLib runtime classifier lacks the AE minor-version floor fix" }
if ($iddbHeader -notmatch 'SSEv5' -or $iddbSource -notmatch 'case\s+5\s*:') { throw "CommonLib lacks Address Library format-5 implementation" }
if ($iddbHeader -notmatch 'versionlib-\{\}' -or $iddbSource -notmatch 'Format::SSEv5') { throw "CommonLib lacks format-5 file selection/reader implementation" }
$version = [System.IO.File]::ReadAllText($versionPath)
if ($version -notmatch 'RUNTIME_SSE_1_7_104') {
    $anchor = 'inline constexpr REL::Version RUNTIME_SSE_1_7_99(1, 7, 99, 0);'
    if (!$version.Contains($anchor)) { throw "Could not find 1.7.99 runtime insertion point" }
    $version = $version.Replace($anchor, $anchor + [Environment]::NewLine + [char]9 + 'inline constexpr REL::Version RUNTIME_SSE_1_7_104(1, 7, 104, 0);')
}
$version = $version.Replace('inline constexpr auto RUNTIME_SSE_LATEST_AE = RUNTIME_SSE_1_7_99;', 'inline constexpr auto RUNTIME_SSE_LATEST_AE = RUNTIME_SSE_1_7_104;')
if ($version -notmatch 'RUNTIME_SSE_LATEST_AE\s*=\s*RUNTIME_SSE_1_7_104') { throw "Failed to set latest AE runtime to 1.7.104" }
[System.IO.File]::WriteAllText($versionPath, $version, $utf8NoBom)
$interfaces = [System.IO.File]::ReadAllText($interfacesPath)
if ($interfaces -notmatch 'kVersionIndependentEx_AddressLibraryV5') {
    $anchor = 'kVersionIndependentEx_NoStructUse = 1 << 0,'
    if (!$interfaces.Contains($anchor)) { throw "Could not find extended version-independence enum anchor" }
    $interfaces = $interfaces.Replace($anchor, $anchor + [Environment]::NewLine + [char]9 + [char]9 + [char]9 + 'kVersionIndependentEx_AddressLibraryV5 = 1 << 1,')
}
if ($interfaces -match 'versionIndependenceEx\s*=\s*0;') {
    $interfaces = [regex]::Replace($interfaces, '(?m)^(\s*)std::uint32_t\s+versionIndependenceEx\s*=\s*0;', '$1std::uint32_t       versionIndependenceEx = kVersionIndependentEx_AddressLibraryV5;')
}
if ($interfaces -notmatch 'versionIndependenceEx\s*=\s*kVersionIndependentEx_AddressLibraryV5;') { throw "Failed to enable Address Library V5 metadata flag" }
[System.IO.File]::WriteAllText($interfacesPath, $interfaces, $utf8NoBom)
Write-Host "Verified CommonLib runtime classification and Address Library format-5 file selection/reader; patched Skyrim AE 1.7.104 runtime metadata."
