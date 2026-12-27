$ErrorActionPreference = 'Stop'

$commonLib = Join-Path $PSScriptRoot '..\extern\CommonLibSSE-NG'
$versionPath = Join-Path $commonLib 'include\SKSE\Version.h'
$interfacesPath = Join-Path $commonLib 'include\SKSE\Interfaces.h'

if (!(Test-Path $versionPath) -or !(Test-Path $interfacesPath)) {
    throw "Expected legacy CommonLib headers were not found at $commonLib"
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

$version = [System.IO.File]::ReadAllText($versionPath)
if ($version -notmatch 'RUNTIME_SSE_1_7_104') {
    $anchor = 'inline constexpr REL::Version RUNTIME_SSE_1_6_1170(1, 6, 1170, 0);'
    if (!$version.Contains($anchor)) { throw "Could not find the expected runtime-version insertion point in Version.h" }
    $version = $version.Replace($anchor, $anchor + "`r`n`tinline constexpr REL::Version RUNTIME_SSE_1_7_104(1, 7, 104, 0);")
}
$version = $version.Replace('inline constexpr auto RUNTIME_SSE_LATEST_AE = RUNTIME_SSE_1_6_1170;', 'inline constexpr auto RUNTIME_SSE_LATEST_AE = RUNTIME_SSE_1_7_104;')
if ($version -notmatch 'RUNTIME_SSE_LATEST_AE = RUNTIME_SSE_1_7_104') { throw "Failed to set latest AE runtime to 1.7.104" }
[System.IO.File]::WriteAllText($versionPath, $version, $utf8NoBom)

$interfaces = [System.IO.File]::ReadAllText($interfacesPath)
if ($interfaces -notmatch 'kVersionIndependentEx_AddressLibraryV5') {
    $anchor = 'kVersionIndependentEx_NoStructUse = 1 << 0,'
    if (!$interfaces.Contains($anchor)) { throw "Could not find the expected Address Library V5 enum insertion point in Interfaces.h" }
    $interfaces = $interfaces.Replace($anchor, $anchor + "`r`n`t`t`t kVersionIndependentEx_AddressLibraryV5 = 1 << 1,")
}
if ($interfaces -match 'versionIndependenceEx = 0;') {
    $interfaces = [regex]::Replace($interfaces, '(?m)^(\s*)std::uint32_t\s+versionIndependenceEx = 0;', '$1std::uint32_t       versionIndependenceEx = kVersionIndependentEx_AddressLibraryV5;', 1)
}
if ($interfaces -notmatch 'versionIndependenceEx = kVersionIndependentEx_AddressLibraryV5;') {
    throw "Failed to enable the Address Library V5 metadata flag by default"
}
[System.IO.File]::WriteAllText($interfacesPath, $interfaces, $utf8NoBom)

Write-Host "Applied minimal CommonLib compatibility metadata: Skyrim AE 1.7.104 + Address Library V5."