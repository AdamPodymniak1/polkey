param(
    [Parameter(Mandatory = $true)][string]$Executable,
    [string]$Destination = (Join-Path $env:LOCALAPPDATA "PolkeyDesktop"),
    [switch]$Remove
)
$ErrorActionPreference = "Stop"
if ($Remove) {
    Get-AppxPackage -Name Polkey.Desktop | Remove-AppxPackage
    if (Test-Path $Destination) { Remove-Item -Recurse -Force $Destination }
    return
}
$assets = Join-Path $Destination "Assets"
New-Item -ItemType Directory -Force $assets | Out-Null
Copy-Item -Force $Executable (Join-Path $Destination "polkey-desktop.exe")
Copy-Item -Force (Join-Path $PSScriptRoot "AppxManifest.xml") $Destination
foreach ($name in "StoreLogo.png", "Square150x150Logo.png", "Square44x44Logo.png") {
    Copy-Item -Force (Join-Path $PSScriptRoot "..\src-tauri\icons\$name") $assets
}
Add-AppxPackage -Register (Join-Path $Destination "AppxManifest.xml")
Write-Output "Installed. Start Polkey from the Start menu."
