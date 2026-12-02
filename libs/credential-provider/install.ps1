# Registers the RemoteUnlock credential provider with the logon screen.
#
# Run as administrator. The tile is only shown on the logon/unlock screen; uninstall with
# uninstall.ps1 before removing RustDesk.
param(
  [string]$DllPath = (Join-Path $PSScriptRoot 'RemoteUnlockProvider.dll')
)

$ErrorActionPreference = 'Stop'
$guid = '{7F3C1B2A-9E44-4A51-9B0A-2D6C8E1F4A77}'

if (-not (Test-Path $DllPath)) {
  throw "DLL not found: $DllPath (build it first, or pass -DllPath)"
}
$DllPath = (Resolve-Path $DllPath).Path

$clsid = "HKLM:\SOFTWARE\Classes\CLSID\$guid"
New-Item -Path "$clsid\InprocServer32" -Force | Out-Null
Set-ItemProperty -Path "$clsid\InprocServer32" -Name '(default)' -Value $DllPath
Set-ItemProperty -Path "$clsid\InprocServer32" -Name 'ThreadingModel' -Value 'Both'

$providers = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$guid"
New-Item -Path $providers -Force | Out-Null
Set-ItemProperty -Path $providers -Name '(default)' -Value '远程解锁 (RustDesk)'

Write-Host "Registered $guid -> $DllPath"
Write-Host 'Lock the screen to see the tile. Reboot if LogonUI keeps the old provider list.'
