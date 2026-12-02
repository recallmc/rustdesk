# Removes the RemoteUnlock credential provider from the logon screen.
# Run as administrator.
$ErrorActionPreference = 'Stop'
$guid = '{7F3C1B2A-9E44-4A51-9B0A-2D6C8E1F4A77}'

Remove-Item -Path "HKLM:/SOFTWARE/Microsoft/Windows/CurrentVersion/Authentication/Credential Providers\$guid" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -Path "HKLM:/SOFTWARE/Classes/CLSID/$guid" -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "Unregistered $guid"
