# SafeVault Digital Bank & Cyber Security Defender - LAN Firewall Setup
# Run this script in PowerShell AS ADMINISTRATOR so friends' laptops/phones
# on the same Wi-Fi / Hotspot can access ports 5000 (Flask) and 5173 (Vite).

$ErrorActionPreference = "Stop"

# Verify Administrator privileges
$currentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host ""
    Write-Host "[ERROR] Please run this script in PowerShell AS ADMINISTRATOR." -ForegroundColor Red
    Write-Host "Right-click PowerShell -> 'Run as Administrator', then run:" -ForegroundColor Yellow
    Write-Host "  Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass" -ForegroundColor Cyan
    Write-Host "  .\allow_lan.ps1" -ForegroundColor Cyan
    Write-Host ""
    exit 1
}

Write-Host ""
Write-Host "==============================================================" -ForegroundColor Cyan
Write-Host "  Configuring Windows Defender Firewall for SafeVault LAN Demo" -ForegroundColor Cyan
Write-Host "==============================================================" -ForegroundColor Cyan

$rules = @(
    @{
        Name        = "SafeVault Flask Backend (TCP 5000)"
        Description = "Allow inbound LAN traffic to SafeVault Flask WAF backend on port 5000."
        Port        = 5000
    },
    @{
        Name        = "SafeVault Vite Frontend (TCP 5173)"
        Description = "Allow inbound LAN traffic to SafeVault Vite + React UI on port 5173."
        Port        = 5173
    }
)

foreach ($rule in $rules) {
    # Remove any previous rule with the same name so re-running is safe/idempotent
    Get-NetFirewallRule -DisplayName $rule.Name -ErrorAction SilentlyContinue | Remove-NetFirewallRule

    New-NetFirewallRule `
        -DisplayName $rule.Name `
        -Description $rule.Description `
        -Direction Inbound `
        -Action Allow `
        -Protocol TCP `
        -LocalPort $rule.Port `
        -Profile Private | Out-Null

    Write-Host "[OK] Allowed Inbound TCP $($rule.Port) (Private network): $($rule.Name)" -ForegroundColor Green
}

# Detect active Wi-Fi / Hotspot / LAN IPv4 addresses
$lanIps = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object {
        $_.IPAddress -notlike "127.*" -and
        $_.IPAddress -notlike "169.254.*" -and
        $_.InterfaceAlias -notlike "*Loopback*"
    } |
    Select-Object -ExpandProperty IPAddress -Unique

Write-Host ""
Write-Host "Share this URL with friends on the SAME Wi-Fi / Hotspot:" -ForegroundColor Yellow
if ($lanIps) {
    foreach ($ip in $lanIps) {
        Write-Host "  Frontend UI  : http://$ip`:5173" -ForegroundColor Green
        Write-Host "  Backend API  : http://$ip`:5000" -ForegroundColor Gray
    }
} else {
    Write-Host "  (Could not detect an active LAN IPv4 - run 'ipconfig' to check.)" -ForegroundColor Yellow
}

Write-Host ""
Write-Host "TIP: Make sure your Wi-Fi / Hotspot network profile is set to 'Private'." -ForegroundColor DarkGray
Write-Host "     Check with: Get-NetConnectionProfile" -ForegroundColor DarkGray
Write-Host ""
