$name = 'RD-UDP-9000'
$exists = Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue
if (-not $exists) {
    New-NetFirewallRule -DisplayName $name -Direction Inbound -Protocol UDP -LocalPort 9000 -Action Allow -Profile Any | Out-Null
    'added'
} else {
    'exists'
}
Get-NetFirewallRule -DisplayName $name | Select-Object DisplayName, Enabled, Direction, Action | Format-Table -AutoSize | Out-String
