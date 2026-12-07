Get-NetFirewallProfile | Select-Object Name, Enabled | Format-Table -AutoSize | Out-String
Get-NetFirewallRule -DisplayName 'RD-UDP-9000' -ErrorAction SilentlyContinue |
    Select-Object DisplayName, Enabled, Profile, Action | Format-Table -AutoSize | Out-String
