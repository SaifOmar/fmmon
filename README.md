# fmmon

A network monitor and traffic shaper.

## Install

```sh
wails3 build
sudo ./install.sh
```

`install.sh` installs the binary, polkit helper, firewall rules, launcher entry, and icon. Run `fmmon` or start it from your app launcher.

## IP forwarding

fmmon needs IPv4 forwarding enabled:

```sh
sudo sysctl -w net.ipv4.ip_forward=1
```

To keep it enabled after a reboot:

```sh
echo 'net.ipv4.ip_forward=1' | sudo tee /etc/sysctl.d/99-fmmon.conf
```

## Windows

### Setup

1. Install [Npcap](https://npcap.com) (check **Install Npcap in WinPcap API-compatible Mode** during setup).
2. Extract `fmmon-windows-amd64.zip` keeping `fmmon.exe`, `WinDivert.dll`, and `WinDivert64.sys` in the same folder.
3. Run `fmmon.exe` as **Administrator** (it prompts for UAC elevation automatically).

`fmmon` automatically enables IPv4 forwarding on your active adapter and pins temporary (active-store) ARP entries while running to prevent Windows from self-poisoning its neighbor cache. Quit via **Tray → Quit fmmon** to restore everything cleanly.

### Troubleshooting

- **Conflicting Windows NAT (`WinNAT`):** WinDivert's forward layer conflicts with active Windows NAT rules overlapping your LAN subnet. If devices lose internet while `fmmon` runs, check for conflicting NAT rules in an **Administrator PowerShell**:

```powershell
Get-NetNat
# Remove any NAT rule whose InternalIPInterfaceAddressPrefix overlaps your LAN subnet:
Remove-NetNat -Name "<Name>" -Confirm:$false
```

- **Cleanup after a force-kill/crash:** Active-store ARP pins clear automatically on reboot, or immediately in an **Administrator PowerShell**:

```powershell
Get-NetAdapter
netsh interface ipv4 delete neighbors <ifIndex>
Set-NetIPInterface -InterfaceIndex <ifIndex> -AddressFamily IPv4 -Forwarding Disabled
```

## License

GPL-3.0
