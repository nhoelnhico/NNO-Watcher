# NNO Watcher

A Windows tool, written in C, that lists the devices on your network (PCs, phones, tablets), shows each one's live bandwidth, and shows the sites a device is visiting when you click it. The dashboard opens in your browser.

> Only monitor networks you own or administer, and tell the people on them. In the Philippines this falls under the Data Privacy Act (RA 10173).

## What it can and cannot see

| Feature | Works for |
|---|---|
| Device list (IP, MAC, name, type guess) | Every device on the same Wi-Fi/LAN (ARP sweep of your subnet, up to a /19, every 5 min) |
| Sites per device | **Every device on the router** in [DNS mode](#dns-mode-see-every-devices-sites); otherwise only this PC and devices on this PC's Mobile Hotspot. HTTPS shows the **site** (`youtube.com`); full URLs only for plain-HTTP sites |
| Live ↓/↑ usage per device | Only traffic that passes through this PC: this PC itself, and devices on **this PC's Mobile Hotspot**. DNS mode does not change this |

On normal Wi-Fi, other devices send their traffic straight to the router, so no PC can see it without attacking the network (ARP spoofing), which this tool does not do. DNS mode is the clean alternative: the router tells devices to ask this PC for names, and this PC logs and forwards each lookup.

## Stack

| Layer | Choice | Version |
|---|---|---|
| Language | C (C11, MSVC) | MSVC 14.44 (Visual Studio 2022) |
| Packet capture | Npcap (loaded at runtime, no SDK needed) | any current Npcap |
| Windows APIs | Winsock 2, IP Helper (`SendARP`, `GetAdaptersAddresses`) | Windows 10/11 |
| UI | One HTML page served by the program | — |
| Database | None (everything is in memory, reset on restart) | — |

## Prerequisites

1. **Visual Studio 2022** with the **Desktop development with C++** workload.
   Check: `C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat` exists.
2. **Npcap** from https://npcap.com (only needed for live usage and sites; without it you still get the device list).
   Check: `C:\Windows\System32\Npcap\wpcap.dll` exists.

## Installation

```powershell
git clone <your-repo-url> NNO-Watcher
cd NNO-Watcher
.\build.bat
```

Success looks like:

```
nno-watcher.c
selftest OK
Built bin\nno-watcher.exe
```

## Configuration

No `.env` and no config file. Optional command-line flags:

| Flag | Purpose | Default |
|---|---|---|
| `--port N` | Port for the dashboard on 127.0.0.1 | `8765` |
| `--dns` | Turn on DNS mode: answer DNS on this PC's LAN address, port 53 | off |
| `--upstream IP` | Public resolver DNS mode forwards to. LAN addresses are refused (loop risk) | `1.1.1.1` |
| `--selftest` | Run the packet-parser checks and exit | — |

## Running the system

1. *(Optional, to monitor phones and tablets)* Settings → Network & internet → **Mobile hotspot** → On, and connect the devices to it. Do this **before** starting the program, because adapters are picked at startup.
2. Open PowerShell **as Administrator** in the project folder:
   ```powershell
   .\bin\nno-watcher.exe
   ```
3. Open **http://127.0.0.1:8765**. The device list fills in within about a minute. Click a device to see its sites.
4. **Ctrl+C** stops it.

The dashboard binds to `127.0.0.1` only. Other machines cannot open it.

## DNS mode: see every device's sites

The laptop is a normal device on the network, not the router. In DNS mode the **router** tells every device "ask 192.168.0.201 for names"; NNO Watcher logs each lookup under the device that asked, then forwards it to `1.1.1.1` and passes back the answer. Nothing is installed on the devices.

```
Phone ── "where is youtube.com?" ──► Laptop (logs it) ──► 1.1.1.1
Phone ◄─────────── answer ───────── Laptop ◄──────────── 1.1.1.1
Phone ─────────── video traffic ──► Router ──► Internet   (unchanged)
```

> Change the router only if you administer this network. If it's a company network, get IT's approval first: every device's lookups will go through this laptop.

**One-time setup**

1. **Give the laptop a fixed address.** Router admin page → DHCP → *Address Reservation*: reserve `192.168.0.201` for MAC `dc:97:ba:c5:d9:65`. If the laptop's address changes, the network loses DNS.
2. **Let devices reach port 53.** In PowerShell **as Administrator**:
   ```powershell
   netsh advfirewall firewall add rule name="NNO Watcher DNS" dir=in action=allow protocol=UDP localport=53 program="$PWD\bin\nno-watcher.exe" profile=private,domain
   ```
   (Or click **Allow** on the Windows Firewall prompt the first time it runs.) Your Wi-Fi network profile must be *Private* or *Domain*, not *Public*.
3. **Start DNS mode** (as Administrator) and check it answers:
   ```powershell
   .\bin\nno-watcher.exe --dns
   Resolve-DnsName google.com -Server 192.168.0.201 -DnsOnly
   ```
   Success: the console shows `DNS mode: answering on 192.168.0.201:53, forwarding to 1.1.1.1` and the lookup returns addresses.
4. **Point the router at the laptop.** Router admin page → **LAN / DHCP server** settings (not the WAN/Internet DNS):
   - Primary DNS: `192.168.0.201`
   - Secondary DNS: `1.1.1.1` (keeps the internet working when the laptop is off, but devices may use it sometimes, so a few lookups won't be logged)
5. Devices pick up the change when they reconnect to Wi-Fi or renew their lease (or within a day). Sites then appear under each device.

**Limits**
- Devices with **Private DNS** (Android), **Secure DNS / DNS over HTTPS** (Chrome, Edge, Firefox) or a VPN skip it. Their sites won't appear.
- Usage (MB) for other devices still isn't visible; only this PC and hotspot devices.
- UDP only. A rare lookup whose answer is too big for UDP retries over TCP and fails. Add TCP/53 if this ever matters.
- **To undo:** set the router's DHCP DNS back to automatic or the router's address, and stop the program.

## Database & migrations

There is no database. All data lives in memory and is cleared when the program stops. If you add saving (e.g. SQLite) later, document the migration tool here.

## How to modify common things

**Change what counts as a phone/tablet/PC**
1. Edit the keyword lists in `guess_type()` in `src/nno-watcher.c`.
2. `.\build.bat`

**Remember more sites per device** (default 64)
1. Change `MAX_DOM` in `src/nno-watcher.c`.
2. `.\build.bat`

**Change the dashboard look or columns**
1. Edit `web/index.html` (columns come from `/api/devices`; the click-through list comes from `/api/sites?ip=…`).
2. `.\build.bat` copies it next to the exe, or just copy `web\index.html` to `bin\` and refresh the browser.

**Add a new field to a device**
1. Add it to `struct Device` and fill it in `on_packet()` or `sweep()`.
2. Output it in `json_devices()`.
3. Show it in `render()` in `web/index.html`.

**Change a packet parser**
Edit `parse_dns_query`, `parse_sni` or `parse_http`, then add a case to `selftest()`. `build.bat` fails if the self-test fails.

## Project structure

```
NNO-Watcher/
├── src/nno-watcher.c   all program logic: discovery, capture, parsers, web server
├── web/index.html      dashboard page (copied to bin/ by build.bat)
├── build.bat           builds bin\nno-watcher.exe and runs the self-test
└── bin/                build output (gitignored)
```

## Troubleshooting

| You see | Cause | Fix |
|---|---|---|
| `'...vcvarsall.bat' is not recognized` | C++ workload not installed | Visual Studio Installer → Modify → tick *Desktop development with C++* |
| `Npcap not found: device list only` | Npcap missing | Install from https://npcap.com |
| `No adapter could be captured` | Npcap is admin-only | Run PowerShell as Administrator |
| `cannot listen on 127.0.0.1:8765` | Another program owns the port | `.\bin\nno-watcher.exe --port 8766` |
| Hotspot devices show no traffic | Program started before hotspot was on | Turn hotspot on, then restart the program |
| Most devices have no name | Your router does not publish DHCP names to DNS | Normal; identify them by MAC, or rename in your router |
| `index.html is missing next to nno-watcher.exe` | Exe run from another folder without the page | Re-run `build.bat`, or copy `web\index.html` into `bin\` |
| `DNS mode: cannot use 192.168.0.201:53` | Another program owns that address and port | Run as Administrator; check `Get-NetUDPEndpoint -LocalPort 53` |
| Devices still show no sites in DNS mode | They haven't picked up the new DNS, or they use Private/Secure DNS | Reconnect the device to Wi-Fi; check its Private DNS / Secure DNS setting |
| `Resolve-DnsName ... -Server 192.168.0.201` times out from another device | Firewall blocks UDP 53, or the network profile is Public | Add the firewall rule in *DNS mode* step 2; set the Wi-Fi profile to Private |
| A device on another subnet shows the router's MAC | Its packets reach this PC through the router | Expected; MAC is only reliable on your own subnet |

## Changelog

### 2026-12-11
- **DNS mode** (`--dns`, `--upstream`): this PC can act as the network's DNS server, so sites appear for every device on the router. **Requires router + firewall setup**, see *DNS mode*.
- Device scan now covers the real subnet size (up to a /19) every 5 min; device limit raised to 1,024.
- Dashboard redesign: summary tiles, live network speed chart (2 min, hover / arrow keys, table view), top-devices bar chart, per-device speed chart in the details window.
- Search bar filters the whole page by device name, IP or MAC (colons or dashes).
- Initial version: ARP device discovery, per-device live usage, site capture from DNS, TLS SNI and HTTP Host, localhost dashboard with a click-through site list.
- Fixed: dashboard showed "Lost connection" and no devices (row re-sort bug in Chrome); page errors no longer pose as connection loss.
- Dashboard port is 8765 (8080 clashes with EDB Postgres's Apache); a busy port now stops with an error instead of silently sharing.
- **Requires** Visual Studio 2022 *Desktop development with C++* and Npcap.

## Migration log

No database, so no migrations yet.

| # | Date | File | What it changed | Applied on dev | Applied on main |
|---|---|---|---|---|---|
| — | — | — | — | — | — |
