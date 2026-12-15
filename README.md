# NNO Watcher

An internal IT tool, written in C for Windows, for finding **which devices and apps use heavy bandwidth** on the company network, and which sites they use it on. It has two parts:

- **Host** (`nno-watcher.exe`) runs on the IT laptop. It discovers every device on the network, receives reports from agents, keeps a per-device history, and serves the dashboard at `http://127.0.0.1:8765`.
- **Agent** (`nno-agent.exe`) is installed on each company laptop as a Windows service. Every 10 seconds it reports how much data each **app** and each **site** used.

```
Company laptop                                   IT laptop (host)
┌───────────────────────────┐   every 10 s      ┌───────────────────────────┐
│ NNO Watcher Agent         │ ───────────────►  │ nno-watcher.exe            │
│ (Windows service, autorun)│  TCP 8766 + key   │ dashboard 127.0.0.1:8765   │
│ app → MB, site → MB       │                   │ history\YYYY-MM\<MAC>.csv  │
└───────────────────────────┘                   └───────────────────────────┘
```

> **Internal use, company-owned devices only.** Under the Data Privacy Act (RA 10173), tell employees about the monitoring, for example in the IT / acceptable-use policy. The agent is deliberately visible: a normal service named *NNO Watcher Agent* whose description says what it does. It records app names, site names and byte counts only. It never records page contents, keystrokes or screenshots.

For day-to-day on/off steps, see **[MANUAL.md](MANUAL.md)**.

## What it can and cannot see

| Feature | Company laptops with the agent | Other devices (phones, guests, printers) |
|---|---|---|
| In the device list (IP, MAC, name) | ✅ plus the signed-in **user** | ✅ ARP sweep of the subnet (up to /19) every 5 min |
| Data used (MB), live speed | ✅ exact, from the laptop itself | Only this PC and devices on this PC's Mobile Hotspot |
| Data per **app** (chrome.exe, Teams.exe…) | ✅ | ❌ |
| Sites | ✅ with MB per site | Only in [DNS mode](#dns-mode-sites-for-devices-without-the-agent) (names, no MB) |
| History + CSV download | ✅ | ✅ (sites seen) |

HTTPS hides the page, so you see the **site** (`youtube.com`), not the full URL. A site is matched to the laptop's own DNS lookups. Traffic to an address that was never looked up (some apps, VPNs, browsers using **Secure DNS**) shows as a bare IP address.

## Stack

| Layer | Choice | Version |
|---|---|---|
| Language | C (C11, MSVC) | MSVC 14.44 (Visual Studio 2022) |
| Host capture | Npcap, loaded at runtime (no SDK) | any current Npcap |
| Agent data | Windows event tracing (ETW): `Microsoft-Windows-Kernel-Network`, `Microsoft-Windows-DNS-Client` | Windows 10/11, nothing to install |
| Windows APIs | Winsock 2, IP Helper, Service Control Manager, WTS | Windows 10/11 |
| UI | One HTML page served by the host | — |
| Storage | CSV files (history), no database | — |

Why the agent doesn't use Npcap: the free Npcap license allows only **5 installs**. ETW is built into Windows.

## Prerequisites (build PC only)

1. **Visual Studio 2022** with the **Desktop development with C++** workload.
   Check: `C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat` exists.
2. **Npcap** from https://npcap.com, on the **host** only. It's optional: without it the host still lists devices and receives agent reports.

Company laptops need nothing installed except `nno-agent.exe`.

## Installation

```powershell
git clone <your-repo-url> NNO-Watcher
cd NNO-Watcher
.\build.bat
```

Success looks like:

```
selftest OK
agent selftest OK
Built bin\nno-watcher.exe (host) and bin\nno-agent.exe (for company laptops)
```

`build.bat <folder>` builds into another folder. Use this while `bin\nno-watcher.exe` is running, because Windows locks a running exe.

## Configuration

No `.env` and no config file.

**Host flags** (`nno-watcher.exe`)

| Flag | Purpose | Default |
|---|---|---|
| `--port N` | Dashboard port on 127.0.0.1 | `8765` |
| `--agent-key KEY` | Turn on agent reports; agents must send this key | off |
| `--agent-port N` | Port agents report to, on this PC's LAN address | `8766` |
| `--new-key` | Print a random 64-character key and exit | — |
| `--dns` | DNS mode: answer DNS on this PC's LAN address, port 53 | off |
| `--upstream IP` | Public resolver DNS mode forwards to (LAN addresses refused: loop risk) | `1.1.1.1` |
| `--selftest` | Run the checks and exit | — |

**Agent commands** (`nno-agent.exe`, as Administrator)

| Command | Purpose |
|---|---|
| `install --host IP --key KEY [--port 8766]` | Copy to `C:\Program Files\NNO Watcher Agent\`, save settings, install and start the service (auto-start, restarts if it crashes). Re-run to change settings or upgrade |
| `uninstall` | Stop and remove the service, its settings and its files |
| `status` | Installed? Running? Which host? |
| `console [--host IP --key KEY]` | Run in the window, for testing |
| `--selftest` | Check the event parsers |

When the host can't be reached (host off, or the laptop is outside the office), the agent keeps about an hour of reports (900 KB) and sends them when the host is back. Anything older is dropped.

Agent settings live in `HKLM\SOFTWARE\NNO Watcher Agent` (Host, Port, Key), readable only by Administrators and SYSTEM. Log: `C:\ProgramData\NNO Watcher Agent\agent.log` (reset at 1 MB).

**Keep the key secret.** Anyone with it could send fake reports. Make one with `.\bin\nno-watcher.exe --new-key` and store it with your IT passwords, not in this repo.

## Running the system

See [MANUAL.md](MANUAL.md) for step-by-step on/off. In short, as Administrator:

```powershell
.\bin\nno-watcher.exe --agent-key YOUR_KEY            # host with agents
.\bin\nno-watcher.exe --agent-key YOUR_KEY --dns      # + DNS mode
```

Open **http://127.0.0.1:8765**. The dashboard only answers on `127.0.0.1`; other machines cannot open it. Agents reach the host on `<host LAN IP>:8766`.

### One-time host setup

1. **Fixed IP for the host.** Router → DHCP → *Address Reservation* for the IT laptop's MAC. Agents (and DNS mode) point at this IP; **if it changes, every agent loses the host.** This happened during testing: the IP moved from .201 to .77 overnight.
2. **Network profile: Private.** Settings → Network & internet → Wi-Fi → (network) → Network profile type → **Private**. On *Public*, Windows blocks agents.
3. **Firewall rule for agents** (PowerShell as Administrator, in the project folder):
   ```powershell
   netsh advfirewall firewall add rule name="NNO Watcher agents" dir=in action=allow protocol=TCP localport=8766 program="$PWD\bin\nno-watcher.exe" profile=private,domain
   ```

### Rolling the agent out to company laptops

On each laptop, as Administrator, with `nno-agent.exe` copied from a USB drive or share:

```powershell
.\nno-agent.exe install --host 192.168.0.77 --key YOUR_KEY
```

Success: `NNO Watcher Agent installed and running. Reports to 192.168.0.77:8766.` Within 10 seconds the laptop shows in the dashboard as **Company laptop**, with its user.

For many laptops, run the same command from a GPO startup script, Intune, or PsExec. It's safe to run again, because it upgrades in place.

**So agents can name every site:** browsers using *Secure DNS* skip the Windows DNS client, and their sites show as IP addresses. Turn it off by policy on company laptops: Chrome `DnsOverHttpsMode=off`, Edge `DnsOverHttpsMode=off` (Group Policy or registry under `HKLM\SOFTWARE\Policies\Google\Chrome` / `...\Microsoft\Edge`).

## History & CSV

- **What's saved:** per device, per site, per hour: download bytes, upload bytes, hits.
- **When it's saved:** every 10 minutes, at each hour, and when the host closes (Ctrl+C or the window's X). A crash or power cut loses at most 10 minutes.
- **Where:** `bin\history\YYYY-MM\<device>.csv`. The device is its MAC (`dc-97-ba-c5-d9-65`), or its IP if the MAC is unknown, so history survives DHCP address changes.
- **Dashboard:** click a device, then under **Sites** choose *History: last 24 hours / 7 days / 30 days*. **Download CSV** exports that device; the header's **Download CSV** exports all devices.
- **CSV columns:** `hour, device_id, ip, device, user, site, seen_via, download_bytes, upload_bytes, hits`. The same site can appear twice in one hour (from the 10-minute saves); add them up.
- **Disk:** roughly 100 bytes per site per device per hour. **No automatic cleanup.** Delete old `history\YYYY-MM` folders when you no longer need them.
- **Backup:** copy the `bin\history` folder.

## DNS mode: sites for devices without the agent

For phones and guest devices. The **router** tells every device to ask the host for names; the host logs each lookup and forwards it to `1.1.1.1`. Nothing is installed on the devices. It shows **sites only, not MB**.

```
Phone ── "where is youtube.com?" ──► Host (logs it) ──► 1.1.1.1
Phone ◄─────────── answer ───────── Host ◄──────────── 1.1.1.1
Phone ─────────── video traffic ──► Router ──► Internet   (unchanged)
```

1. Do the *one-time host setup* above (fixed IP, Private profile).
2. Firewall rule for DNS (as Administrator, project folder):
   ```powershell
   netsh advfirewall firewall add rule name="NNO Watcher DNS" dir=in action=allow protocol=UDP localport=53 program="$PWD\bin\nno-watcher.exe" profile=private,domain
   ```
3. Start with `--dns`, then test from the host: `Resolve-DnsName google.com -Server <host IP> -DnsOnly`. The console shows `DNS mode: answering on <host IP>:53, forwarding to 1.1.1.1`.
4. Router → **LAN / DHCP server** DNS (not WAN): Primary `<host IP>`, Secondary `1.1.1.1` (keeps internet working when the host is off).
5. Devices pick it up when they reconnect to Wi-Fi.

Limits: Android *Private DNS*, browser *Secure DNS* and VPNs skip it. UDP only, so the rare oversized answer that retries over TCP fails.

## Database & migrations

There is no database. History is plain CSV (see *History & CSV*). If the CSV columns ever change, add new columns **at the end** so old files still read, and log it below.

## How to modify common things

**Change what counts as a phone/tablet/PC:** keyword lists in `guess_type()` in `src/nno-watcher.c`, then `.\build.bat`.

**Change how often agents report:** `REPORT_SECS` in `src/nno-agent.c`, rebuild, and re-run `install` on the laptops.

**Add a field the agent reports**
1. Add a line to the report in `agent_run()` / `take_period()` (`src/nno-agent.c`), such as `os <text>`.
2. Read it in `apply_report()` (`src/nno-watcher.c`). Unknown lines are ignored, so old hosts and new agents still work together.
3. Output it in `json_devices()` and show it in `web/index.html`.

**Change the dashboard:** edit `web/index.html`, then copy it to `bin\` and refresh the browser. No restart needed.

**Change a parser:** edit it, add a case to that program's `selftest()`. `build.bat` fails if any self-test fails.

## Project structure

```
NNO-Watcher/
├── src/nno-watcher.c   host: discovery, capture, DNS mode, agent listener, history, web server
├── src/nno-agent.c     agent: Windows service, ETW counters, reports to the host
├── web/index.html      dashboard page (copied to bin/ by build.bat)
├── build.bat           builds both exes and runs both self-tests
├── MANUAL.md           turning the system on and off
└── bin/                build output + history\ (gitignored)
```

## Troubleshooting

| You see | Cause | Fix |
|---|---|---|
| `'...vcvarsall.bat' is not recognized` | C++ workload not installed | Visual Studio Installer → Modify → *Desktop development with C++* |
| `LNK1104: cannot open file 'bin\nno-watcher.exe'` | The host is running | Stop it, or `.\build.bat C:\temp\nw` |
| `cannot listen on 127.0.0.1:8765` | Another program owns the port | `--port 8767` |
| `Agents: cannot listen on …:8766` | Port in use | `--agent-port 8768`, and install agents with `--port 8768` |
| Laptop never appears as *Company laptop* | Wrong host IP, firewall, or *Public* profile on the host | `nno-agent status` on the laptop; check its log; on the host do *one-time host setup* |
| Agent log: `host rejected the key` | Key differs from the host's `--agent-key` | Re-run `install` with the right key |
| Agent log: `report … not delivered` | Host off, or its IP changed | Start the host; reserve its IP; re-run `install --host <new IP>` |
| Agent log: `cannot start event tracing (error 5)` | Ran `console` without Administrator | Run as Administrator (the installed service already is) |
| Sites show as IP addresses | App or browser bypasses Windows DNS (Secure DNS, VPN) | Turn off Secure DNS by policy (see rollout section) |
| History CSV is empty | Nothing saved yet in that period | History starts when the host first runs; saves happen every 10 min |
| `Npcap not found: device list only` | Npcap missing on the host | Optional; install from https://npcap.com for this PC's own traffic |
| `index.html is missing next to nno-watcher.exe` | Exe run from another folder | Re-run `build.bat`, or copy `web\index.html` into `bin\` |
| `DNS mode: cannot use <IP>:53` | Another program owns that address and port | Run as Administrator; check `Get-NetUDPEndpoint -LocalPort 53` |
| A device on another subnet shows the router's MAC | Its packets reach this PC through the router | Expected; MAC is only reliable on your own subnet |

## Changelog

### 2026-12-15
- **Agent** (`nno-agent.exe`): Windows service for company laptops. Reports data per app and per site (with MB) plus computer name, signed-in user and MAC every 10 s. Uses built-in ETW, no Npcap. **Requires host firewall rule TCP 8766 and a fixed host IP**, see *One-time host setup*.
- Host: `--agent-key`, `--agent-port`, `--new-key`. Devices with an agent show as **Company laptop** with a **User** column (searchable).
- **History**: hourly per-device, per-site totals saved to `bin\history\YYYY-MM\<device>.csv`, every 10 min and on exit. Dashboard: History 24 h / 7 d / 30 d per device, **Download CSV** per device and for all devices. CSV fields are guarded against spreadsheet formula injection.
- Device window: **Apps** table, and a **Data** column for sites.
- `build.bat` builds both exes, runs both self-tests, and accepts an output folder.

### 2026-12-11
- **DNS mode** (`--dns`, `--upstream`). **Requires router + firewall setup.**
- Device scan covers the real subnet (up to /19) every 5 min; device limit 1,024.
- Dashboard redesign: summary tiles, live speed chart, top-devices chart, search by name/IP/MAC.
- Dashboard port 8765 (8080 clashes with EDB Postgres's Apache); a busy port now stops with an error.
- Fixed "Lost connection" with no devices (row re-sort bug in Chrome).
- Initial version: ARP discovery, live usage, sites from DNS/TLS SNI/HTTP, localhost dashboard.

## Migration log

No database. History CSV format changes are logged here.

| # | Date | File | What it changed | Applied on dev | Applied on main |
|---|---|---|---|---|---|
| 001 | 2026-12-15 | `history\*\*.csv` | New: `hour,device_id,ip,device,user,site,seen_via,download_bytes,upload_bytes,hits` | ✅ | ⬜ |
