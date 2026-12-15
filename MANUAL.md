# NNO Watcher: Turning It On and Off

This guide is for the IT staff who run NNO Watcher day to day. It covers starting and stopping the **host** (the dashboard on the IT laptop), installing and removing the **agent** on company laptops, and turning **DNS mode** on and off.

For building the program and first-time setup, see [README.md](README.md).

## What this system does

NNO Watcher shows which company devices are using the most internet, which apps use it, and on which websites. The **host** runs on the IT laptop and shows a dashboard in the browser. The **agent** runs quietly on each company laptop and reports to the host every 10 seconds. Both keep a history you can download as a spreadsheet (CSV).

## Before you start

| Check | How to check |
|---|---|
| The IT laptop is on the office Wi-Fi | Wi-Fi icon shows the office network |
| The IT laptop always gets the same address | In PowerShell: `ipconfig`. The *IPv4 Address* must match the one the agents were installed with, for example `192.168.0.77`. If it changed, see "When something goes wrong" |
| You have the **agent key** | It's stored with the IT passwords. It's a 64-character code |
| The program is built | The folder `C:\Users\ROG STRIX\Documents\GitHub\NNO-Watcher\bin` contains `nno-watcher.exe`, `nno-agent.exe` and `index.html` |

## Turning the host ON

1. Click **Start**, type **PowerShell**, right-click **Windows PowerShell** and choose **Run as administrator**. Click **Yes** when Windows asks.
2. Type this and press **Enter**:
   ```powershell
   cd "C:\Users\ROG STRIX\Documents\GitHub\NNO-Watcher"
   ```
3. Type this, replacing `YOUR_KEY` with the agent key, and press **Enter**:
   ```powershell
   .\bin\nno-watcher.exe --agent-key YOUR_KEY
   ```
4. Wait until you see:
   ```
     Agents: listening on 192.168.0.77:8766
     History: C:\...\bin\history

   Open http://127.0.0.1:8765 in your browser. Ctrl+C to stop.
   ```
5. **Leave this window open.** It *is* the system: closing it turns NNO Watcher off. You can minimize it.
6. Open your browser and go to **http://127.0.0.1:8765**.
7. You should see the dashboard. Company laptops appear within 10 seconds with type **Company laptop**. Other devices appear over the next few minutes.

**If the window says `cannot listen on 127.0.0.1:8765`:** NNO Watcher is already running in another window. Use that window, or close it first.

**If the window says `Agents: cannot listen on …:8766`:** another copy is already running. Close the other window and try again.

## Turning the host OFF

1. Click inside the black PowerShell window.
2. Press **Ctrl+C**.
3. You'll see `History saved.` and the program stops.

Closing the window with the **X** also saves the history. Shutting down the laptop does too.

While the host is off, the agents keep their data and send it when the host comes back. They keep **about an hour** of a busy laptop's data. Breaks shorter than that lose nothing. For longer breaks, or a laptop used outside the office, only the most recent hour or so is kept.

## Viewing a laptop's history and downloading CSV

1. On the dashboard, click the laptop's name in the **Devices** table. You can type part of the name, user, IP or MAC in the search box to find it.
2. A window opens. **Apps using the network** lists the apps using the most data.
3. Under **Sites**, change **Show** to **History: last 24 hours**, **7 days** or **30 days**. Sites are listed with the most data first.
4. Click **Download CSV** to save that laptop's history. It opens in Excel.
5. To export **every** device, close the window, pick a period next to **History of all devices** at the top, and click **Download CSV**.

## Installing the agent on a company laptop (turning it ON)

Do this once per laptop. The agent then starts by itself every time the laptop turns on.

1. Copy `nno-agent.exe` from the `bin` folder to the laptop, for example onto its Desktop.
2. On that laptop, open **PowerShell as administrator** (step 1 of "Turning the host ON").
3. Go to the folder with the file, for example:
   ```powershell
   cd $env:USERPROFILE\Desktop
   ```
4. Type this, using the host's address and the agent key, and press **Enter**:
   ```powershell
   .\nno-agent.exe install --host 192.168.0.77 --key YOUR_KEY
   ```
5. You should see:
   ```
   NNO Watcher Agent installed and running. Reports to 192.168.0.77:8766. Starts automatically with Windows.
   ```
6. You can now delete the copy on the Desktop; the agent installed itself in `C:\Program Files\NNO Watcher Agent`.
7. On the dashboard, the laptop appears as **Company laptop** within 10 seconds.

**To check a laptop later:** open PowerShell on it and run `& "C:\Program Files\NNO Watcher Agent\nno-agent.exe" status`. It should say `Service: running`.

## Removing the agent from a laptop (turning it OFF)

1. On the laptop, open **PowerShell as administrator**.
2. Type this and press **Enter**:
   ```powershell
   & "C:\Program Files\NNO Watcher Agent\nno-agent.exe" uninstall
   ```
3. You should see `NNO Watcher Agent removed.` The laptop stops reporting. Its old history stays on the host.

**To pause it without removing it:** run `services.msc`, find **NNO Watcher Agent**, right-click and choose **Stop**. It starts again at the next restart. To keep it stopped, set **Startup type** to **Disabled**.

## DNS mode (sites for phones and other devices without the agent)

DNS mode changes the router, so it affects **everyone** on the Wi-Fi. Do the setup in the README's *DNS mode* section once first.

**Turn DNS mode ON**
1. Start the host with `--dns` added:
   ```powershell
   .\bin\nno-watcher.exe --agent-key YOUR_KEY --dns
   ```
2. Check for the line `DNS mode: answering on 192.168.0.77:53, forwarding to 1.1.1.1`.
3. In the **router's** admin page, under **LAN / DHCP server** settings, set **Primary DNS** to the host's address (for example `192.168.0.77`) and **Secondary DNS** to `1.1.1.1`. Save.
4. Devices pick it up the next time they reconnect to Wi-Fi.

**Turn DNS mode OFF.** Do it in this order:
1. **Router first:** in **LAN / DHCP server**, set the DNS back to what it was before (usually *Automatic*, or the router's own address `192.168.0.1`). Save.
2. Wait for devices to reconnect, or up to a day. Until then, they use the secondary `1.1.1.1` when the host doesn't answer, so the internet keeps working.
3. Restart the host **without** `--dns`.

**Warning:** don't turn the host off for long while the router still points at it. Every device will be a little slower to open websites until it falls back to `1.1.1.1`.

## When something goes wrong

| What you see | What it means | What to do |
|---|---|---|
| Browser: *This site can't be reached* at 127.0.0.1:8765 | The host isn't running | Do "Turning the host ON" |
| Red text on the dashboard: *Lost connection to NNO Watcher* | The host window was closed | Do "Turning the host ON", then refresh the page |
| A company laptop is missing from the dashboard | Its agent can't reach the host | On that laptop run `nno-agent.exe status`, then open `C:\ProgramData\NNO Watcher Agent\agent.log` |
| Agent log says `host rejected the key` | The laptop has the wrong key | Re-run the install command with the correct key |
| Agent log says `report … not delivered` | The host is off, or its address changed | Start the host. If `ipconfig` shows a new address, reserve it in the router and re-run the install on each laptop with `--host <new address>` |
| The host's address changed | The router gave it a new one | Reserve the address in the router (README, *One-time host setup*). Until then, agents can't report |
| Sites show as numbers (like `142.250.1.1`) | That app or browser hides its DNS lookups | Normal for some apps. For browsers, turn off *Secure DNS* by policy (README) |
| The History CSV is empty | Nothing was saved for that period yet | History starts the first time the host runs and saves every 10 minutes |

## Who to contact

The NNO Watcher maintainer in IT. When reporting a problem, include:
1. What you were doing (for example, "installing the agent on the Marketing laptop")
2. What you expected to happen
3. What happened instead
4. The exact error text, and the last 20 lines of `agent.log` or the host window
