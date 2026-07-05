# H.O.O.D. — Hunt Open Odoo Databases

A single-file Python CLI that scans a zone of network targets for publicly exposed Odoo instances with unprotected database managers.

## What is HOOD?

HOOD (`hood.py`) is a lightweight security scanner that discovers Odoo installations on a given network zone. It launches an nmap scan enriched with a custom NSE (Nmap Scripting Engine) script that probes `/web/database/manager` on each host and detects whether the Odoo database manager is publicly accessible — identified by the unprotective message **"Warning, your Odoo database manager is not protected"**.

HOOD ships as a single `hood.py` file with an embedded NSE script, zero external Python dependencies, and a live dashboard.

## Who is HOOD for?

- **Security auditors** assessing external Odoo exposure across a network
- **Odoo administrators** who need to discover Odoo instances on their infrastructure
- **DevOps / SRE teams** monitoring Odoo service ports across many hosts
- **Pen-testers** looking for unprotected Odoo database managers in the wild

## Why use HOOD?

- **Single-file, no dependencies** — one `hood.py`, stdlib only, just install nmap
- **Custom NSE script** — detects unprotected Odoo DB managers, not just open ports
- **Live TUI dashboard** — watch the scan in real time as it happens
- **Persistent results** — results accumulate in log files across runs for tracking
- **Auto-escalates** — lifts itself to root with sudo when needed

## Quick Start

```
python3 hood.py                       # uses default zone file: nl-aggregated.zone
python3 hood.py my-targets.txt       # specify your own zone file
```

Requires **root** (auto-escalates via sudo) and **nmap** installed on the host.

### Zone file format

One IP address, CIDR range, or hostname per line. `#` lines are treated as comments:

```
# Odoo targets
192.168.1.0/24
odoo.example.com
10.0.0.1
```

### Default ports scanned

| Port | Purpose              |
|------|-----------------------|
| 80   | HTTP                 |
| 443  | HTTPS                |
| 8069 | Odoo default port    |
| 8080 | Odoo reverse proxy   |

## How to interpret the live dashboard

The dashboard refreshes every 3 seconds and displays two result panels:

### Open Odoo Services (green panel)

Shows IPs with port **8069/tcp open** in the nmap output — these hosts have the Odoo application port listening. The scanner looks for the specific string `8069/tcp open` with `syn-ack` state in the nmap results.

### Open Odoo Databases (yellow panel)

Shows IPs where the NSE script's response contained the string **"Warning, your Odoo database manager is not protected"** — these hosts have an unprotected database manager at `/web/database/manager`, meaning any user can create, drop, or backup databases.

### Activity indicators

- The **spinner character** (`◜◞◝◗◐◓`) spinning at the top indicates a live scan is in progress
- **Dim text panels** ("No Odoo services detected yet…") appear before the scanner finds matches on a host
- Once a match is found for any host in the zone, the panel fills with coloured boxes containing the detected IPs/URLs

### Summary bar

- Shows the log file names for post-scan inspection
- Displays the current refresh interval (default: 3s)
- **Ctrl+C** stops the dashboard (and terminates the running scan)

### Post-scan output

After Ctrl+C the scan stops, results are parsed from the log, and a summary prints:

```
[+] Scan complete — 3 unique DB IP(s) found
       192.168.1.50
       10.0.0.12
       172.16.0.8
Results saved to odoo-zone.log
```

## How to interpret the log files

All log files are written to the **current working directory**.

### `odoo-zone.log` (scan log)

Contains the raw nmap scan output (verbose level 4). This gets **truncated** at the start of each new scan run. After a scan completes this file contains the full scan results for one run.

Useful for manually inspecting scan output, verifying detections, or debugging why a host was or wasn't matched.

### `odoo_open_services.log`

**Appended** across runs. Contains one IP per line for every host found with port 8069/tcp open. This is an accumulation log — if you run HOOD multiple times, new discoveries are added.

### `odoo_open_database.log`

**Appended** across runs. Contains one IP per line for every host where the NSE script detected an unprotected Odoo database manager (the "Warning, your Odoo database manager is not protected" message). This is an accumulation log — results persist across runs, making it easy to track which hosts have had open DB managers historically.

### `latest_ips_scanned`

**Overwritten** each run. Contains the DB-finding IPs from the most recent scan run only. Useful for quickly checking what the latest discovery was without scrolling through the accumulated log.

### Detection method

HOOD's `parse_log_ips()` uses heuristics on the raw scan log:

- **Open services**: scans lines matching `8069/tcp open` with `syn-ack` state, then searches the next 10 lines for an IP address pattern
- **Open databases**: scans for lines containing `Warning`, then searches the preceding 10 lines for an IP address pattern

## File layout

```
hood.py             # single-file CLI with embedded NSE script
├── NMAP_SCRIPT_CONTENT  # embedded http-odoo-open.nse (custom Nmap script)
├── check_root()         # auto-escalates to root via sudo
├── deploy_nmap_script() # writes embedded NSE to /usr/share/nmap/scripts/
├── run_nmap()           # launches nmap as background subprocess
├── dashboard()          # live TUI polling the scan log
├── parse_log_ips()      # extracts IPs from scan log via heuristics
└── update_log_files()   # writes parsed results to persistent logs
```

## License

H.O.O.D. — Copyright © 2026 Jan van de Rijt

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

A copy of the GNU General Public License is included in this repository as gpl-3.0.txt. If not, see https://www.gnu.org/licenses/.

## Disclaimer

Disclaimer
THIS SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

## Version

H.O.O.D. v0.4 by Jan van de Rijt
