# AGENTS.md — H.O.O.D

Single-file Python CLI: `hood.py` (Hunt Open Odoo Databases v0.4).

## Run
```bash
python3 hood.py [zone_file]
```
Zone file defaults to `nl-aggregated.zone`. Requires **root** (auto-escalates via sudo). Depends on **nmap** installed on the host. No other dependencies — stdlib only.

## Execution flow
1. `check_root()` — re-launches self via sudo if not root
2. `deploy_nmap_script()` — writes embedded NSE script to `/usr/share/nmap/scripts/`
3. `run_nmap()` — launches nmap scan as background subprocess, streams output to `odoo-zone.log`
4. `dashboard()` — live TUI polling the log every 3s, Ctrl+C stops
5. Post-scan: `parse_log_ips()` + `update_log_files()` — extracts results to log files

## Output files (written to CWD)
- `odoo-zone.log` — latest nmap scan output (truncated each run)
- `odoo_open_services.log` — appended list of IPs with open Odoo services
- `odoo_open_database.log` — appended list of IPs with open databases
- `latest_ips_scanned` — last run's DB IPs

## Key constants
- Default ports: `80,443,8069,8080`
- NSE script filename: `http-odoo-open.nse` (embeds a custom Nmap script)
- Zone file: plain text, one IP/CIDR/hostname per line, `#` comments ignored

## Gotchas
- NSE script is embedded as a raw string at the top of `hood.py` and deployed at runtime — edits to it require modifying `NMAP_SCRIPT_CONTENT`
- `parse_log_ips()` uses heuristics: scans ±10 lines around pattern matches (`8069/tcp open` and `Warning`)
- `update_log_files()` truncates the scan log (`odoo-nl-zone.log`) but appends to results files — results persist across runs
- Dashboard uses ANSI escape codes and `os.system("clear")` — requires a terminal
