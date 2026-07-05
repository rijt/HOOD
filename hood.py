#!/usr/bin/env python3
"""Hunt Open Odoo Databases [H.O.O.D] v0.4
  Copyright (C) 2026  Jan van de Rijt

  This program is free software: you can redistribute it and/or modify
  it under the terms of the GNU General Public License as published by
  the Free Software Foundation, either version 3 of the License, or
  (at your option) any later version.

  This program is distributed in the hope that it will be useful,
  but WITHOUT ANY WARRANTY; without even the implied warranty of
  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
  GNU General Public License for more details.

  You should have received a copy of the GNU General Public License
  along with this program. If not, see <https://www.gnu.org/licenses/>.
"""

from __future__ import annotations

import subprocess
import sys
import re
import os
import time
import threading
import shutil
from pathlib import Path
from datetime import datetime

# ─────────────────────────────────────────────────────────
# Embedded NSE script — http-odoo-open.nse
# Written by Jan van de Rijt
# ─────────────────────────────────────────────────────────
NMAP_SCRIPT_CONTENT = r'''local http = require "http"
local nmap = require "nmap"
local shortport = require "shortport"
local stdnse = require "stdnse"
local string = require "string"

description = [[
Shows open database of odoo instance.

The script will follow up to 5 HTTP redirects, using the default rules in the
http library.
]]

---
--@output
-- Nmap scan report for scanme.nmap.org (74.207.244.221)
-- PORT   STATE SERVICE
-- 80/tcp open  http
-- |_http-title: Go ahead and ScanMe!
--
-- @xmloutput
-- <elem key="title">Go ahead and ScanMe!</elem>
-- @xmloutput
-- <elem key="title">Wikipedia, the free encyclopedia</elem>
-- <elem key="redirect_url">http://en.wikipedia.org/wiki/Main_Page</elem>

author = "Jan van de Rijt"

license = "Same as Nmap--See https://nmap.org/book/man-legal.html"

categories = {"default", "discovery", "safe"}


portrule = shortport.portnumber({80,443,8069,8080})

action = function(host, port)
  local resp, redirect_url, title

  resp = http.get( host, port, '/web/database/manager' )

  -- check for a redirect
  if resp.location then
    redirect_url = resp.location[#resp.location]
    if resp.status and tostring( resp.status ):match( "30%d" ) then
      return {redirect_url = redirect_url}, ("Did not follow redirect to %s"):format( redirect_url )
    end
  end

  if ( not(resp.body) ) then
    return
  end

  -- try and match title tags
  title = string.match(resp.body, "Warning, your Odoo database manager is not protected")

  local display_title = title

  if display_title and display_title ~= "" then
    display_title = string.gsub(display_title , "[\n\r\t]", "")
    if #display_title > 65 then
      display_title = string.sub(display_title, 1, 62) .. "..."
    end
  else
    display_title = "No open Odoo database found."
    if ( resp.header and resp.header["content-type"] ) then
      display_title = display_title .. (" (%s)."):format( resp.header["content-type"] )
    else
      display_title = display_title .. "."
    end
  end

  local output_tab = stdnse.output_table()
  output_tab.title = title
  output_tab.redirect_url = redirect_url

  local output_str = display_title
  if redirect_url then
    output_str = output_str .. "\n" .. ("Requested resource was %s"):format( redirect_url )
  end

  return output_tab, output_str
end
'''

DEFAULT_PORTS = "80,443,8069,8080"
NMAP_SCRIPT_FILENAME = "http-odoo-open.nse"
NMAP_SCRIPT_DIR = Path("/usr/share/nmap/scripts")

LOG_FILE = "odoo-zone.log"
OPEN_SERVICES_LOG = "odoo_open_services.log"
OPEN_DATABASE_LOG = "odoo_open_database.log"
LATEST_IPS_FILE = "latest_ips_scanned"


# ─── Pre-flight ─────────────────────────────────────────

def check_root() -> None:
    """Verify root; if not root, re-launch via sudo."""
    if os.geteuid() == 0:
        return

    try:
        sudo_path = shutil.which("sudo")
        if not sudo_path:
            print("[!] Error: 'sudo' not found. Run with root privileges.")
            sys.exit(1)

        print("[*] Not running as root — re-launching with sudo…")
        script_path = os.path.realpath(__file__)
        result = subprocess.run(
            [sudo_path, sys.executable, script_path] + sys.argv[1:],
            capture_output=False,
        )
        sys.exit(result.returncode)
    except KeyboardInterrupt:
        print("\n[!] Cancelled.")
        sys.exit(130)


def deploy_nmap_script() -> None:
    """Write the embedded NSE script to /usr/share/nmap/scripts/ if missing."""
    target = NMAP_SCRIPT_DIR / NMAP_SCRIPT_FILENAME

    if target.exists():
        print(f"[+] NSE script already present at {target}")
        return

    try:
        NMAP_SCRIPT_DIR.mkdir(parents=True, exist_ok=True)
        target.write_text(NMAP_SCRIPT_CONTENT)
        print(f"[+] Deployed {NMAP_SCRIPT_FILENAME} to {NMAP_SCRIPT_DIR}")
    except PermissionError:
        print(f"[!] Permission denied writing {target}. Run as root.")
        sys.exit(1)
    except OSError as exc:
        print(f"[!] Error deploying script: {exc}")
        sys.exit(1)


# ─── Zone file loader ────────────────────────────────────

def validate_zone_file(zone_path: str) -> list[str]:
    """Read the aggregated zone file and return list of IP addresses."""
    path = Path(zone_path)
    if not path.exists():
        print(f"[!] Zone file not found: {zone_path}")
        sys.exit(1)

    ips: list[str] = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if re.match(
                r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?:/\d{1,2})?|[A-Za-z0-9.-])",
                line,
            ):
                ips.append(line)
    if not ips:
        print(f"[!] No valid IPs found in {zone_path}")
        sys.exit(1)

    print(f"[+] Loaded {len(ips)} target(s) from {zone_path}")
    return ips


# ─── Nmap launcher ──────────────────────────────────────

def _stream_nmap_output(proc: subprocess.Popen[str], log_file: str):
    """Thread target: stream nmap output to stdout + log file."""
    with open(log_file, "w") as log_fh:
        for line in proc.stdout:
            print(line, end="")
            log_fh.write(line)
            log_fh.flush()


def run_nmap(
    zone_path: str,
    ports: str = DEFAULT_PORTS,
    log_file: str = LOG_FILE,
) -> subprocess.Popen[str]:
    """Start nmap scan as a background subprocess."""
    validate_zone_file(zone_path)

    cmd = [
        "nmap",
        "-sS",
        "-iL", zone_path,
        "-oN", log_file,
        "--script", NMAP_SCRIPT_FILENAME,
        "-p", ports,
        "-vvvv",
    ]

    print(f"[*] Running: {' '.join(cmd)}")
    print(f"[*] Scan started at {time.strftime('%Y-%m-%d %H:%M:%S')}")
    print("[*] Dashboard runs live; Ctrl+C stops the scan.\n")

    proc = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
    )

    threading.Thread(
        target=_stream_nmap_output, args=(proc, log_file), daemon=True
    ).start()

    return proc


# ─── Log parser ──────────────────────────────────────────

def parse_log_ips(
    log_path: str, pattern: str = "open"
) -> tuple[list[str], list[str]]:
    """
    Parse an nmap log file and return:
      (open_services, open_dbs)
    """
    if not os.path.exists(log_path):
        return [], []

    with open(log_path) as f:
        lines = f.readlines()

    open_services: list[str] = []
    open_dbs: list[str] = []

    for idx, line in enumerate(lines):
        if pattern in line and f"8069/tcp {pattern}   unknown    syn-ack" in line:
            for j in range(idx + 1, min(idx + 10, len(lines))):
                m = re.search(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b", lines[j])
                if m:
                    open_services.append(m.group(1))
        if "Warning" in line:
            for j in range(max(0, idx - 10), idx + 1):
                m = re.search(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b", lines[j])
                if m:
                    open_dbs.append(m.group(1))

    return list(dict.fromkeys(open_services)), list(dict.fromkeys(open_dbs))


# ─── Log updates ─────────────────────────────────────────

def update_log_files(service_ips: list[str], db_ips: list[str]) -> None:
    """Append extracted IPs to their respective log files."""
    if service_ips:
        with open(OPEN_SERVICES_LOG, "a") as f:
            f.write("\n" + "\n".join(service_ips) + "\n")

    if db_ips:
        with open(OPEN_DATABASE_LOG, "a") as f:
            f.write("\n" + "\n".join(db_ips) + "\n")

    with open(LATEST_IPS_FILE, "w") as f:
        f.write("\n".join(db_ips) + "\n" if db_ips else "")

    with open(LOG_FILE, "w"):
        pass  # truncate scan log

    print(f"[+] Updated logs: {OPEN_SERVICES_LOG}, {OPEN_DATABASE_LOG}, {LATEST_IPS_FILE}")


# ─── Dashboard UI ────────────────────────────────────────

CYAN = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
MAGENTA = "\033[95m"
BOLD = "\033[1m"
DIM = "\033[2m"
RESET = "\033[0m"
GREY = "\033[90m"


def spinner_char(tick: int) -> str:
    return "◜◞◝◗◐◓"[tick % 6]


def coloured_box(title: str, items: list[str], fg: str) -> str:
    """Build a coloured ASCII-box for a non-empty list of items."""
    border = fg + "┌" + "─" * 62 + "┐" + RESET
    inner_title = fg + BOLD + f" ╷ {title} " + RESET
    divider = fg + "├" + "─" * 62 + "┤" + RESET
    bottom = fg + "└" + "─" * 62 + "┘" + RESET

    lines = [border, inner_title, divider]
    for item in items:
        if len(item) > 58:
            item = item[:55] + "..."
        lines.append(f"│  {fg}{item}{RESET}")
    lines.append(border)
    return "\n".join(lines)


def dashboard(log_path: str, refresh: float = 3.0) -> None:
    """Live dashboard that parses the nmap log every *refresh* seconds."""
    tick = 0
    try:
        while True:
            os.system("clear")
            services, dbs = parse_log_ips(log_path)
            tick += 1
            now = time.strftime("%Y-%m-%d %H:%M:%S")

            count_s = BOLD + str(len(services)) + RESET
            count_d = BOLD + str(len(dbs)) + RESET

            # Header banner
            print(f"\n{CYAN}{BOLD}    ╔══════════════════════════════════════════════════════════╗{RESET}")
            print(f"{CYAN}{BOLD}    ║          [Hunt Open Odoo Databases - H.O.O.D]            ║{RESET}")
            print(f"{CYAN}{BOLD}    ║                 v0.4 by Jan van de Rijt                  ║{RESET}")
            print(f"{CYAN}{BOLD}    ║  Live Dashboard     {GREEN}● Running{RESET} {GREY}{now}{RESET}        {CYAN}{BOLD}║{RESET}")
            print(f"{CYAN}{BOLD}    ║  Targets            {DIM}from zone file{RESET}                       {CYAN}{BOLD}║{RESET}")
            print(f"{CYAN}{BOLD}    ║  Refresh rate       {DIM}{int(refresh)}s{RESET}                                   {CYAN}{BOLD}║{RESET}")
            print(f"{CYAN}{BOLD}    ╚══════════════════════════════════════════════════════════╝")

            # Live activity indicator
            print(f"\n  {GREY}    {spinner_char(tick)}{RESET}{GREY} Scanning… probing hosts on ports {DEFAULT_PORTS}{GREY}{RESET}")
            print(f"{GREY}    {'─' * 54}{RESET}")

            # Services panel
            if services:
                print(coloured_box(f"  {GREEN}● Open Odoo Services  ({count_s} found){RESET}", services, GREEN))
                print()
            else:
                print(f"  {DIM}    ╷ Open Odoo Services ({count_s} found){RESET}")
                print(f"  {GREEN}    ┌{'─' * 58}┐{RESET}")
                print(f"  {DIM}    │  No Odoo services detected yet…                          │{RESET}")
                print(f"  {GREEN}    └{'─' * 58}┘{RESET}\n")

            # Database panel
            if dbs:
                print(coloured_box(f"  {YELLOW}● Open Odoo Databases  ({count_d} found){RESET}", dbs, YELLOW))
                print()
            else:
                print(f"  {DIM}    ╷ Open Odoo Databases ({count_d} found){RESET}")
                print(f"  {YELLOW}    ┌{'─' * 58}┐{RESET}")
                print(f"  {DIM}    │  No databases detected yet…                              │{RESET}")
                print(f"  {YELLOW}    └{'─' * 58}┘{RESET}\n")

            # Summary bar
            print(f"  {GREY}    {'─' * 54}{RESET}")
            print(f"  {GREY}    {spinner_char(tick)}{RESET}{GREY} Live scan in progress  •  Ctrl+C to stop{RESET}")
            print(f"  {GREY}    Log files: {LOG_FILE}  {OPEN_SERVICES_LOG}  {OPEN_DATABASE_LOG}{RESET}")
            print(f"  {GREY}    Refresh in {int(refresh)}s{RESET}")
            print(f"{CYAN}{BOLD}    ═════════════════════════════════════════════════════════{RESET}\n")

            time.sleep(refresh)

    except KeyboardInterrupt:
        print(f"\n  {RED}{BOLD}  [!] Dashboard stopped.{RESET}\n")


# ─── Main ────────────────────────────────────────────────

def main() -> None:
    zone_file = sys.argv[1] if len(sys.argv) > 1 else "nl-aggregated.zone"
    log_path = LOG_FILE
    proc: subprocess.Popen[str] | None = None

    # Banner
    print()
    print(f"  {CYAN}{BOLD}  ╔══════════════════════════════════════════════════════════════╗{RESET}")
    print(f"  {CYAN}{BOLD}  ║  Hunt Open Odoo Databases [H.O.O.D] v0.4 by Jan van de Rijt  ║{RESET}")
    print(f"  {CYAN}{BOLD}  ╚══════════════════════════════════════════════════════════════╝{RESET}")
    print()

    check_root()
    deploy_nmap_script()

    try:
        proc = run_nmap(zone_file, log_file=log_path)
        dashboard(log_path)

    except KeyboardInterrupt:
        pass
    finally:
        if proc and proc.poll() is None:
            print("\n[*] Stopping scan…")
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

        services, dbs = parse_log_ips(log_path)
        update_log_files(services, dbs)

        total = len(dbs)
        print(f"\n  {BOLD}{GREEN}  [+] Scan complete — {total} unique DB IP(s) found{RESET}")
        if dbs:
            for ip in dbs:
                print(f"       {BOLD}{YELLOW}  {ip}{RESET}")
        print(f"  {GREY}  Results saved to {LOG_FILE}{RESET}\n")


if __name__ == "__main__":
    main()
