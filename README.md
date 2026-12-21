# Wardriver Lite v0.0.11  Copyright (c) c.e.hirschauer

<p align="center">
  <a href="https://postimg.cc/307NxHmk">
    <img src="https://i.postimg.cc/brStLyv9/elevated-3d-aerial-view-(3).jpg" alt="Wardriver Lite" width="100%">
  </a>
</p>

# WIRELESS DISCOVERY / SIGNAL INTELLIGENCE / NETWORK VISIBILITY

Lightweight Wi-Fi discovery, signal diagnostics, local tool inventory, and optional AI-assisted defensive guidance for Parrot OS and Linux.

## 🚀 Launch Wardriver Lite

**The graphical desktop application is the primary launch option.** From a terminal opened in the directory containing the project, run:

### 1. Graphical application (recommended)

```bash
python3 wardriver.py --widget
```

This opens the full **WARDRIVER LITE // FIELD CONSOLE** desktop window (Tkinter), with the live wireless-visibility interface. It is a desktop application—not just a small signal-meter overlay.

**Requirement:** Python 3 with Tkinter. If launch reports that Tkinter is missing on Parrot/Debian:

```bash
sudo apt update
sudo apt install python3-tk
```

Then run the graphical launch command again.

### 2. Terminal application (TUI)

```bash
python3 wardriver.py
```

This opens the keyboard-driven curses interface in the terminal. It requires NetworkManager's `nmcli`.

### 3. Quick launch reference

| Launch mode | Command | Interface |
|---|---|---|
| **Graphical (recommended)** | `python3 wardriver.py --widget` | Full Tkinter desktop field console |
| Terminal | `python3 wardriver.py` | curses-based terminal interface |

Run the command from the project directory. The graphical and terminal interfaces are two entry points into the same application; choose the graphical command when you want the desktop version.

## Install dependencies

On Parrot OS, Debian, or Ubuntu, install the core system dependencies with:

```bash
chmod +x install-dependencies.sh
./install-dependencies.sh
```

The installer reads the Debian package list in `requirements-system.txt` and
installs Python 3, Tkinter, NetworkManager, wireless-interface inspection,
IP-route, ping, tracepath, and traceroute dependencies. It does not change
network settings or issue explicit service-restart commands. Package installation
may start services as required by the operating system. NetworkManager must be
running for Wi-Fi discovery.

`requirements.txt` is the pip requirements file. Wardriver currently uses
only Python standard-library modules, so it intentionally contains no third-party
pip packages. Do not run `pip install -r requirements-system.txt`; that file
contains operating-system package names and is consumed by the installer.

Hashcat/HCXTools and other wireless-audit utilities are deliberately excluded:
they are inventory-only in Wardriver and are not required to run its supported
features.
## Install dependencies

On Parrot OS, Debian, or Ubuntu, install the application and defensive network-analysis dependencies:

```bash
chmod +x install-dependencies.sh
./install-dependencies.sh
```

The installer reads `requirements-system.txt`. It installs Python/Tkinter, NetworkManager, `iw`, `ethtool`, IP route tools, ping, traceroute, Nmap, tcpdump, TShark, and Wireshark.

`requirements.txt` is the pip requirements file. The Python application currently uses only the standard library, so no third-party pip packages are required. Do not pass `requirements-system.txt` to pip; it contains Debian package names.

### Burp Suite

Burp Suite is not a standard Debian/Parrot APT package. Download the official Linux installer from PortSwigger, run it, and select Community Edition during setup if you want the free edition:

https://portswigger.net/burp/downloads

The native installer includes its own Java runtime. Wardriver checks for the `burpsuite` / `burp` launcher in its local tool inventory; detection does not mean Burp has been installed or that Wardriver controls Burp.

### What the security tools do in Wardriver

- **Nmap:** installed for authorized network inventory and defensive mapping; currently detected in tool inventory, not automatically launched.
- **tcpdump / TShark / Wireshark:** installed for packet inspection workflows; Wardriver does not start captures automatically.
- **Burp Suite:** installed separately from PortSwigger; currently inventory-detected, not controlled by Wardriver.
- **Hashcat / HCXTools and active wireless-audit utilities:** remain outside the automatic installer and are not launched by Wardriver.

Use these tools only on systems and networks you own or are explicitly authorized to assess.


Adapter diagnostics show the active wireless driver's name and firmware version when `ethtool` and driver metadata are available. The interface's MAC address is not presented as a headline diagnostic; the TUI now shows the driver and firmware instead.
## Hashcat and HCXTools inventory

Wardriver Lite detects the presence and version banner of these local executables:

- Hashcat: `hashcat`
- HCXTools: `hcxdumptool`, `hcxpcapngtool`, `hcxhashtool`, and `hcxlabtool`

Press **I** in the TUI to display the inventory summary. Detection uses executable lookup and a bounded `--version` query only. The application does not parse capture files, launch packet capture, invoke Hashcat modes, or perform password recovery/cracking. A detected executable is not proof that its driver, hardware backend, or optional dependencies are functional.

## Optional AI network-health advisor

Press **A** in the TUI to ask the advisor a question. AI requests are disabled unless an API key is explicitly supplied in the process environment. No key is stored in `wifi_hunter.json`.

Example environment configuration (set these in the shell before launching Wardriver Lite):

```bash
export WARDRIVER_AI_API_KEY="your-provider-api-key"
export WARDRIVER_AI_MODEL="gpt-4.1-mini"
# Optional OpenAI-compatible HTTPS endpoint:
export WARDRIVER_AI_BASE_URL="https://api.openai.com/v1/chat/completions"
python3 wardriver.py
```

The advisor uses an OpenAI-compatible Chat Completions request. It sends the typed question and a minimized aggregate summary: network count, broad security-category counts, signal statistics, and whether selected link fields are available. It does not send SSIDs, BSSIDs, MAC/IP addresses, saved credentials, raw scan rows, or capture contents. The endpoint must use HTTPS. Provider availability, model access, billing, and compatibility depend on the operator's account and provider configuration.

The AI feature is advisory only. It is not an autonomous agent and cannot change network settings, run local tools, connect to access points, or initiate scans.

## Integrated desktop tools

The desktop widget exposes an **INTEGRATED TOOLS** workspace. It calls the
application's existing local diagnostic functions and reports their results:

| Tool / capability | Actual integration |
|---|---|
| NetworkManager / Wi-Fi adapter details | Operational local discovery and live adapter diagnostics |
| Ping | Operational bounded ping to the active network's default router/gateway (IPv4 preferred, IPv6 fallback) |
| Traceroute / tracepath | Operational bounded route diagnostic |
| DNS cache refresh | Operational local action; asks for confirmation first |
| Hashcat / HCXTools | Read-only executable/version inventory only |
| Other listed wireless/security utilities | Presence inventory only; never launched by Wardriver |
| AI network-health advisor | Operational, optional; requires an environment API key and sends only the documented minimized aggregate summary |
| Proxy Command | Local profile management and individual endpoint reachability checks; not an active tunnel |

Ping and traceroute target the router gateway for the machine's active default route—not a hard-coded public DNS server. A subnet is not a single pingable host; the gateway is the local next hop. IPv4 is preferred, with IPv6 fallback. Long-running diagnostics are dispatched away from the Tkinter event loop so the
window can remain responsive. DNS refresh requires an explicit confirmation.
The AI advisor requires a question from the operator; without a configured key,
no request is sent.

**Integration terminology:** “Operational” means Wardriver invokes the tool or
local function and handles its result. “Inventory only” means Wardriver checks
whether an executable exists (and, for Hashcat/HCXTools, reads a version banner).
Inventory-only entries are not usable actions and must not be represented as
integrated diagnostics.

Wireless auditing, packet capture, injection/deauthentication, password
recovery, and cracking workflows are not launched or exposed as actions by this
workspace. Use only networks and equipment you own or are authorized to
administer.

## Proxy Command workspace

Open the desktop widget and choose **PROXY COMMAND** to create named local
profiles containing ordered SOCKS4, SOCKS5, HTTP, and HTTPS proxy endpoints.
Endpoints can be enabled/disabled, reordered, removed, and tested individually.
The profile file is `proxy_profiles.json`; it stores endpoint metadata only and
does not store usernames, passwords, or other credentials.

**Important current scope:** endpoint tests currently verify TCP reachability
(and certificate-validated TLS for HTTPS endpoints). They do not yet perform
proxy-protocol authentication, verify end-to-end multi-hop tunneling, perform
DNS-leak measurements, or route application traffic. The displayed route is a
saved configuration preview, not an active route. No system-wide proxy settings
or application network settings are changed. Do not treat a reachable TCP port
as proof that a proxy is operational.

## Privacy and operational boundaries

- Network discovery uses the local NetworkManager installation.
- External wireless/security utilities are inventoried, not automatically launched.
- AI is opt-in and requires an environment-provided API key.
- Do not place API keys in source files, JSON configuration, issue reports, or screenshots.
- Use the application only on networks and equipment you own or are authorized to administer.

## Development and tests

The integrations module uses only the Python standard library. Run the unit tests with:

```bash
python3 -m unittest discover -s tests -v
```
