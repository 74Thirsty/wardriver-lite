# Wi-Fi Hunter

Standalone Parrot/Linux wireless connection and information TUI written in Python.

## What it is

- `wifi_hunter.py` is the main entry point. A curses-based TUI plus a tkinter desktop widget mode (`--widget`).
- `wifi_hunter..py` is a duplicate of `wifi_hunter.py` (note the double dot).
- `wifi_hunter.json` stores app config, preferences, machine/tool discovery, known networks, and history. It is created/updated by the script.
- Uses NetworkManager (`nmcli`) for scanning/connection and `iw`/`ip` for live details. Other wireless/security tools are detected and recorded but never run automatically. Active auditing/injection/deauthentication is deliberately not part of this utility.

## Commands

- Run TUI: `python3 wifi_hunter.py`
- Run desktop widget: `python3 wifi_hunter.py --widget`
- Requires `nmcli` (NetworkManager) on PATH; exits with error otherwise. Widget mode requires tkinter (`python3-tk`).
- No build, test, lint, or install steps: single-file script, standard library only.

## Architecture

- Single module with functions: `discover`, `load_config`/`atomic_save`, `scan_networks`, `live_details`, `connect_network`, `tui`, `widget`, `main`.
- Config lives next to the script (`APP_DIR / "wifi_hunter.json"`) and is saved atomically (temp file + fsync + replace).
- Config loading merges defaults into existing files and preserves user settings/history. Damaged config is preserved under a timestamped recovery copy rather than overwritten.
- Tool inventory is grouped: `network`, `wireless_audit`, `mapping_and_analysis`, `web_security`.

## Conventions and gotchas

- Passwords are requested via `getpass` and passed as argv to nmcli; they are never stored in config.
- Hidden networks are not supported by the quick-connect flow.
- TUI needs a terminal at least 76 columns x 22 rows.
- `discover()` runs `nmcli device status`; tool paths come from `shutil.which`.
- Do not run wireless audit tools automatically; they are inventory only.
- Duplicate file `wifi_hunter..py` should not be edited as the canonical source.