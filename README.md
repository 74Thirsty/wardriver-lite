# Wardriver Lite v0.0.10

<p align="center">
  <a href="https://postimg.cc/307NxHmk">
    <img src="https://i.postimg.cc/brStLyv9/elevated-3d-aerial-view-(3).jpg" alt="Wardriver Lite" width="100%">
  </a>
</p>

Lightweight Wi-Fi scanning and signal tuning TUI for Parrot/Linux.

Copyright (c) c.e.hirschauer

## Install

```bash
pip install wardriver-lite
```

## Run

```bash
wardriver-lite
wardriver-lite --widget
python -m wardriver_lite
```

Requires NetworkManager (`nmcli`). Widget mode requires tkinter (`python3-tk`).

## Features

- Scan and list nearby Wi-Fi networks, strongest first.
- Connect to open or secured networks.
- Live signal meter with peak hold.
- Show TX power and raise or lower it when the driver supports it (`+` / `-`).
- Remember every network seen, even without connecting.
- Export a PDF (or HTML fallback) report with `E`.

## Keys

- `↑` / `↓` - Move through networks
- `Enter` - Show selected network details
- `C` - Connect to selected network
- `S` - Rescan nearby networks
- `R` - Refresh adapter and tool inventory
- `E` - Export a report (PDF or HTML)
- `+` / `-` - Raise or lower TX power (if supported)
- `?` / `H` - Help
- `Q` - Quit

## Notes

- Passwords are requested by NetworkManager and are not stored.
- Hidden networks are not supported by the quick-connect flow.
- Active auditing, injection, or deauthentication is not part of this utility.
- Use only on networks you own or have permission to test. You are responsible for following local laws.


[![screen01.png](https://i.postimg.cc/Hk17T1Sk/screen01.png)](https://postimg.cc/7fXLNd8F)
