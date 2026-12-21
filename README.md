# Wardriver Lite v0.0.11  Copyright (c) c.e.hirschauer

<p align="center">
  <a href="https://postimg.cc/307NxHmk">
    <img src="https://i.postimg.cc/brStLyv9/elevated-3d-aerial-view-(3).jpg" alt="Wardriver Lite" width="100%">
  </a>
</p>

# WIRELESS DISCOVERY / SIGNAL INTELLIGENCE / NETWORK VISIBILITY
*Lightweight Wi-Fi scanning and signal tuning for Parrot OS and Linux.*

[![GitHub Release](https://img.shields.io/github/v/release/74Thirsty/wardriver-lite?style=for-the-badge&logo=github&color=00e5ff)](https://github.com/74Thirsty/wardriver-lite/releases)
[![GitHub Stars](https://img.shields.io/github/stars/74Thirsty/wardriver-lite?style=for-the-badge&logo=github&color=yellow)](https://github.com/74Thirsty/wardriver-lite/stargazers)
[![GitHub Forks](https://img.shields.io/github/forks/74Thirsty/wardriver-lite?style=for-the-badge&logo=github&color=blue)](https://github.com/74Thirsty/wardriver-lite/network/members)
[![GitHub Issues](https://img.shields.io/github/issues/74Thirsty/wardriver-lite?style=for-the-badge&logo=github&color=red)](https://github.com/74Thirsty/wardriver-lite/issues)
[![License](https://img.shields.io/github/license/74Thirsty/wardriver-lite?style=for-the-badge&color=green)](LICENSE)
[![Last Commit](https://img.shields.io/github/last-commit/74Thirsty/wardriver-lite?style=for-the-badge&logo=git&color=orange)](https://github.com/74Thirsty/wardriver-lite/commits/main)
[![Repo Size](https://img.shields.io/github/repo-size/74Thirsty/wardriver-lite?style=for-the-badge&color=purple)](https://github.com/74Thirsty/wardriver-lite)

---

Wardriver Lite is a lightweight wireless discovery and signal-monitoring utility built for Linux.

Scan nearby wireless networks, monitor signal strength, manage connections, inspect transmission power, and generate reports through a keyboard-driven terminal interface.

Designed for minimal overhead, practical visibility, and straightforward operation.

FEATURE	DESCRIPTION
- 📡 Network Discovery	Scan and rank nearby Wi-Fi networks by signal strength.
- 📶 Signal Monitoring	Live signal meter with peak-hold visualization.
- 🔐 Connection Management	Connect to open or secured wireless networks.
- ⚡ TX Power Control	Inspect and adjust transmission power when supported.
- 🧠 Network Memory	Remember every discovered network, even without connecting.
- 📄 Report Generation	Export PDF reports with HTML fallback.
- 🖥️ Widget Mode	Optional graphical signal-monitoring interface.

```bash
pip install wardriver-lite
```

## Terminal interface
```bash
wardriver-lite
```

## Full desktop control center (Linux / Tkinter)
```bash
python3 wardriver.py --gui
```

The desktop control center includes live adapter status, nearby-network discovery,
installed-tool inventory, connectivity diagnostics, and local DNS-cache maintenance.
It does not automatically run wireless attack or credential-auditing tools.

## Compact signal widget
```bash
wardriver-lite --widget
```

## Python module
```bash
python -m wardriver_lite
```

| KEY     | ACTION                                 |
| ------- | -------------------------------------- |
| `↑ / ↓` | Navigate networks                      |
| `ENTER` | Show selected network details          |
| `C`     | Connect to selected network            |
| `S`     | Rescan nearby networks                 |
| `R`     | Refresh adapter and tool inventory     |
| `E`     | Export PDF / HTML report               |
| `+ / -` | Raise or lower TX power when supported |
| `? / H` | Display help                           |
| `Q`     | Quit                                   |

- Passwords are requested by NetworkManager and are not stored.
- Hidden networks are not supported by the quick-connect flow.
- TX power adjustment depends on wireless adapter and driver support.
- Active auditing, injection, and deauthentication are not part of this utility.

Wardriver Lite is intended for legitimate wireless network discovery and administration.

>Only use this utility on networks you own or have explicit permission to test. Users are responsible for complying with applicable laws and regulations.

WARDRIVER LITE — BUILT FOR WIRELESS VISIBILITY.

[![screen01.png](https://i.postimg.cc/Hk17T1Sk/screen01.png)](https://postimg.cc/7fXLNd8F)
