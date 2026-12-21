# Wardriver Lite — Capability Matrix

This matrix describes the current, verifiable capabilities of Wardriver Lite.
It does not claim integration of tools that are only detected or documented.

## Legend

- Status: Implemented / Partial / Planned / Not implemented
- Scope: what the feature covers

## Matrix

| Feature | Intended legitimate use | Implementation status | Required dependencies | Authorization and scope | Security restrictions | Verification / acceptance tests |
|---|---|---|---|---|---|---|
| Local Wi-Fi discovery via NetworkManager | List nearby networks on the local machine | Implemented | `nmcli` (NetworkManager) | Local machine only; authorized networks | Read-only; no capture or injection | `tests/test_integrations.py` (summary privacy) |
| Live adapter diagnostics (signal, bitrate, gateway, TX power) | Diagnose the local link | Implemented | `iw`, `ip` | Local machine only | Read-only; bounded commands | Manual: run TUI/widget and inspect adapter panel |
| Bounded ping to default gateway | Test local connectivity | Implemented | `ping` | Local default route only | No arbitrary targets | Manual: P key |
| Bounded traceroute/tracepath to gateway | Diagnose local route | Implemented | `traceroute` or `tracepath` | Local default route only | No arbitrary targets | Manual: T key |
| DNS cache refresh | Flush local DNS cache | Implemented | NetworkManager / `resolvectl` | Local machine only; confirmation required | Explicit confirmation | Manual: D key |
| Hashcat/HCXTools inventory | Detect installed tools | Implemented | `hashcat`, `hcxdumptool`, etc. | Local machine only | Inventory only; never launched | `tests/test_integrations.py` (missing tools) |
| Other wireless/security tool inventory | Detect installed tools | Implemented | Executable lookup | Local machine only | Inventory only; never launched | Manual: I key |
| AI network-health advisor | Defensive advice from aggregate summary | Implemented | HTTPS endpoint or local Ollama | Operator owns/authorized networks | No identifiers/credentials sent; opt-in key | `tests/test_integrations.py` (AI tests) |
| Proxy profile management | Manage local proxy profiles | Implemented | None (stdlib) | Local config only | No credentials stored; no traffic routed | `tests/test_proxy_chain.py` |
| Proxy endpoint reachability test | Test TCP/TLS reachability of one endpoint | Implemented | `socket`, `ssl` | Configured endpoints only | No proxy auth or tunneling | `tests/test_proxy_chain.py` |
| Defensive security assessment report | Find weak configs in scan data (open/WEP/legacy WPA, weak signal, duplicate SSID) | Implemented | None (stdlib) | Networks the operator owns or is authorized to assess | Read-only analysis; no active testing | `tests/test_assessment.py` |
| Capability matrix documentation | Document features and limits | Implemented | None | N/A | N/A | Review `CAPABILITY_MATRIX.md` |
| Packet capture / injection / deauthentication | Not provided | Not implemented | N/A | Would require written authorization | Refused: enables unauthorized access | N/A |
| Password recovery / cracking workflows | Not provided | Not implemented | N/A | Would require written authorization | Refused: enables unauthorized access | N/A |
| Active vulnerability exploitation | Not provided | Not implemented | N/A | Would require written authorization | Refused: enables unauthorized access | N/A |

## Notes

- "Implemented" means Wardriver invokes the function and handles its result.
- "Inventory only" means Wardriver checks whether an executable exists and reads a version banner.
- Tools are not misrepresented as integrated when they are only detected or documented.
- Offensive capabilities (capture, injection, cracking, exploitation) are intentionally not implemented.
