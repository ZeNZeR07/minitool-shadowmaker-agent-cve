# MiniTool ShadowMaker Agent — unauthenticated SYSTEM control interface (CWE-306)

MiniTool ShadowMaker installs a background service, `AgentService.exe` (`MTAgentService`),
that runs as **LocalSystem**, listens on **TCP 6666** bound to `0.0.0.0`, and answers
JSON-RPC **without authentication**. Any host that can reach the port can invoke privileged
disk operations — imaging, disk overwrite, clone, backup deletion, driver and service
installation, reboot — as SYSTEM, with no credentials.

The agent is installed and auto-started by the *free* MiniTool Partition Wizard bundle as
well, so the exposed population is not limited to paying customers. The agent also creates
its own inbound Windows Firewall allow-rule, in the **Public** profile, with an unrestricted
remote address, at install time.

**Read the advisory:** [`MiniTool-ShadowMaker-Agent-advisory.pdf`](MiniTool-ShadowMaker-Agent-advisory.pdf)
· [markdown](MiniTool-ShadowMaker-Agent-advisory.md)

## What users should do now

If you do not use Remote Backup:

1. Stop and disable the `MTAgentService` Windows service.
2. Block inbound TCP **6666** and **8080** at the host firewall and at the network edge.

These are mitigations, not a fix. The fix has to come from the vendor.

## Status

| | |
|---|---|
| Affected | 5.0 (current at time of writing), 4.8, 4.8.1. Earliest affected version not established. |
| Vendor notified | 2026-08-31 |
| Vendor response | Acknowledged same day as a known issue; fix stated to be planned for 5.1 |
| Fix available | No |
| CVE | Requested from MITRE CNA-LR; not yet assigned at time of publication |
| Published | 2026-12-01. The 90-day deadline was 2026-11-29. |

## What is in this repository

| Path | What it is |
|---|---|
| `MiniTool-ShadowMaker-Agent-advisory.md` / `.pdf` | The advisory. Start here. |
| `advisory-as-sent-2026-08-31.pdf` | The exact file sent to the vendor on day 0, unmodified. |
| `evidence-2026*/` | Six read-only host evidence collections, each with its own `SHA256SUMS.txt`. |
| `EVIDENCE-INDEX.md` | What each item is, how it was produced, and how to verify it. |
| `MANIFEST-SHA256.txt` | Hashes for everything outside the evidence folders. |
| `collect-evidence.ps1` | The collector. Read-only: opens no connection to the agent, sends no RPC, changes nothing. |
| `build-advisory-pdf.py` | Rebuilds the PDF from the markdown. |
| `image/` | Installation screenshots. |

## Verifying the evidence

Each evidence folder carries the manifest written at collection time:

```powershell
cd evidence-20261119-195322
Get-Content SHA256SUMS.txt | ForEach-Object {
  $h,$f = ($_ -split '\s+',2)
  if ((Get-FileHash $f.Trim() -Algorithm SHA256).Hash -ne $h.ToUpper()) { "MISMATCH: $f" } }
```

Every substantive claim is corroborated by two independent tools — WMI and `sc.exe` for the
service, `netstat` and `Get-NetTCPConnection` for the listeners, `Get-NetFirewallRule` and
`netsh advfirewall` for the firewall rules.

## No exploit

No working exploit is published here, and none will be. That commitment was made to the
vendor on 2026-08-31 and repeated in every message since. The validation scripts and the
request transcripts are deliberately absent from this repository.

## Researcher

Atikan Rongrangsee — zenzero1104@gmail.com
