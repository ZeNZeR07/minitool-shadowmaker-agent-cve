# Security Advisory — MiniTool ShadowMaker Agent

**Unauthenticated network-accessible control interface in `AgentService.exe` allows a remote
attacker to invoke privileged operations as SYSTEM**

| | |
|---|---|
| **Vendor** | MiniTool Software Limited |
| **Product** | MiniTool ShadowMaker (backup software) |
| **Affected** | 5.0 — verified on a clean install on 2026-11-13 and re-verified with a collected evidence set on 2026-11-19 (the current shipping version, released 2026-10-20); 4.8 (PW Edition, installed by MiniTool Partition Wizard Free 13.9) — re-verified with a collected evidence set on 2026-10-06; 4.8.1 (Trial) — confirmed on a clean install on 2026-08-31, not re-verified since. Earliest affected version not established; the vendor has declined to confirm the range. The fix is stated by the vendor to be planned for 5.1. |
| **Component** | `AgentService.exe` / Windows service `MTAgentService` (runs as LocalSystem, StartMode Auto) |
| **Class** | CWE-306 Missing Authentication for Critical Function (+ CWE-1188, CWE-276, CWE-749, CWE-1327) |
| **CVSS 3.1** | 9.8 Critical — `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| **CVSS 4.0** | 9.3 Critical — `AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` |
| **Researcher** | Atikan Rongrangsee &lt;zenzero1104@gmail.com&gt; |

---

## 1. Summary

MiniTool ShadowMaker installs a background service, `AgentService.exe` (`MTAgentService`),
that runs as **LocalSystem** and listens on **TCP 6666** (JSON-RPC 2.0, service name `agent`)
bound to `0.0.0.0`. The service exposes ~97 methods for disk imaging, cloning, disk
overwrite, backup deletion, driver/service installation, share connection, and
reboot/shutdown.

**The interface performs no authentication.** Any client that can reach TCP 6666 can invoke
these methods with no credentials. Password protection is **off by default**, and the agent
**opens its own Windows Firewall rule** for its own program, with an unrestricted remote
address, at install time — so the interface is reachable from the local network and any
routed/overlay network without the user ever enabling or being informed of remote management.
The agent is installed and auto-started even when the user installs only the *free* Partition
Wizard bundle; this was verified on 2026-10-06 by installing MiniTool Partition Wizard Free
13.9 through the installer's "Continue installing free edition" path on a clean Windows 10
VM, which also installed MiniTool ShadowMaker PW Edition 4.8 and started the agent. That
bundling test was run against the 13.9 / 4.8 pairing; the 5.0 host was installed directly and
the current bundle has not been re-tested, so the bundling finding is stated for 4.8 only.

The result is a **network-reachable, unauthenticated, SYSTEM-privileged control channel that
the user never opted into.**

---

## 2. Root cause

The GUI-plus-privileged-daemon split is implemented with the daemon exposing a control
interface that assumes only the local GUI will ever talk to it, but the transport enforces
nothing. Specifically, and independently:

1. **No authentication at the dispatch layer** (CWE-306).
2. **Insecure by default** — password protection off out of the box (CWE-1188).
3. **Enabled without consent** — installed, auto-started as SYSTEM, and firewall-exempted
   with no user action or disclosure (CWE-276).
4. **Bound to all interfaces** `0.0.0.0`, with a self-created firewall rule whose remote
   address is unrestricted.

---

## 3. Technical details

### 3.1 The interface
- Transport: JSON-RPC 2.0 over raw TCP 6666 (`QJsonRpcTcpServer`, qjsonrpc). A secondary
  binary channel (`CommCommand`) listens on TCP 8080.
- Binary: Authenticode signature **Valid**, signer
  `CN=MiniTool Software Limited, O=MiniTool Software Limited, L=Kowloon, C=HK`, thumbprint
  `5530CC5794FFAEEFA06F26270E1171A033487FA7` — the same signer on both versions tested.

`AgentService.exe` identity:

```
4.8   1,955,056 bytes   file date 2026-05-18
      SHA-256  1C535040B40B11F42D84DB62019E9FB991C4C15EF9AE5D4FE27C2EAD6CE31D7D

5.0   2,046,704 bytes   file date 2026-09-23
      SHA-256  6D5A24BC696C93BB42F382F3A8B7F9F0BF9AFB95296C8B2C794CC88D3808D707
```

The binary carries no FileVersion or ProductVersion resource, so the product version is read
from the registry uninstall key, not from the file. Not packed; no malware indicators. This
is a design flaw in a legitimate signed binary.

### 3.2 No authentication — confirmed two ways
- **Black-box:** a probe to a non-existent method returns a normal JSON-RPC error, and ~40
  real methods executed and returned data with no credentials (see §4). `agent.HasPassword`
  returns `false` on a default install.
- **Static (code-level):** the request-dispatch function (emitting `"invalid method called"`
  @ `0x140167b98` and `"dispatch for method '%1' failed"` @ `0x140167c38`) contains **no
  reference to the password flag and no call to any authentication routine**. The string
  `bEnablePasswordProtection` (@ `0x14015f680`) is referenced only inside a separate
  configuration-loading routine (@ `0x14003ef2e`), never on the request path. Authentication,
  where it exists at all, is enforced only in the GUI client — not in the agent.

### 3.3 Self-created firewall exception

Verified on 2026-10-06 (Windows 10 19045, ShadowMaker PW Edition 4.8 installed by the
Partition Wizard Free 13.9 bundle), using two independent tools — `Get-NetFirewallRule` and
`netsh advfirewall` — which agree exactly:

```
Rule Name:      AgentService.exe          (two rules: one TCP, one UDP)
Enabled:        Yes
Direction:      In
Action:         Allow
Profiles:       Public
LocalIP:        Any
RemoteIP:       Any
LocalPort:      Any
Program:        C:\Program Files\MiniTool ShadowMaker\AgentService.exe
Security:       NotRequired
Rule source:    Local Setting
```

Three properties matter:

- **`Rule source: Local Setting`** — the rule was created on the machine by the product
  itself, not by Group Policy or by the user.
- **`LocalPort: Any`** — this is a *program-scoped* rule, not a port rule. It permits inbound
  traffic to any port the binary opens, which is broader than the two ports documented here.
- **`Security: NotRequired`** — no authentication or encryption is required at the firewall
  layer either.

All three firewall profiles (Domain, Private, Public) were enabled on the test host, and
Windows' default inbound action is Block. No other rule and no blanket rule covers 6666/8080.
The exposure is therefore attributable solely to `AgentService.exe`, which both binds
`0.0.0.0` and creates its own firewall exception.

> **Scope note.** The earlier 4.8.1 Trial observation (Windows 11 26200, §4) recorded the
> rule as covering the Public *and* Private profiles. That installation has not been
> re-verified, so this advisory states only what the 2026-10-06 evidence set establishes:
> the Public profile. Readers should treat Public as the confirmed minimum rather than the
> maximum. The Public profile is the one Windows applies to networks the user has not marked
> as trusted, such as public Wi-Fi.

### 3.4 No authentication parameter exists in the shipped configuration

The configuration installed on Windows contains no authentication field of any kind:

```ini
; C:\Program Files\MiniTool ShadowMaker\cfg\config.ini
[Network]
agent_local_server_name=AgentLocalServer
scheduler_local_server_name=SchedulerLocalServer
tcp_server_port=8080
```

The product's own WinPE build, shipped in the same installation directory, *does* carry such
a field:

```ini
; C:\Program Files\MiniTool ShadowMaker\WinPE\cfg\config.ini
[Network]
tcp_server_port=6060
tcp_server_code=88
```

So the parameter exists in the product's configuration schema and is simply absent from the
build that runs on the user's Windows installation. A registry search under
`HKLM\SOFTWARE\MiniTool*`, `HKLM\SOFTWARE\WOW6432Node\MiniTool*` and
`HKCU\SOFTWARE\MiniTool*` returned no keys at all, so the value is not stored there either.

This corroborates §3.2 from the configuration side: there is nowhere in the shipped
configuration where an agent credential could be held.

### 3.5 The free bundle installs the agent

Installing **MiniTool Partition Wizard Free 13.9** — choosing "Continue installing free
edition", not the Pro trial — also installs **MiniTool ShadowMaker PW Edition 4.8** and starts
`MTAgentService` as LocalSystem. Both products record the same install date, from the single
installer run.

`AgentService.exe` has the identical SHA-256
(`1C535040B40B11F42D84DB62019E9FB991C4C15EF9AE5D4FE27C2EAD6CE31D7D`) on the free-edition
install and on the Pro-trial install, so the two paths deliver the same binary. The
population exposed is therefore not limited to paying customers: it includes everyone who
installed a free disk-partitioning utility, most of whom have no reason to know the agent
exists.

---

### 3.6 Existing CVEs do not cover this defect

Three CVEs already exist for this product family. None of them is this issue:

| CVE | Defect | Why it is not this |
|---|---|---|
| CVE-2020-36953 | Unquoted service path in `MTAgentService` (CWE-428) | Local privilege escalation; requires local access |
| CVE-2023-36164 | Unquoted service path, Partition Wizard ShadowMaker 12.7 | Same defect class as above |
| CVE-2023-38354 | Insecure installation process in 4.1, RCE via man-in-the-middle | An install-time transport problem, not a missing check on a running service |

This report concerns missing authentication on a network-reachable control interface
(CWE-306) in a running service. Asked three times whether an existing CVE covers it, the
vendor answered on 2026-09-04 that it is "not sure".

---

## 4. Demonstrated impact

All of the following were reproduced on **2026-08-31** on a clean **4.8.1** VM (Windows 11
26200), from a **separate host** over the network, with **no credentials**.

> **Evidentiary basis for this section.** These were live observations made during the
> original validation session. The console transcripts of that session were not retained, so
> the request/response pairs reproduced below are transcribed from the working notes taken at
> the time, not from a preserved log file. What *is* retained from that session is the packet
> capture of the GUI's own traffic used in §4.4 and the method map in `method-reference.md`.
> The §3 and §5 findings, by contrast, are each backed by a dated evidence file listed in §8,
> and were independently re-verified on 5.0 on 2026-11-13 and 2026-11-19. A reader who wants
> a reproducible claim should rely on §3 and §5; §4 describes what the exposed surface does
> once reached, and the reader is told exactly how firmly each part is established.

### 4.1 Confidentiality — information disclosure *(demonstrated)*
~40 read/query methods executed unauthenticated, yielding a full storage/host inventory:

    >>> agent.QueryDisks                 -> ["\\.\PhysicalDrive0", ...]
    >>> agent.GetCurrentSystemDisk       -> "\\.\PhysicalDrive0"
    >>> agent.QueryDiskDisplayName [dev] -> "... 57.62 GB Kingston DataTraveler 3.0 USB Device"
    >>> agent.QueryATADeviceStateArray   -> { S.M.A.R.T. attributes ... }

Covers disk/partition enumeration, geometry, per-disk role (`IsSystem`/`IsBoot`), S.M.A.R.T.
health, and OS fingerprinting — a complete pre-attack recon primitive.

### 4.2 Availability — remote reboot *(demonstrated)*
    REQUEST : {"jsonrpc":"2.0","id":1,"method":"agent.Reboot","params":[]}
    RESPONSE: {"id":1,"jsonrpc":"2.0","result":true}
    -> TCP 6666 unreachable within ~3s; the VM rebooted (observed).
`agent.Shutdown` is exposed identically → unauthenticated denial of service at will.

### 4.3 Code execution / persistence — driver & service install *(demonstrated)*
    agent.SetupMountDriver     -> true     (kernel driver setup)
    agent.InstallMountService  -> true     (Windows service install)
    agent.StartMountService    -> 0        (start)
An anonymous caller drove the SYSTEM agent to set up a kernel-mode driver and install/start a
service — a serious privilege primitive and a BYOVD / persistence surface.

### 4.4 Integrity — privileged disk operations *(pipeline driven unauthenticated)*
The imaging pipeline's wire format was recovered from a single capture of the GUI's own
loopback traffic and **replayed unauthenticated from a separate host**:

    agent.BuildDrivetoImageOperationRegisterNamefromGUI  -> "DrivetoImageOperation"
    agent.BuildDrivetoImageOperationParametersfromGUI([attacker config]) -> operation built

The agent accepted an attacker-controlled configuration (attacker-chosen `diskUniqueName`,
`listOfSourcePartitionDrive`, `targetFolderPath`) and built the operation, echoing the
attacker's target path back. The config carries `isDiskRestore` (`false` = image-out /
`true` = image-to-drive **overwrite**), so the same pipeline drives a destructive restore.
The exposed operations include `BuildImagetoDriveOperation` (overwrite a physical disk),
`BuildDiskCloneOperation`, and `DeleteBackupFile`. Only the final execute-trigger call
(recoverable from one further capture) was not replayed; no live disk was overwritten.

### 4.5 Credential coercion *(primitive confirmed)*
`agent.ConnectShareFolderinAgent(unc, user, pass)`, called unauthenticated with a valid
remote UNC, caused the SYSTEM agent to block ~20s attempting an outbound connection —
consistent with forced NTLM machine-account authentication to an attacker SMB share for
capture/relay.

---

## 5. Network reachability

The interface was reached, unauthenticated, from three independent origins:

| Date | Origin | Path | Result | Transcript retained |
|---|---|---|---|---|
| 2026-08-31 | Host on same Wi-Fi LAN, no VPN | `192.168.2.x:6666` | methods executed | no |
| 2026-08-31 | Phone on cellular via Tailscale | `100.x:6666` | methods executed | no |
| 2026-08-31 | Separate host → clean 4.8.1 VM | `192.168.2.129:6666` | all of §4 | no |
| 2026-11-13 | Separate host → 5.0 VM | `192.168.2.129:6666` | read-only methods answered unauthenticated | **yes** |
| 2026-11-19 | Separate host → 5.0 VM | `192.168.2.111 → 192.168.2.114:6666` | read-only methods answered unauthenticated | **yes** |

Reachability requires no tunnel (Tailscale had no serve/funnel; the overlay only routes).

The two 2026-11 rows are the ones to rely on: each has a retained transcript, and each was
taken within minutes of the matching host evidence collection in §8, on the same machine
state. In both, a caller supplying no credentials received a normal JSON-RPC error for an
unknown service rather than an authentication challenge, and `agent.HasPassword` returned
`false`. Only read-only query methods were invoked on those two dates.

---

## 6. Why this is a vulnerability, not "by design"

MiniTool documents a "Remote Backup" feature, so the vendor may argue the listener is
intended. That does not resolve this report; each point below is independently a defect:

1. **No authentication by default** — the documented workflow ("enter an IP → Connect")
   describes no credential/pairing step, and password protection is off out of the box.
2. **Enabled without consent** — installed, auto-started as SYSTEM, and firewall-exempted by
   the *free* Partition Wizard bundle; the user is never asked to enable remote management,
   never prompted to set a password, and never told a network port was opened.
3. **Over-broad exposure** — the agent auto-creates a program-scoped inbound Allow rule in
   the **Public** firewall profile with `RemoteIP: Any` and `LocalPort: Any`, exposing a
   SYSTEM service on untrusted networks.
4. **Dangerous methods on the same surface** — disk overwrite, backup deletion, driver/
   service install, and NTLM coercion, not merely backup initiation.

The correct fix is to repair the **defaults and the missing authentication**, not to
withdraw the feature.

---

## 7. Remediation

1. **Opt-in only** — do not install/auto-start the agent or open any firewall port unless the
   user explicitly enables Remote Backup; do not activate it from the Partition Wizard bundle.
2. **Authenticate in the agent, before dispatch** (not in the GUI): Windows named pipe with
   `ImpersonateNamedPipeClient` + token check, or a mandatory strong secret established during
   an explicit pairing step. Refuse all dispatch until authentication succeeds.
3. **Fail closed** — ship with authentication required and bind to `127.0.0.1` unless remote
   access is deliberately enabled.
4. **Scope exposure** — never auto-create a Public-profile rule; restrict `RemoteIP`, require
   IPsec (`Security: Required`), and disclose to the user that a port was opened.

---

## 8. Evidence set

Read-only evidence collections were run on a clean Windows 10 (19045) VM. Each set is 20
files plus a `SHA256SUMS.txt` manifest; every file in every set verifies against its manifest.

| Set | Version under test | Collected |
|---|---|---|
| `evidence-20261006-115333` | 4.8 PW Edition, installed by MiniTool Partition Wizard Free 13.9 via the installer's "Continue installing free edition" path | 2026-10-06 |
| `evidence-20261113-151730` | 5.0 PW Edition, the current shipping version | 2026-11-13 |
| `evidence-20261119-195322` | 5.0 PW Edition, same install, independent repeat | 2026-11-19 |

The two 5.0 collections were taken six days apart. Every file that carries a substantive
finding is **byte-identical** between them — the product list, the firewall rules from both
tools, the binary hashes and signatures, the configuration dump, the registry result, the
edition markers and the service recovery settings. They differ only in the files that record
volatile state: collection timestamp, process IDs, and the process list.

Each set records the installed product list, the service configuration, the
listening sockets and their owning process and account, the firewall rules from two
independent tools, binary hashes and Authenticode signatures, the shipped configuration
files, and the registry search result.

The two sets agree on every structural finding. The agent runs as `LocalSystem`, auto-start,
and listens on `0.0.0.0:6666` and `0.0.0.0:8080` in both. The two self-created inbound Allow
rules named `AgentService.exe` (TCP and UDP, **Public profile only**, RemoteIP Any, LocalPort
Any, Security NotRequired, Rule source Local Setting) are byte-for-byte the same policy in
both. The shipped `cfg\config.ini` carries no authentication field in either, while
`WinPE\cfg\config.ini` carries `tcp_server_code=88` in both, and no `HKLM\SOFTWARE\MiniTool`
registry key exists in either.

They differ in exactly one respect: the binary.

```
AgentService.exe

  4.8   size     1,955,056 bytes
        SHA-256  1C535040B40B11F42D84DB62019E9FB991C4C15EF9AE5D4FE27C2EAD6CE31D7D

  5.0   size     2,046,704 bytes
        SHA-256  6D5A24BC696C93BB42F382F3A8B7F9F0BF9AFB95296C8B2C794CC88D3808D707
```

Both are Authenticode Valid under the same signer, `CN=MiniTool Software Limited,
O=MiniTool Software Limited, L=Kowloon, C=HK`, thumbprint `5530CC5794FFAEEFA06F26270E1171A033487FA7`.

The agent was rebuilt for 5.0. Authentication was not added to it.

The collection script performs no connection to port 6666 or 8080, sends no JSON-RPC request,
and changes nothing on the host. The unauthenticated-access findings in §4 come from the
separate validation work described there.

| Claim | Evidence |
|---|---|
| Free bundle installs the agent (4.8 set) | `01-installed-minitool-products.txt` |
| Version under test | `01`, `07c` (registry `DisplayVersion`) |
| Runs as LocalSystem, auto-start | `02`, `07b` (WMI and `sc.exe`, independently) |
| Listening on `0.0.0.0:6666` / `:8080` | `03-netstat`, `03b` (owner + account) |
| Self-created firewall rule | `04`, `04b`, `04c` (cmdlet and `netsh`, independently) |
| Binary identity and signature | `05`, `05b` |
| No authentication field in config | `06c`; registry: `06d` |

### How firmly each section is established

The table above covers §3. The sections below are stated at the strength of what backs
them, and no higher.

| Section | Claim | What backs it | Strength |
|---|---|---|---|
| §3 | Service, listener, firewall, config, binary | Six evidence sets, each manifest-verified; every claim from two independent tools | **Evidenced** |
| §5 | Reachable and unauthenticated from another host | Retained transcripts of 2026-11-13 and 2026-11-19, each taken minutes from the matching §3 collection | **Evidenced** |
| §4.4 | Imaging pipeline wire format and replay | Packet capture of the GUI's own traffic, retained (`pcap/`, held back from publication — it contains the request format in reusable form) | Artifact retained, not published |
| §4.1 | ~40 read/query methods answered unauthenticated | `method-reference.md`, the method map compiled during testing. Partly re-established: the 2026-11 transcripts show read-only methods answering unauthenticated on 5.0 | Working notes, partly re-verified |
| §4.2 §4.3 §4.5 | Remote reboot; driver and service install; NTLM coercion | Working notes from the 2026-08-31 session. No transcript retained; not re-tested | **Working notes only** |

The three items marked *working notes only* are the strongest-sounding claims in this
advisory and the weakest-supported. They are reported because they were observed and because
the methods are present on the same unauthenticated surface — which §3 and §5 do establish —
but a reader should not treat them as reproduced. The vendor has not disputed them, or any
other technical finding, at any point since 2026-08-31.

---

## 9. Disclosure timeline

- 2026-08-31 — Issue identified and validated on 4.8.1; advisory prepared.
- 2026-08-31 — Reported privately to MiniTool (`support@minitool.com`). A Cc to
  `security@minitool.com` bounced, `550 5.1.1 Address not found`.
- 2026-08-31 — Vendor acknowledged, describing it as a known issue to be fixed in version 5.1.
- 2026-09-01 — Vendor stated remediation is targeted for a release in the first half of 2027
  and requested an extension; a conditional extension was offered in return for interim
  mitigation guidance for users by 2026-09-30.
- 2026-09-04 — Vendor replied that it is "not sure" whether an existing CVE covers the issue,
  and disclosed that another reporter had raised a similar issue previously.
- 2026-09-30 — None of the conditions met; no mitigation guidance published. The conditional
  extension lapsed.
- 2026-10-05 — Vendor notified that the disclosure date reverts to 2026-11-29.
- 2026-10-20 — MiniTool released ShadowMaker 5.0, announced by press release. Its published
  change list covers Cloud Sync, interface changes and an AMD display fix; it records no
  security change, and makes no mention of the agent, authentication, or network ports. The
  vendor did not notify the reporter of the release. By the vendor's own account of
  2026-08-31 the fix is scheduled for 5.1, the release after 5.0.
- 2026-11-13 — Version 5.0 verified still affected, on a clean install, over the network from
  a separate host with no credentials. The agent listens on TCP 6666 bound to `0.0.0.0` and
  answers unauthenticated JSON-RPC (`HasPassword` returns `false`); the two self-created
  inbound firewall Allow rules (TCP + UDP, Public profile only, RemoteIP Any) are unchanged.
  The `AgentService.exe` binary was rebuilt for 5.0 — its SHA-256 differs from the 4.8 build —
  but the missing authentication was not addressed. No write, disk, driver/service, reboot or
  share-connect method was invoked.
- 2026-11-18 — Final pre-publication notice sent to the vendor, stating the verified 5.0
  result and inviting correction of anything factually wrong before 2026-11-29. The offer of
  interim mitigation guidance in exchange for renegotiating the date remains open. No reply
  as at the date of this advisory.
- 2026-11-19 — Host-side evidence set collected on the 5.0 install (`evidence-20261119-195322`,
  20 files, manifest verified 20/20), paired with a read-only network transcript taken from a
  separate host the same evening: an unauthenticated caller receives JSON-RPC error `-32601`
  for an unknown service rather than an authentication challenge, `agent.HasPassword` returns
  `false`, and service dispatch still resolves `agent`. No write, disk, driver/service, reboot
  or share-connect method was invoked.
- 2026-11-29 — Disclosure deadline reached. No reply to the 2026-11-18 notice, no fix
  available, and no CVE assigned.
- 2026-12-01 — Advisory published.

---

## 10. Researcher

Atikan Rongrangsee — zenzero1104@gmail.com

---

*Findings were validated on the discoverer's own systems and a disposable VM. Destructive
operations were deliberately not fired against live hardware; the raw disk-overwrite and
restore paths are documented as exposed and unauthenticated but were not executed. Verify
the full affected version range with the vendor.*
