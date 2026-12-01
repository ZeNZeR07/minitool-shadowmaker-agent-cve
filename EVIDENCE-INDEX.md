# Evidence index — MiniTool ShadowMaker Agent (CWE-306, unauthenticated TCP 6666)

Researcher: Atikan Rongrangsee · zenzero1104@gmail.com
Case folder: `G:\cyber-backup\2-areas\security-research\minitool-shadowmaker-cve`
(moved from `F:\2-areas\...` on 2026-10-30; all 147 files verified after the move)
Index written: 2026-10-12 · last updated: 2026-11-19

This file explains what each item is, how it was produced, and whether it may be
published. Integrity for everything outside the `evidence-2026*` folders is covered by
`MANIFEST-SHA256.txt`; each `evidence-2026*` folder carries its own `SHA256SUMS.txt`
written at collection time.

---

## 1. Classification — read this before publishing anything

| Class | Meaning |
|---|---|
| **PUBLIC** | May be published on the disclosure date |
| **PRIVATE** | Share with coordinators only; never publish |
| **NEVER** | Do not publish or redistribute under any circumstances |
| *working* | Internal notes; no reason to publish, no harm if seen |

---

## 2. The advisory

| File | Class | Notes |
|---|---|---|
| `MiniTool-ShadowMaker-Agent-advisory.md` | PUBLIC | Source of truth. Corrected 2026-10-06 to match the collected evidence. |
| `MiniTool-ShadowMaker-Agent-advisory.pdf` | PUBLIC | Built from the .md by `build-advisory-pdf.py`. Rebuild rather than edit by hand. |
| `advisory-as-sent-2026-08-31.pdf` | PUBLIC | **Do not modify.** The exact file attached to the first vendor email. Its SHA-256 matches the attachment inside `correspondence/01-initial-report.eml`, which is what makes the first-contact date provable. |
| `build-advisory-pdf.py` | *working* | Rebuilds the PDF with the same layout every time. |

> The two PDFs differ, and that is intentional. The 08-31 file is a historical record;
> the undated file is the current advisory. Never overwrite the former with the latter.

---

## 3. Vendor and coordinator correspondence — `correspondence/`

15 `.eml` files, exported as raw MIME directly from the mail store. They were **not**
retyped, so the headers, dates and content can be confirmed independently.

> **What is and is not cryptographically verifiable here.** The messages *received*
> (02, 03, 05, 07, 09, 12, 13) carry the sender's `DKIM-Signature` plus this mailbox's
> `Authentication-Results`, so they are verifiable as genuinely from `minitool.com` and
> `cert.org` — including every admission the vendor made. The messages *sent* (01, 04, 06,
> 08, 10, 11, 14, 15) are the copies kept in Sent, which exist before the provider signs on
> egress, so they carry no DKIM of their own. They are records of what was written and when.
> For 01 through 11 that is underwritten anyway, because the vendor's signed replies quote
> them and chain to them by `In-Reply-To`. Messages 14 and 15 received no reply, so they rest
> on this mailbox's own record.

| # | Date | Direction | What it establishes |
|---|---|---|---|
| 01 | 2026-08-31 | → vendor | First notification. Carries the advisory PDF as an attachment. Starts the 90-day clock. |
| 02 | 2026-08-31 | ← mail system | `550 5.1.1 Address not found` for `security@minitool.com`. Evidence that no security reporting channel exists. |
| 03 | 2026-08-31 | ← vendor | Acknowledged 12 minutes later: "a known vulnerability … addressed in version 5.1". |
| 04 | 2026-08-31 | → vendor | Five questions: since when known, CVE, version range, next release, security contact. |
| 05 | 2026-09-01 | ← vendor | No date given; asks for an open-ended postponement. |
| 06 | 2026-09-01 | → vendor | Open-ended postponement declined. CERT/CC engagement announced. |
| 07 | 2026-09-01 | ← vendor | H1 2027 target; no firm date; asks to extend beyond 2026-11-29. |
| 08 | 2026-09-01 | → vendor | Conditional extension offered: three conditions, C1 decisive. |
| 09 | 2026-09-04 | ← vendor | Quotes all three conditions, answers none. **Discloses a prior reporter.** "not sure" about an existing CVE. |
| 10 | 2026-09-05 | → vendor | Conditions restated; cheaper form offered for C1. |
| 11 | 2026-10-05 | → vendor | Conditions not met; extension lapses; date returns to 2026-11-29. |
| 12 | 2026-10-06 | ← CERT/CC | Automated receipt, VRF#26-10-JKTZP. |
| 13 | 2026-10-06 | ← CERT/CC | Declined to handle the case. |
| 14 | 2026-11-18 | → vendor | **Final pre-publication notice.** States 5.0 verified still affected on a clean install, with the rebuilt-binary finding; invites correction of anything factually wrong before the disclosure date; repeats that no working exploit will be published. The message that makes "they were warned about 5.0" provable. |
| 15 | 2026-12-01 | → vendor | Publication notice. Confirms publishing two days past the stated date, with nothing else changed, and repeats the offer to correct errors publicly. |

Class: **PRIVATE** as files. The *facts* in them are PUBLIC and appear in the advisory
timeline. Publishing raw mail would expose a named support employee for no added value.

`correspondence/README.md` holds the wording rule that must survive into the advisory:
MiniTool never published a `security@` address, so the claim is **"no security reporting
channel exists"** — never "their published security address is broken".

---

## 4. Host evidence — `evidence-2026*`

Six collections from the same Windows 10 (19045) VM, produced by
`collect-evidence.ps1`. Four were taken on 2026-10-06 against version 4.8; two against 5.0,
on 2026-11-13 and 2026-11-19. The script is read-only: it opens no connection to the agent,
sends no RPC, and changes nothing on the host.

| Folder | Install under test | Elevated | Use |
|---|---|---|---|
| `evidence-20261006-105134` | Partition Wizard **13.9 DEMO** (Pro trial path) | yes | First collection |
| `evidence-20261006-110802` | same DEMO install | yes | Adds config dump, registry search, raw netsh |
| `evidence-20261006-114826` | Partition Wizard **Free 13.9** | **no** | Taken immediately after the free install; four files empty for lack of privilege |
| **`evidence-20261006-115333`** | Partition Wizard **Free 13.9** | yes | **Canonical set.** 20 files + manifest, all verified 20/20 |
| `evidence-20261113-151730` | ShadowMaker PW Edition **5.0** | yes | First 5.0 collection, 2026-11-13. 20 files + manifest, verified 20/20 |
| **`evidence-20261119-195322`** | ShadowMaker PW Edition **5.0** | yes | **Canonical set for 5.0**, 2026-11-19. Independent repeat; 20 files + manifest, verified 20/20 |

**Cite `evidence-20261006-115333` for 4.8 and `evidence-20261119-195322` for 5.0.** The other three are kept
because together they show the same result across both installation paths and because
`114826` records the state immediately after installation, before the elevated re-run.

What the canonical set establishes:

| Claim | File(s) |
|---|---|
| Free bundle installs the agent | `01-installed-minitool-products.txt` |
| Runs as LocalSystem, auto-start | `02` (WMI) and `07b` (sc.exe) — two independent tools |
| Listening on `0.0.0.0:6666` and `:8080` | `03-netstat`, `03b` (owning process + account) |
| Self-created firewall rule, Public profile, RemoteIP Any | `04`, `04b` (cmdlet) and `04c` (netsh) — two independent tools |
| Binary identity and valid MiniTool signature | `05`, `05b` |
| No authentication field in the shipped config | `06c`; registry searched and empty: `06d` |
| Which edition was installed | `07c` |

`06d` being empty is a **finding**, not a failure: there is no `HKLM\SOFTWARE\MiniTool`
key at all.

Class: **PUBLIC**. Nothing in these files is sensitive; they are the proof.

---

### The 5.0 set — `evidence-20261119-195322`

Collected 2026-11-19 19:53 +07:00 on host `WIN10`, `Elevated : True`, against
`MiniTool ShadowMaker PW Edition 5.0` (installed 2026-10-31). Transferred to the host over a
transient VirtualBox shared folder, not retyped; the manifest verified 20/20 both before and
after the transfer.

**It is the second 5.0 collection.** `evidence-20261113-151730` was taken from the same
install six days earlier and also verifies 20/20. Every file carrying a substantive finding
is byte-identical between the two — `01`, `02b`, `04`, `04b`, `05`, `05b`, `06`, `06c`, `06d`,
`07b`, `07c`. They differ only in `00` (timestamp), `02`/`03*`/`07` (process IDs and process
list), `04c` (netsh header text) and `06b` (file inventory timestamps). Two collections six
days apart agreeing byte-for-byte on the findings is stronger than either alone; keep both.

It agrees with the 4.8 set on every structural finding — LocalSystem auto-start,
`0.0.0.0:6666` and `:8080`, the two Public-profile `AgentService.exe` allow rules with
RemoteIP Any, no authentication field in `cfg\config.ini` against `tcp_server_code=88` in the
WinPE copy, and no `HKLM\SOFTWARE\MiniTool` registry key.

It differs in one respect, which is the point of the set:

```
AgentService.exe  4.8  1,955,056 bytes  1C535040B40B11F42D84DB62019E9FB991C4C15EF9AE5D4FE27C2EAD6CE31D7D
                  5.0  2,046,704 bytes  6D5A24BC696C93BB42F382F3A8B7F9F0BF9AFB95296C8B2C794CC88D3808D707
```

Both Authenticode Valid, same signer thumbprint `5530CC5794FFAEEFA06F26270E1171A033487FA7`.
The binary was rebuilt for 5.0; authentication was not added to it.

Paired network proof: `poc-scripts/rpc-transcript-5.0-20261119-195130.txt`, taken from a
separate host the same evening (19:51 +07:00), read-only methods only. Class **PRIVATE** — it
lives under `poc-scripts/`, which is gitignored, because a transcript of live requests is
close to shipping a PoC.

Class of the `evidence-20261119-195322` folder itself: **PUBLIC**.

---

## 5. Validation scripts — `poc-scripts/`

17 Python scripts used to confirm unauthenticated access and to replay a captured
operation.

Class: **NEVER publish before a fix exists.** This is a written commitment made to the
vendor on 2026-08-31 and repeated in every subsequent message. They were supplied
privately to CERT/CC inside the submission ZIP, which is permitted — that is a closed
channel to a coordinator, not publication.

`poc-scripts/md2pdf.py` is not a PoC; it is the original PDF builder, superseded by
`build-advisory-pdf.py` at the folder root.

---

## 6. Network captures — `pcap/`

`clone666.pcapng` and `minitools.pcapng` are **byte-identical** (SHA-256
`5176f6a5de872c3c…`). One is a copy of the other under a different name.

Keep one, under a name that says what it contains — suggested
`gui-to-agent-tcp6666.pcapng` — and record in this index what was captured and when.
A capture whose name no one can interpret is not usable evidence.

Class: **PRIVATE** until reviewed. A capture of the GUI talking to the agent may contain
the request format in a directly reusable form, which is close to shipping a PoC.

---

## 7. Screenshots and installer — `image/`, `pw-free-online.exe`

| Item | Class | Notes |
|---|---|---|
| `image/Screenshot 2026-09-01 *.png` (8 files) | PUBLIC | Installation and product screenshots |
| `image/*.jpg` (2 files) | *working* | Unidentified; label or remove before publishing |
| `pw-free-online.exe` | **NEVER** | MiniTool's own installer. Redistributing a vendor's binary is a licensing problem, and it is 3.1 MB of no evidential value once its hash is recorded. |
| `image/desktop.ini` | — | Windows system file, unrelated to the case |

**Installer identity, recorded here so the binary itself need never be published:**

```
pw-free-online.exe
SHA-256  f59c336d35a3aac0168c30c8e12bb8dcd819d9f668abf6d09bd9cab4e27199af
size     3,254,344 bytes
role     MiniTool Partition Wizard Free online installer; the file that, via its
         "Continue installing free edition" path, installed ShadowMaker PW Edition 4.8
         and started MTAgentService on the test VM
```

---

## 8. Submission material

| File | Class | Notes |
|---|---|---|
| `cert-cc-vince-submission.md` | *working* | Prepared content for CERT/CC |
| `cert-cc-form-fields.md` | *working* | Field-by-field guide to the VINCE form |
| `minitool-shadowmaker-cve-cert-cc-package.zip` | PRIVATE | **Contains `poc-scripts/`.** Never publish this archive. |
| `CVE-submission-pack.md`, `mitre-form-guide.md`, `mitre-cna-lr-cna-container.json` | *working* | MITRE CNA-LR material |
| `vendor-email-FINAL.md`, `vendor-email-LONG-alt.md` | *working* | **Do not edit.** Records of what was sent. |
| `disclosure-playbook.md` | *working* | Plan and appendices 1–3 |
| `disclosure-timeline-log.md` | *working* | Master record. Every action, with reasons. |
| `method-reference.md` | *working* | Method notes |

---

## 9. Integrity

- `MANIFEST-SHA256.txt` — every file outside the `evidence-2026*` folders
- `evidence-2026*/SHA256SUMS.txt` — one per collection, written at collection time

Re-verify before publishing, and again before handing anything to a third party. If a
hash changes without a recorded reason in `disclosure-timeline-log.md`, stop and find out
why before using that file as evidence.

---

## 10. Housekeeping still to do (needs deleting on the machine)

Confirmed byte-identical duplicates — keeping both wastes space and creates ambiguity
about which is authoritative:

| Delete | Keep | Reason |
|---|---|---|
| `image/pw-free-online.exe` | `pw-free-online.exe` | Identical, SHA-256 `f59c336d…` |
| `collect-evidence-v2.ps1` | `collect-evidence.ps1` | Identical, SHA-256 `20be86e1…`; "v2" is a leftover name from the upgrade |
| `pcap/minitools.pcapng` *or* `clone666.pcapng` | one of them, renamed | Identical, SHA-256 `5176f6a5…` |
| `evidence/` (empty folder) | — | Created by mistake; the real collections live at the folder root |

After deleting, regenerate `MANIFEST-SHA256.txt` so it matches reality.
