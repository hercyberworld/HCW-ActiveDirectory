NTLM Authentication — Defender's Deep Dive
> **Part of:** `hcw-adwatch` | `docs/01-authentication/ntlm-flow.md`  
> **Level:** Beginner → Intermediate  
> **Author:** hercyberworld
---
What is NTLM?
NTLM (NT LAN Manager) is Microsoft's legacy challenge-response authentication protocol. It was the primary authentication method before Kerberos became the default in Windows 2000.
Key fact for defenders: NTLM is still alive in every Windows environment. It never truly went away — it's the fallback when Kerberos fails, and attackers actively force that fallback.
---
When Does NTLM Get Used?
Even in modern AD environments, NTLM is triggered in these scenarios:
Scenario	Why NTLM
Connecting by IP address instead of hostname	Kerberos needs a hostname to look up an SPN
Target machine not domain-joined	No KDC to issue tickets
Kerberos port 88 is blocked	Fallback kicks in automatically
DNS resolution fails	Can't resolve hostname → can't do Kerberos
Legacy applications	Hardcoded to use NTLM
Local account authentication	Local accounts have no Kerberos principal
NTLM explicitly forced by attacker	Pass-the-hash, relay attacks
> **SOC rule of thumb:** If you see NTLM where Kerberos should be — investigate.
---
The NTLM Authentication Flow
A single successful NTLM authentication involves 3 messages between the client, server, and domain controller.
```
CLIENT                    SERVER                   DOMAIN CONTROLLER
  |                          |                              |
  |--- 1. NEGOTIATE -------->|                              |
  |                          |                              |
  |<-- 2. CHALLENGE ---------|                              |
  |   (8-byte random nonce)  |                              |
  |                          |                              |
  |--- 3. AUTHENTICATE ----->|                              |
  |   (username +            |                              |
  |    NTLMv2 response)      |--- 4. NetLogon Verify ------>|
  |                          |   (pass-through auth)        |
  |                          |<-- 5. Accept / Reject -------|
  |                          |                              |
  |<-- 6. Access Granted ----|                              |
```
---
Step-by-Step Breakdown
Step 1 — NEGOTIATE (Client → Server)
The client announces it wants to use NTLM and which features (flags) it supports.
```
NTLM NEGOTIATE message:
  Signature:    NTLMSSP
  MessageType:  0x00000001 (Negotiate)
  NegotiateFlags:
    NTLMSSP_NEGOTIATE_UNICODE
    NTLMSSP_NEGOTIATE_NTLM
    NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
    NTLMSSP_NEGOTIATE_128          ← 128-bit encryption
    NTLMSSP_NEGOTIATE_56
  DomainName:   CORP
  Workstation:  ALICE-PC
```
What defenders watch here: NegotiateFlags reveal the client's capabilities. Absence of `NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY` is a downgrade indicator.
---
Step 2 — CHALLENGE (Server → Client)
The server generates a random 8-byte nonce (the challenge) and sends it back.
```
NTLM CHALLENGE message:
  Signature:      NTLMSSP
  MessageType:    0x00000002 (Challenge)
  TargetName:     CORP
  NegotiateFlags: (agreed subset of client flags)
  ServerChallenge: A3F2C1D4E5B6A7C8   ← 8 random bytes
  TargetInfo:
    NetBIOS domain:  CORP
    NetBIOS server:  FILESERVER01
    DNS domain:      corp.local
    DNS server:      fileserver01.corp.local
    Timestamp:       (current time)
```
What defenders watch here: The challenge is random per-session. If you see the same challenge repeated — something is intercepting and replaying.
---
Step 3 — AUTHENTICATE (Client → Server)
This is the critical step. The client hashes the user's password, combines it with the challenge, and sends the response — the password never travels on the wire.
```
NTLMv2 Response Calculation:
  1. NT Hash    = MD4(UTF-16LE(password))
  2. NTLMv2 Hash = HMAC-MD5(NT Hash, UTF-16LE(username+domain))
  3. Client generates: ClientChallenge (8 random bytes)
  4. Blob = ClientChallenge + Timestamp + TargetInfo
  5. NTLMv2 Response = HMAC-MD5(NTLMv2 Hash, ServerChallenge + Blob)
```
```
NTLM AUTHENTICATE message:
  Signature:       NTLMSSP
  MessageType:     0x00000003 (Authenticate)
  LmChallengeResponse:  (LM hash response — legacy, often blank)
  NtChallengeResponse:  [NTLMv2 response — 16 bytes + blob]
  DomainName:      CORP
  UserName:        alice
  Workstation:     ALICE-PC
  EncryptedRandomSessionKey: (session key for signing/sealing)
```
---
Step 4 — Pass-Through Verification (Server → DC)
The server cannot verify the response itself — it doesn't have the user's hash. It forwards everything to the DC via NetLogon (MS-NRPC).
```
NetLogon NETLOGON_NETWORK_INFO sent to DC:
  Identity:
    LogonDomainName: CORP
    UserName:        alice
    Workstation:     ALICE-PC
  LmChallengeResponse:  [from client]
  NtChallengeResponse:  [from client]
  LmChallenge:          [original server challenge]
```
The DC looks up alice's NT hash from NTDS.DIT, recomputes the expected response, and compares it to what the server sent.
---
Step 5 & 6 — Accept/Reject → Access Granted
DC returns `STATUS_SUCCESS` or `STATUS_WRONG_PASSWORD` to the server, which then grants or denies access to the client.
---
Windows Event IDs — What Fires Where
Event ID	Fires On	Meaning
4776	Domain Controller	DC attempted to validate NTLM credentials
4624	Target Server	Successful logon (check AuthenticationPackageName = NTLM)
4625	Target Server	Failed logon
4648	Client	Explicit credentials used (RunAs, mapped drives)
Event 4776 — The Key NTLM Event
```
Event 4776 fields:
  Authentication Package: MICROSOFT_AUTHENTICATION_PACKAGE_V1_0
  Logon Account:          alice
  Source Workstation:     ALICE-PC
  Error Code:             0x0  (success)
                          0xC000006A  (wrong password)
                          0xC0000064  (user doesn't exist)
                          0xC000006D  (generic auth failure)
                          0xC0000234  (account locked out)
```
> **Critical:** Event 4776 fires on the **DC**, not the server the user is connecting to. You must collect DC logs to see NTLM auth attempts.
---
NTLMv1 vs NTLMv2
	NTLMv1	NTLMv2
Hash algorithm	DES-based	HMAC-MD5
Challenge	Server challenge only	Server + client challenge
Timestamp	No	Yes (replay protection)
Crackability	Very easy offline	Harder but still crackable
Should you see it?	Never in modern env	Acceptable but Kerberos preferred
Detection: NTLMv1 shows `LmChallengeResponseLen: 24` in network captures. In logs, look for event 4776 with `LmCompatibilityLevel` mismatches.
---
Attack Techniques That Abuse NTLM
1. Pass-the-Hash (PtH)
Attacker steals the NT hash from memory (via Mimikatz/lsass dump) and uses it directly in the AUTHENTICATE message — no password needed.
```
Attack flow:
  1. Compromise host → dump lsass
  2. Extract: alice:CORP:aad3b435...:2b576acbe6...(NT hash)
  3. Use hash directly in NTLM AUTHENTICATE
  4. Authenticate as alice anywhere NTLM is accepted
```
Detection signals:
Event 4624 Logon Type 3 from unusual source IPs
Event 4776 from workstations that don't normally auth via NTLM
`sekurlsa::logonpasswords` leaves event 4656/4663 on lsass handle
---
2. NTLM Relay Attack
Attacker intercepts an NTLM authentication and relays it to another service in real time.
```
Attack flow:
  CLIENT                ATTACKER              TARGET SERVER
    |-- NEGOTIATE ------->|-- NEGOTIATE ------->|
    |<-- CHALLENGE --------|<-- CHALLENGE --------|
    |-- AUTHENTICATE ----->|-- AUTHENTICATE ----->|
    |                      |<-- ACCESS GRANTED ---|
    |<-- (nothing/error)   |   (attacker wins)
```
Common tools: Responder, ntlmrelayx  
Common trigger: LLMNR/NBT-NS poisoning forces NTLM auth to attacker
Detection signals:
Event 4776 where `Source Workstation` doesn't match expected client
LLMNR/NBT-NS traffic on the wire (should be disabled)
Multiple 4624 logons from the same hash in rapid succession
---
3. NTLM Downgrade
Attacker forces NTLMv1 (weaker) by manipulating negotiation flags, then cracks the response offline with rainbow tables.
Detection:
Network capture shows `LmChallengeResponseLen: 24`
GPO setting `Network security: LAN Manager authentication level` set below 5
---
Defender Actions — What to Do Right Now
Disable NTLMv1 (GPO)
```
Computer Configuration → Windows Settings → Security Settings →
Local Policies → Security Options →
"Network security: LAN Manager authentication level"
→ Set to: "Send NTLMv2 response only. Refuse LM & NTLM"
```
Disable NTLM Entirely (where possible)
```powershell
# Find what's still using NTLM in your environment first
Get-WinEvent -LogName "Microsoft-Windows-NTLM/Operational" |
  Where-Object { $_.Id -eq 8004 } |
  Select-Object TimeCreated,
    @{n='Workstation';e={$_.Properties[1].Value}},
    @{n='TargetServer';e={$_.Properties[2].Value}} |
  Sort-Object TargetServer -Unique
```
Disable LLMNR & NBT-NS (removes relay attack surface)
```
GPO: Computer Configuration → Administrative Templates →
     Network → DNS Client →
     "Turn off multicast name resolution" → Enabled

Registry: HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters
          NodeType = 2 (P-node, no broadcasts)
```
Enable NTLM Audit Logging
```
GPO: Computer Configuration → Windows Settings → Security Settings →
     Local Policies → Security Options →
     "Network security: Restrict NTLM: Audit NTLM authentication in this domain"
     → Enable all
```
This populates `Microsoft-Windows-NTLM/Operational` log — turn this on before blocking NTLM so you know what will break.
---
Detection Rules
Sigma — NTLM Auth from Unusual Workstation
```yaml
title: NTLM Authentication from Unexpected Source
id: hcw-ntlm-001
status: experimental
description: Detects NTLM authentication where source workstation
             doesn't match the authenticating user's known workstation
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4776
    ErrorCode: '0x0'
  filter_expected:
    SourceWorkstation|contains:
      - 'ALICE-PC'
      - 'BOB-PC'
  condition: selection and not filter_expected
falsepositives:
  - Service accounts authenticating from servers
  - New workstations not yet in filter list
level: medium
tags:
  - attack.lateral_movement
  - attack.t1550.002
```
Sigma — Potential Pass-the-Hash
```yaml
title: Potential Pass-the-Hash — NTLM Logon Type 3 Anomaly
id: hcw-ntlm-002
status: experimental
description: Network logon using NTLM from a workstation
             to a server it has no business accessing
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4624
    LogonType: 3
    AuthenticationPackageName: 'NTLM'
  filter_normal:
    IpAddress|startswith:
      - '10.10.1.'   # adjust to your known admin subnets
  condition: selection and not filter_normal
falsepositives:
  - Legitimate admin tools using NTLM
level: high
tags:
  - attack.lateral_movement
  - attack.t1550.002
```
---
Quick Reference — NTLM Error Codes
Error Code	Meaning	SOC Action
`0x0`	Success	Baseline normal
`0xC000006A`	Wrong password	Alert if repeated
`0xC0000064`	Username doesn't exist	Possible enumeration
`0xC000006D`	Generic auth failure	Investigate source
`0xC0000234`	Account locked out	Alert immediately
`0xC0000072`	Account disabled	Alert — unusual
`0xC000006F`	Outside logon hours	Alert
`0xC0000193`	Account expired	Investigate
---
Related Files in This Repo
`docs/01-authentication/kerberos-flow.md` — Kerberos deep dive
`docs/01-authentication/kerberos-vs-ntlm.md` — Side-by-side comparison
`docs/01-authentication/logon-types.md` — All logon types explained
`docs/03-attacks/pass-the-hash.md` — Full PtH attack analysis
`scripts/Get-AuthEvents.ps1` — Pull and correlate NTLM events
`sigma/hcw-ntlm-001.yml` — Unusual source detection rule
`sigma/hcw-ntlm-002.yml` — Pass-the-hash detection rule
---
Part of HCW-ActiveDirectory — by hercyberworld
