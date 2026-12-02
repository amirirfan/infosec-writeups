# Anatomy of a Ransomware Attack: From Initial Access to Impact

*Author: Amir Irfan Azri| Date: 2nd December 2026 | All rights reserved*

Ransomware is no longer a single malicious binary. Modern campaigns are multi-stage intrusions where encryption is the *last* step, often days or weeks after the attacker first gets in. This article breaks down the typical attack chain, how the encryption works, where defenders can break it, and what a real incident looked like from the inside. Sources are linked inline and listed at the end.

## 1. The Attack Chain

| Stage | What happens | MITRE ATT&CK |
|---|---|---|
| Initial access | Phishing, exposed RDP/VPN, unpatched edge devices, stolen credentials | [T1566](https://attack.mitre.org/techniques/T1566/), [T1133](https://attack.mitre.org/techniques/T1133/), [T1078](https://attack.mitre.org/techniques/T1078/) |
| Execution & persistence | Loaders, scheduled tasks, remote tools | [T1053](https://attack.mitre.org/techniques/T1053/), [T1219](https://attack.mitre.org/techniques/T1219/) |
| Privilege escalation | Credential dumping, abusing misconfigured AD | [T1003.001](https://attack.mitre.org/techniques/T1003/001/), [T1484](https://attack.mitre.org/techniques/T1484/) |
| Lateral movement | RDP, SMB, PsExec, WMI | [T1021](https://attack.mitre.org/techniques/T1021/) |
| Exfiltration | Data staged and uploaded to attacker infrastructure | [T1567](https://attack.mitre.org/techniques/T1567/) |
| Impact | Backups destroyed, files encrypted, ransom note dropped | [T1490](https://attack.mitre.org/techniques/T1490/), [T1486](https://attack.mitre.org/techniques/T1486/) |

CISA's [#StopRansomware Guide](https://www.cisa.gov/stopransomware/ransomware-guide) groups prevention advice by the most common initial access vectors: internet-facing vulnerabilities, compromised credentials, phishing, and precursor malware infections ([CIS summary](https://www.cisecurity.org/insights/white-papers/security-primer-ransomware)).

Exfiltration enables **double extortion**: the attacker both encrypts systems and threatens to leak stolen data, so restoring from backup does not end the pressure. CISA notes that some actors skip encryption entirely and extort using stolen data alone ([CISA guide, via TechTarget](https://www.techtarget.com/cybersecurity/news/366538478/Updated-StopRansomware-Guide-warns-of-shifting-tactics)).

## 2. How the Encryption Works

Most families use **hybrid encryption**:

1. A symmetric key (e.g. AES) encrypts each file, because it is fast.
2. That symmetric key is protected with the attacker's RSA public key, often embedded in the malware or generated per victim.
3. Only the attacker holds the matching private key, so, absent implementation flaws, decryption without it is infeasible ([IEEE Computer Society analysis of WannaCry](https://www.computer.org/publications/tech-news/events/management-in-ransomware)).

MITRE's [Data Encrypted for Impact (T1486)](https://attack.mitre.org/techniques/T1486) page documents this pattern across many families. For example, Conti used a different AES-256 key per file together with a bundled RSA-4096 public key unique to each victim.

Common techniques to maximise damage and speed:

- **Intermittent (partial) encryption.** First seen in the wild with LockFile in 2021 ([Sophos](https://www.sophos.com/it-it/blog/lockfile-ransomwares-box-of-tricks-intermittent-encryption-and-evasion)), it encrypts only parts of each file. It makes damage faster and can evade detection tools that rely on statistical analysis or heavy file I/O ([SentinelLabs](https://next.sentinelone.com/labs/crimeware-trends-ransomware-developers-turn-to-intermittent-encryption-to-evade-detection/)). Some researchers think speed is the main motive and evasion a side effect ([TechTarget](https://www.techtarget.com/cybersecurity/news/252525641/Intermittent-encryption-attacks-Whos-at-risk)).
- **Inhibiting recovery.** Deleting volume shadow copies, removing backup catalogs and disabling recovery features ([T1490](https://attack.mitre.org/techniques/T1490/)). CISA also warns that many variants look for accessible backups to delete or encrypt ([CISA guide](https://www.cisa.gov/stopransomware/ransomware-guide)).
- **Stopping services** such as databases so locked files can be encrypted ([T1489](https://attack.mitre.org/techniques/T1489/)).
- **Targeting virtualisation.** CISA's updated guide specifically warns about VMware ESXi servers ([TechTarget summary](https://www.techtarget.com/cybersecurity/news/366538478/Updated-StopRansomware-Guide-warns-of-shifting-tactics)).

Weak implementations (bad RNG, key reuse, leaked keys) are sometimes decryptable. The [No More Ransom](https://www.nomoreransom.org) project, launched in 2016 by Europol, the Dutch National Police and industry partners, hosts free decryptors, so check it before assuming data is lost ([BleepingComputer](https://www.bleepingcomputer.com/news/security/no-more-ransom-helps-millions-of-ransomware-victims-in-6-years/)).

## 3. Detection Opportunities

Encryption is late in the chain. Earlier signals are easier to catch:

- Unusual RDP/SMB logins, especially off-hours or from new hosts
- Credential dumping against LSASS ([T1003.001](https://attack.mitre.org/techniques/T1003/001/)), for example processes accessing LSASS memory ([Elastic detection rule](https://www.elastic.co/guide/en/security/current/potential-credential-access-via-lsass-memory-dump.html))
- Mass file renames or modifications in a short time
- Shadow copy deletion and backup tampering ([T1490](https://attack.mitre.org/techniques/T1490/)). Note that admins sometimes do this legitimately, so context matters ([Symantec](https://www.security.com/expert-perspectives/detection-gap-mitre-attck-t1490))
- Abnormal amounts of outbound data, which CISA's guide calls out as a signal
- Security tools being disabled

Good telemetry (EDR, centralised logs, DNS and netflow) matters more than any single signature.

## 4. Prevention and Hardening

- **Backups**: keep offline, encrypted copies of critical data and test restores regularly. CISA stresses offline because attackers target reachable backups, and warns that automated cloud sync can overwrite good data with encrypted files ([CISA guide](https://www.cisa.gov/stopransomware/ransomware-guide), [TechTarget](https://www.techtarget.com/cybersecurity/news/366538478/Updated-StopRansomware-Guide-warns-of-shifting-tactics)). The common 3-2-1 rule is a good baseline.
- **Patch internet-facing systems first** (VPNs, firewalls, mail gateways), since they are prime entry points ([CISA guide](https://www.cisa.gov/stopransomware/ransomware-guide)).
- **MFA everywhere**, especially remote access and admin accounts, and prefer phishing-resistant MFA ([CISA advisory AA23-263A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-263a)).
- **Don't expose RDP or VPN carelessly.** Play ransomware actors, for example, have used external-facing RDP and VPN for initial access ([CISA advisory AA23-352A](https://cisa.gov/news-events/cybersecurity-advisories/aa23-352a)).
- **Least privilege** and a tiered admin model to limit the impact of credential theft
- **Network segmentation** to slow lateral movement
- **Application allowlisting** and disabling macros from the internet
- **Egress filtering** to make exfiltration harder

## 5. If You're Hit

1. Isolate affected hosts from the network (consider keeping them powered on if you need memory forensics)
2. Preserve logs and evidence
3. Identify the entry point and scope before restoring, or you risk being re-encrypted
4. Rotate credentials, including privileged and service accounts
5. Restore from clean backups
6. Report the incident. In Malaysia, report to [MyCERT's Cyber999](https://www.mycert.org.my/) ([channels listed by Malay Mail](https://www.malaymail.com/news/malaysia/2021/06/02/minister-4615-cybersecurity-incidents-reported-in-malaysia-from-jan-may/1979083)), and consider legal and notification obligations

CISA's guide also includes a full [response checklist](https://www.cisa.gov/stopransomware/ransomware-guide). On paying: payment does not guarantee a smooth recovery. Colonial Pipeline paid, yet the decryption tool reportedly worked too slowly and the company restored from its own backups ([BankInfoSecurity](https://www.bankinfosecurity.com/hackers-used-compromised-password-to-get-into-colonial-pipeline-a-16819)).

## 6. Case Studies

**WannaCry (2017).** A worm that spread over the network by exploiting the SMBv1 flaw fixed in Microsoft bulletin MS17-010 ([CISA TA17-132A](https://www.cisa.gov/ncas/alerts/TA17-132A)). Microsoft had released that patch on March 14, 2017, a month before the exploit leaked, and systems with it applied were not vulnerable ([CERT-EU](https://www.cert.europa.eu/publications/security-advisories/2017-012/markdown), [MS-ISAC](https://cisecurity.org/ms-isac/cyber-alert-wannacry-ransomware)).

**Colonial Pipeline (2021).** The company's CEO told a Senate committee the attack began with a legacy VPN account protected by only a single factor, and that it still did not know how the attackers got the password ([Dark Reading](https://www.darkreading.com/attacks-breaches/colonial-pipeline-ceo-ransomware-attack-started-via-pilfered-legacy-vpn-account)). Mandiant said the password appeared in a batch of leaked credentials, suggesting it may have been reused elsewhere ([TechTarget](https://www.techtarget.com/searchsecurity/news/252502216/Mandiant-Compromised-Colonial-Pipeline-password-was-reused)). Investigators traced the earliest activity to April 29, at least eight days before the ransomware hit on May 7 ([Sophos](https://www.sophos.com/en-us/blog/what-it-security-teams-can-learn-from-the-colonial-pipeline-ransomware-attack?cmp=30726)). Colonial shut down its pipeline as a precaution ([BankInfoSecurity](https://www.bankinfosecurity.com/hackers-used-compromised-password-to-get-into-colonial-pipeline-a-16819)).

Both show the same lesson: basic hygiene would have prevented or limited the damage.

## 7. My Experience

*Details have been generalised to protect the organisation.*

I experienced a ransomware incident first-hand. The first sign was a **sudden network interruption**, followed by a **ransom note on the server desktop**. By the time we noticed, the attacker had been inside long enough to prepare.

### How they got in

The initial access came through the **account of a senior executive**. The exact method of compromise was **not conclusively determined**, which is common in real incidents where logs are incomplete or attackers clean up after themselves. Likely vectors include phishing or credential theft ([T1566](https://attack.mitre.org/techniques/T1566/), [T1078](https://attack.mitre.org/techniques/T1078/)).

From that foothold, the attacker escalated privileges using **Mimikatz** to dump credentials from memory ([T1003.001](https://attack.mitre.org/techniques/T1003/001/)), moved laterally, and reached the server with high privileges.

**Takeaway:** the root cause was not one person's mistake. It was a system where a single compromised account could lead to server-level access.

### What I did

1. **Isolated the environment immediately** by physically unplugging all network cables. This stopped lateral movement and any further data exfiltration, and kept machines powered on to preserve volatile evidence.
2. **Reset all credentials**, including user, privileged, and service accounts. Since Mimikatz had been used, we assumed every credential that touched the affected systems was compromised.
3. **Cleaned the endpoints in place** to remove attacker tooling and persistence. This was faster and less disruptive than reimaging, but it carries risk: it is difficult to prove that every persistence mechanism (scheduled tasks, services, registry run keys, rogue accounts) was found and removed.
4. **Scanned the backups before restoring.** This confirmed the backup data was clean and predated the intrusion. Restoration only happened after credentials were reset and the environment was contained, so the restored systems would not be re-compromised.
5. **Reported the incident to the relevant authorities** while the response was under way, rather than waiting until everything was resolved.

### What I learned

- The network drop was likely the encryption and service tampering stage, so the real intrusion started **much earlier**.
- Credential theft is what turned a single foothold into a full compromise.
- Detection should have focused on pre-encryption signals, not the ransom note.
- Gaps in logging made it impossible to pinpoint the entry method. Centralised, long-retention logs are as important as prevention.
- Physical isolation worked, but it was a manual, last-minute response. Network segmentation and automated host isolation (via EDR) would have contained the attack faster and with less disruption.
- Credential reset has to assume full compromise. After credential dumping, resetting only the known-affected accounts is not enough.
- Cleaning in place is a trade-off. For machines that handled compromised privileged credentials, reimaging from a known-good image is the safer default, because you can't be certain you removed everything.
- After cleanup, continued monitoring for reinfection or attacker return is essential.
- Scanning backups before restoring is essential. Attackers are often inside for days or weeks, so a recent backup is not automatically a clean one.

### What I changed

- **Started deploying Microsoft Intune (MDM)** to manage endpoints centrally rather than cleaning machines one by one. [Add: what you manage with it, e.g. compliance policies, patching, security baselines, device encryption.] Intune can also push hardening settings such as Credential Guard through endpoint security policies ([Microsoft Learn](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/configure)).
- **Conditional Access with Intune app protection (MAM) for BYOD**: personal devices can reach company apps and data only through apps that have an Intune app protection policy applied ([Microsoft Learn](https://learn.microsoft.com/azure/active-directory/conditional-access/require-managed-devices)). MAM works on devices that are not fully managed, so company data stays protected on personal phones without enrolling the whole device ([Microsoft Learn](https://docs.azure.cn/en-us/entra/identity/conditional-access/policy-all-users-windows-app-protection)). Together with the company-devices-only rule for the internal network, personal devices get app-level access to company data but never network-level access.
- **Admins now reach servers only through a dedicated management console**, instead of logging in from their everyday machines. Mimikatz harvests credentials from the memory of machines an account has logged into, so keeping privileged logins off regular endpoints limits what a single compromised workstation can expose.
- **Registered MAC addresses on the network**, so unknown devices can't simply plug in and connect.
- **Company-managed devices only on the internal network.** Personal and unmanaged devices no longer get internal access, which shrinks the attack surface and ties network access to devices we can actually manage and monitor.
- **Ran cyber hygiene awareness sessions** for staff after the incident. Technical controls limit the damage from a single mistake, while awareness helps people spot and report problems earlier.


**What I'd do next:** MAC registration is a useful speed bump, but MAC addresses can be spoofed, so it is not strong authentication. Certificate-based 802.1X network access control, combined with Intune device compliance, would be a stronger next step.

## Conclusion

Ransomware succeeds through ordinary gaps: weak credentials, unpatched systems, flat networks, and untested backups. Defenders have many chances to interrupt the chain before encryption begins, and the best time to find them is before an incident, not during one.

## References

**Guidance and advisories**
- CISA, [#StopRansomware Guide](https://www.cisa.gov/stopransomware/ransomware-guide)
- CISA, [Play Ransomware advisory AA23-352A](https://cisa.gov/news-events/cybersecurity-advisories/aa23-352a)
- CISA, [Snatch Ransomware advisory AA23-263A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-263a)
- CIS, [Security Primer: Ransomware](https://www.cisecurity.org/insights/white-papers/security-primer-ransomware)
- No More Ransom: https://www.nomoreransom.org
- MyCERT / Cyber999: https://www.mycert.org.my/

**MITRE ATT&CK**
- [T1003.001 LSASS Memory](https://attack.mitre.org/techniques/T1003/001/)
- [T1486 Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486)
- [T1490 Inhibit System Recovery](https://attack.mitre.org/techniques/T1490/)
- [T1133 External Remote Services](https://attack.mitre.org/techniques/T1133/) and the [ATT&CK matrix](https://attack.mitre.org)

**Case studies**
- CISA, [Alert TA17-132A: WannaCry](https://www.cisa.gov/ncas/alerts/TA17-132A)
- CERT-EU, [Security Advisory 2017-012](https://www.cert.europa.eu/publications/security-advisories/2017-012/markdown)
- MS-ISAC, [WannaCry cyber alert](https://cisecurity.org/ms-isac/cyber-alert-wannacry-ransomware)
- Dark Reading, [Colonial Pipeline CEO testimony](https://www.darkreading.com/attacks-breaches/colonial-pipeline-ceo-ransomware-attack-started-via-pilfered-legacy-vpn-account)
- TechTarget, [Mandiant: Colonial password was reused](https://www.techtarget.com/searchsecurity/news/252502216/Mandiant-Compromised-Colonial-Pipeline-password-was-reused)
- BankInfoSecurity, [Colonial attackers used compromised VPN credentials](https://www.bankinfosecurity.com/hackers-used-compromised-password-to-get-into-colonial-pipeline-a-16819)
- Sophos, [What IT security teams can learn from Colonial Pipeline](https://www.sophos.com/en-us/blog/what-it-security-teams-can-learn-from-the-colonial-pipeline-ransomware-attack?cmp=30726)

**Encryption and evasion**
- IEEE Computer Society, [Hybrid encryption in ransomware](https://www.computer.org/publications/tech-news/events/management-in-ransomware)
- Sophos, [LockFile and intermittent encryption](https://www.sophos.com/it-it/blog/lockfile-ransomwares-box-of-tricks-intermittent-encryption-and-evasion)
- SentinelLabs, [Intermittent encryption trend](https://next.sentinelone.com/labs/crimeware-trends-ransomware-developers-turn-to-intermittent-encryption-to-evade-detection/)
- TechTarget, [Intermittent encryption: who's at risk?](https://www.techtarget.com/cybersecurity/news/252525641/Intermittent-encryption-attacks-Whos-at-risk)
- TechTarget, [Updated StopRansomware Guide](https://www.techtarget.com/cybersecurity/news/366538478/Updated-StopRansomware-Guide-warns-of-shifting-tactics)

**Windows credential protection**
- Microsoft Learn, [Configure added LSA protection](https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection)
- Microsoft Learn, [How Credential Guard works](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/how-it-works)
- Microsoft, [Credential Guard and HVCI blog](https://techcommunity.microsoft.com/t5/windows-it-pro-blog/comprehensive-protection-for-your-credentials-with-credential/ba-p/765314)
- Elastic, [LSASS memory dump detection rule](https://www.elastic.co/guide/en/security/current/potential-credential-access-via-lsass-memory-dump.html)
- Microsoft Learn, [Conditional Access: require managed devices and app protection policy](https://learn.microsoft.com/azure/active-directory/conditional-access/require-managed-devices)
