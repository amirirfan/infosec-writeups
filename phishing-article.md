# Phishing Analysis: "Confirm your Preferred Contact Details"

## 1. Summary
- **Received:** 3 Dec 2026, 04:20 UTC (12:20 PM MYT)
- **Type:** Email (plain text)
- **Subject:** Confirm your Preferred Contact Details
- **Target:** Corporate Microsoft 365 mailbox (recipient redacted)
- **Verdict:** Suspicious, likely phishing. Microsoft EOP classified it as `HPHISH` (high confidence phishing).
- **Overview:** Sent from a free Gmail account whose display name looks like a real person's. The body asks the recipient to reply with their preferred phone number or email, claiming an "internal contact list" update. This is reply-based phishing / information gathering, likely aimed at harvesting personal contact details for follow-up attacks.

## 2. Email Header Analysis

### 2.1 Sender identity
| Field | Value |
|-------|-------|
| From (display name) | [redacted] |
| From (address) | madauummijy1[@]gmail[.]com |
| Return-Path | madauummijy1[@]gmail[.]com |
| Reply-To | None |
| To | [REDACTED] |
| Message-ID | `<6b10ee0a.ef5eb8fa.399bfb.79a0@mx.google.com>` |

The display name looks like a real person, but the actual address is random-looking and has no connection to any organization.

### 2.2 Authentication
| Check | Result | Detail |
|-------|--------|--------|
| SPF | Pass | gmail.com, Google IP 2a00:1450:4864:31::9 |
| DKIM | Pass | d=gmail.com, selector 20260707 |
| DMARC | Pass | action=none, header.from=gmail.com |
| CompAuth | Pass | reason=100 |

**Key point:** every check passes, but that only proves the email really was sent through Gmail, not that it is legitimate. The attacker used a genuine Gmail account, so authentication passes naturally. This is why "SPF/DKIM pass" should never be treated as a safety verdict on its own.

### 2.3 Microsoft verdict (X-Forefront-Antispam-Report)
| Field | Value | Meaning |
|-------|-------|---------|
| CAT | HPHISH | High confidence phishing |
| SFV | SPM | Marked as spam by filter |
| SCL | 8 | High spam confidence (scale 0-9) |
| SFTY | 9.25 | Phishing safety-tip level (verify exact meaning in Microsoft docs) |
| DIR | INB | Inbound |
| AtpMessageProperties | SA\|SL | Safe Attachments + Safe Links active |

### 2.4 Received chain (read bottom to top)
| Hop | From | To | Time (UTC) |
|-----|------|----|------------|
| 1 | Client `[192.168.26.156]` / **102.217.186[.]181** | smtp.gmail.com (ESMTPSA, TLS 1.3) | 04:20:26 |
| 2 | mail-wm2-x09.google.com (2a00:1450:4864:31::9) | Microsoft EOP | 04:20:29 |
| 3 | EOP frontend | Mailbox server | 04:20:30 |

- Total transit time is about 4 seconds, with no unusual delays.
- Hop 1 uses **ESMTPSA**, meaning the sender authenticated to Gmail SMTP. This is not spoofing; the sender controls the Gmail account.
- `192.168.26.156` is a private RFC1918 address (the sender's internal network) and cannot be looked up.
- `102.217.186[.]181` is the sender's public IP. The 102.0.0.0/8 block is allocated to AFRINIC, but **ASN and country must be confirmed** via whois.

### 2.5 Timestamp consistency
- Date header: 02 Dec 2026 20:20:26 PST = 03 Dec 04:20:26 UTC
- DKIM `t=1796271627` = 03 Dec 2026 04:20:27 UTC
- Consistent, with no sign of timestamp manipulation.

## 3. Body & Social Engineering
### 3.1 Body (paraphrased, personal details redacted)
A short plain-text message that greets the recipient by first name, asks them to reply with their **preferred contact number or email**, and explains that the sender is "updating our internal contact list for easier communication". It is signed with a person's full name only, with no job title, company name, department, or phone number.

![Email as displayed in the inbox](images/email-body-redacted.png)
*(Screenshot with recipient details redacted.)*

### 3.2 Observations
| Element | Observation |
|---------|-------------|
| Greeting | Uses the recipient's first name, so the attacker knows at least the name tied to the mailbox (likely from a leaked list, LinkedIn, or the email format). |
| Pretext | "Updating our internal contact list" is a routine admin request that sounds low-risk and plausible. |
| Call to action | Reply with a phone number or email. No link, no attachment. |
| Urgency | None. A low-pressure tone is deliberate and helps it feel normal. |
| Signature | Name only. No title, company, or contact details, which a real internal request would normally include. |
| Language | Slightly odd phrasing ("I hope you're doing well today?" ends with a question mark) and an em dash. Minor, but out of place for an internal message. |
| Claim vs. reality | Claims to be internal, but was sent from a free Gmail account. |

### 3.3 Likely goal
- **Harvest personal phone numbers and personal email addresses.** These can be used for follow-up attacks outside corporate controls: smishing, WhatsApp scams, vishing, and phishing to a personal inbox that has no enterprise filtering.
- **Confirm the mailbox is live and the recipient responds**, which marks them as a good target.
- **Start a conversation** that can later be escalated with a link, attachment, or payment/credential request.

The absence of links and attachments is why this type of email often slips past filters and why users find it harmless. Here, Microsoft still flagged it as `HPHISH`.

## 4. IOCs
| Type | Value (defanged) | Notes |
|------|------------------|-------|
| Email | madauummijy1[@]gmail[.]com | Sender / Return-Path |
| IP | 102[.]217[.]186[.]181 | Client IP that authenticated to Gmail SMTP (ASN/country: TBC) |
| Subject | Confirm your Preferred Contact Details | |
| Message-ID | `<6b10ee0a.ef5eb8fa.399bfb.79a0@mx.google.com>` | |

## 5. MITRE ATT&CK Mapping
| Technique | ID | Relevance |
|-----------|----|-----------|
| Phishing for Information | T1598 | Reply-based request for phone number / email |
| Establish Accounts: Email Accounts | T1585.002 | Attacker-controlled free Gmail account |

## 6. Detection & Mitigation

**Defender KQL: hunt for the sender**
```kql
EmailEvents
| where SenderFromAddress =~ "madauummijy1@gmail.com"
| project Timestamp, NetworkMessageId, RecipientEmailAddress, Subject,
          ThreatTypes, DetectionMethods, DeliveryAction, DeliveryLocation
```

**Recommendations**
- Block the sender address and review whether other users received the same message.
- Consider a mail flow rule that flags external emails where the display name matches an internal employee.
- Enable and encourage use of the *Report Phishing* button.
- Do not rely on SPF/DKIM/DMARC pass as a trust signal for free-mail providers.

## 7. Awareness: Key Takeaways for Staff

### What happened?
An email with the subject *"Confirm your Preferred Contact Details"* reached a corporate mailbox. It greeted the recipient by first name and asked them to reply with their preferred phone number or email because "we're updating our internal contact list". The sender's name looked like a real person, but the address was a random free Gmail account.

### Why is it dangerous?
Even a harmless-looking email can be used to:
- Collect your personal phone number and email, which can be used for WhatsApp/SMS scams and phishing outside company protections.
- Confirm that your mailbox is active, which adds you to target lists.
- Start a conversation, after which the attacker sends a malicious link or a more dangerous request.
- Collect personal information for follow-up attacks.

### Red flags
1. **A person's name but a random Gmail address.** Real colleagues use company email.
2. **Generic subject** with no context related to your work.
3. **Claims to be "internal" but comes from Gmail.**
4. **Asks for personal contact details** by email. HR or IT would use official systems, not a free email account.
5. **No job title, company, or contact details** in the signature.
6. **Uses your first name** to feel personal. Attackers can get names easily, so a greeting is not proof of legitimacy.

### Important fact
This email **passed** SPF, DKIM, and DMARC. That means it was genuinely sent from a real Gmail account, but it does **not** mean the email is safe. Attackers use real accounts too. Microsoft's filters still flagged it as high confidence phishing, but staff should not depend on filters alone.

### What to do
- **Do not reply, click, or open attachments.**
- Check the actual sender address, not just the display name.
- If it appears to come from someone you know, **verify through another channel** (phone, Teams).
- **Report** it to IT/Security using the *Report Phishing* button.
- Already replied or clicked? **Tell IT immediately** and change your password.

> **Stop. Check. Report.**

## 8. Reporting
- **NSRC:** 997 (Malaysia National Scam Response Centre)
- **MCMC:** report via the official MCMC complaint channels
- **Google:** report the Gmail account via Google's abuse form
- **Internal:** forward to your SOC / IT Security team

## 9. Tools Used
- Manual email header analysis
- Microsoft EOP header fields (X-Forefront-Antispam-Report)
- *To add:* whois, AbuseIPDB, VirusTotal, URLScan.io

## 10. Lessons Learned
- Authentication passing is not a safety verdict.
- Display name versus actual address is the quickest check for staff.
- Low-effort "confirmation" emails are often the first step of a longer attack.
- Emails with no link or attachment can still be phishing. The payload here is the information the victim gives away.

---
*Personal details, recipient address, and tenant identifiers have been redacted. All indicators are defanged.*
