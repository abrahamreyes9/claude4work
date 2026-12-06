# IAM Daily Threat Intelligence Brief — Run Log

- **Run timestamp (UTC):** 2026-12-06 20:04
- **Run timestamp (local time):** 2026-12-07 07:03 (Mon)
- **Primary 24h window:** 2026-12-05 20:04 UTC → 2026-12-06 20:04 UTC
- **Window actually used for story selection:** ~48–72h (widened, see Notes)
- **Working dir:** `/home/claude/feeds`

## Feed processing summary

16 feeds attempted in parallel via `curl`. Of the priority list:

| Feed | Status | Items parsed |
|---|---|---|
| CISA KEV (JSON) | ok (1.9 MB) | 1,814 total; 3 added in 72h |
| MSRC feed (`msrc.microsoft.com/blog/feed`) | returned HTML — stale URL | 0 |
| **MSRC alt (`api.msrc.microsoft.com/update-guide/rss`)** | ok (3.0 MB) | 5,462 (CVE DB feed) |
| Microsoft Security Blog | ok | 10 |
| Microsoft Entra Blog (`techcommunity`) | returned HTML (SPA) | 0 |
| Microsoft Entra Blog alt | returned "Resource Not Found" RSS | 0 |
| Okta Blog | returned 404 HTML | 0 |
| AWS Security Blog | ok | 20 |
| BleepingComputer | ok | 15 |
| The Hacker News | ok | 50 |
| SecurityWeek | ok | 10 |
| The Record | ok | 5 |
| Dark Reading | ok | 50 |
| CyberScoop | ok | 10 |
| Palo Alto Unit 42 | ok | 15 |
| Cisco Talos | ok | 15 |
| Wiz | ok | 741 |
| Rapid7 | ok | 20 |
| Krebs on Security (added) | ok | 10 |
| CISA all advisories | 403 Access Denied | 0 |

**Working feeds:** 15 (including 2 alt URLs added).
**Dead endpoints:** Original MSRC blog feed, both Entra blog feed URLs, Okta blog feed, CISA all-advisories XML. These are feed-URL issues, not transient — the original sources have either moved behind SPA rendering or returned error pages. Follow-up suggested in Limitations below.

## Pipeline counts

- Total items parsed across all feeds: **6,473**
- Items in 24h UTC window: **25**
- Items in 48h UTC window: **44**
- Items in 72h UTC window: **88**
- IAM-relevant unique (after dedupe), 24h: **0**
- IAM-relevant unique (after dedupe), 48h: **2**
- IAM-relevant unique (after dedupe), 72h: **9**
- KEV additions in 72h: **3** (all IAM-relevant)

## Selected stories

| # | Severity | Title | Published (UTC) | Primary source |
|---|---|---|---|---|
| 1 | 🔴 CRITICAL | CISA KEV — PingIDM x2 + Azure APIM, active exploitation | 2026-12-04 (KEV) / 2026-12-05 05:51 (coverage) | CISA KEV + The Hacker News |
| 2 | 🟠 HIGH | AWS IAM agent & workload identity (preview) | 2026-12-04 18:03 | AWS Security Blog |
| 3 | 🟠 HIGH | FBI/CISA: autonomous AI attacking CI, 2,250+ tenants via ConnectWise | 2026-12-05 17:28 | The Hacker News |
| 4 | 🟡 MEDIUM | Alibaba Cloud CLI reverse-prompt-injection pattern | 2026-12-04 11:36 | The Hacker News |
| 5 | 🟡 MEDIUM | F5 to acquire Zenity ~US$700M | 2026-12-04 08:54 | SecurityWeek + CyberScoop |

## Verification notes

- **CVE-2026-139934 (Azure APIM Classic, CVSS 9.8):** Fix date (Nov 19, 2026), affected tier (Classic only — v2 and Consumption not affected), credential-rotation requirement, and KEV due date (Dec 7, 2026) all confirmed via Hacker News coverage sourced from Microsoft and CISA. Norway NSA energy-sector targeting attributed in text. **High confidence.**
- **CVE-2026-80325 / CVE-2026-80326 (PingIDM, CVSS 9.3 each):** Technical descriptions confirmed via Hacker News. Patch availability and specific fixed versions **not published** in the source — brief instructs the reader to confirm directly with Ping Identity support. **Qualified claim.**
- **AWS IAM agent & workload identity:** Fully verified against AWS's own launch blog (SPIFFE format, JWT-SVID 1h max, X.509-SVID 1–12h, EKS + Bedrock AgentCore scope, OIDC discovery doc, no additional charge in commercial Regions, `aws:OriginIdentity/Subject` + `aws:OriginIdentity/Issuer` requirement). **High confidence.**
- **FBI/CISA autonomous AI advisory:** Framework names (ARTEX, Cairn, PentAGI, HexStrike, Cyber Strike AI), 2,250+ tenant figure, three-hour tempo, and ConnectWise supply-chain context all sourced from Hacker News reporting that cites CISA and Microsoft. Attribution to China-aligned group per Microsoft. **High confidence.**
- **Alibaba Cloud prompt-injection:** Developer report, Alibaba response, and data-exfiltration targets confirmed via Hacker News. **No confirmed exfiltration — brief qualifies this.** The article notes no advisory, no fixed tool version, and other users could not reproduce. **Qualified claim.**
- **F5/Zenity acquisition:** Price (~US$700M), prior buys (CalypsoAI ~$180M, SurePath AI ~$50M), and strategic context confirmed via SecurityWeek and CyberScoop. Deal subject to customary closing conditions. **High confidence.**

## Limitations / Qualifications

1. **Window widening:** Primary 24h window produced zero qualifying IAM items — a Sunday-UTC news trough. Brief uses a 48–72h window and discloses this in-document and in the header footer. No story selected is older than 72h.
2. **PingIDM patch specifics not public:** CISA advisory does not list fixed versions. The reader should confirm via Ping support rather than treating any forum/third-party version number as authoritative.
3. **Dead feed URLs:** MSRC blog feed and all Entra Blog RSS URLs returned HTML/404. The alternate MSRC Update Guide RSS (`api.msrc.microsoft.com/update-guide/rss`) works and should replace the prompt's current `msrc.microsoft.com/blog/feed`. Suggest refreshing the Entra source to the current Microsoft Tech Community URL or dropping it. These are configuration items for the next brief revision.
4. **Wiz feed oversize (741 items):** Parsed cleanly but worth noting; the feed includes all historical posts, only recent ones were in the 72h window. No action needed.
5. **No IoCs published** by CISA, Microsoft, or Ping Identity for the KEV adds — brief flags this.
6. **No reproduction** of the Alibaba Cloud prompt-injection by other users and no formal advisory or fixed version — brief qualifies as a "pattern" case study, not a confirmed persistent vuln.

## Delivery

- HTML: `/home/claude/iam-daily-brief-2026-12-07.html`
- Text: `/home/claude/iam-daily-brief-2026-12-07.txt`
- Run log: `/home/claude/iam-daily-brief-2026-12-07-run-log.md`
- Outlook draft: prepared in Drafts (not sent)
