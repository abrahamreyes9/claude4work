# IAM Daily Threat Intelligence Brief — Migration Pack

Everything needed to recreate the daily IAM brief in another Claude environment.

## Contents

| Path | What it is |
|---|---|
| `PROMPT.md` | The full agent prompt. This is what makes the output match. |
| `scripts/fetch_feeds.sh` | Downloads all 15 working feeds + CISA KEV in parallel. |
| `scripts/parse_feeds.py` | Parses feeds, filters to 24/48/72h, IAM keyword scoring, KEV extraction, writes `feeds/candidates.json`. |
| `examples/iam-daily-brief-2026-12-07.html` | Reference HTML output (the exact template/CSS to copy). |
| `examples/iam-daily-brief-2026-12-07.txt` | Reference plain-text fallback. |
| `examples/iam-daily-brief-2026-12-07-run-log.md` | Reference run log. |

## How to import at work

1. Unzip, then in your work Claude start a new chat/project and upload everything (or just `PROMPT.md` + `examples/` + `scripts/`).
2. Fill in the placeholders in `PROMPT.md`, then paste the **Kickoff prompt** below (or paste `PROMPT.md` directly).
3. For a recurring run, save the same prompt as a scheduled task.

## Kickoff prompt (copy/paste)

```
Run the IAM Daily Threat Intelligence Brief exactly as specified in the attached PROMPT.md.

- Use scripts/fetch_feeds.sh and scripts/parse_feeds.py (set FEED_DIR=./feeds) to pull and rank sources.
- Use examples/iam-daily-brief-2026-12-07.html as the exact HTML template: same structure, inline CSS, colours, section order, and tone. Only the content changes.
- Use the .txt and run-log examples as the format for the fallback and run log.
- Verify every selected story against its source page before writing it up. Do not invent CVEs, CVSS scores, KEV status, or links.
- Save outputs as iam-daily-brief-<YYYY-MM-DD>.html / .txt / -run-log.md.
- Create an Outlook DRAFT only (never send). Do not use Gmail. If no Outlook tool is available, save an .eml file with X-Unsent: 1 that opens as an Outlook draft.
- Reply with subject line, story count, critical count, feed summary, and any limitations.
```

## Things to check at work

- **Network access:** the sandbox needs outbound HTTPS to the feed domains. If your work environment blocks them, the fetch step will return empty files; ask IT to allowlist, or paste in the articles manually.
- **Outlook:** connect the Microsoft 365 / Outlook connector in work Claude so it can create drafts in your mailbox. If you don't, the brief is saved as an `.eml` file that opens in Outlook as an unsent draft. Set `<RECIPIENT_EMAILS>` in `PROMPT.md` to work addresses.
- **Python 3** is needed for `parse_feeds.py` (standard library only, no installs).
- **Dead feeds:** MSRC blog, Entra blog, Okta blog and CISA all-advisories XML did not work on the Dec 7 2026 run. See `PROMPT.md` for details.
- **Placeholders:** fill in the Configuration table at the top of `PROMPT.md` (reader, role, organisation, stakeholders, recipients). The examples use generic wording such as "your manager" and "security leadership".
