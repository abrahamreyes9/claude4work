# claude4work

A staging area for Claude prompts, skills, scripts and templates.

## Purpose

I build and test things here with my personal Claude. When something works, I move it into my Claude at work and reuse the artifacts there, without rebuilding from scratch.

The workflow:

1. **Develop** a project in its own folder with personal Claude.
2. **Test** it until the output is reliable.
3. **Package** it: the prompt, scripts, example outputs, and a README with import steps.
4. **Migrate** it by downloading the folder (or cloning the repo), uploading it to work Claude, and following the folder's README.

## Rules for this repo

This repo is **public**. Everything in it must be generic:

- No personal data: no names, email addresses, phone numbers or usernames.
- No employer or client names, and no internal system names, tenant IDs or URLs.
- No secrets: API keys, tokens and credentials stay out.
- Use placeholders such as `<ORGANISATION>`, `<READER_NAME>` and `<RECIPIENT_EMAILS>`, and fill them in only inside the work environment.

## Projects

| Folder | What it does |
|---|---|
| [`iam-brief-migration/`](iam-brief-migration/) | Daily IAM threat-intelligence brief. It pulls security RSS feeds and the CISA KEV catalog, ranks identity-related stories, and produces an email-ready HTML brief with actions for Entra ID, AD and IGA environments. |

## Adding a new project

1. Create a folder: `<project-name>/`.
2. Include a `README.md` covering what it does, what's inside, how to import it at work, and what to check there (network access, connectors, placeholders).
3. Search for PII and company references before committing.
