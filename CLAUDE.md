# SOC Portfolio — project rules

## Layout
- Public GitHub repo of SOC Analyst projects. Each project lives in its own folder (e.g. `login-analyzer/`) with its own README, `.gitignore`, `output/` and `dashboard/`.
- The root `README.md` has a projects table; add a row for every new project.

## Code
- No external libraries: Python standard library only, plus the built-in Windows `wevtutil` tool. No `requirements.txt`, no pip installs. (The dashboard loads Chart.js from a CDN; no build step.)
- `--sample` runs on the bundled fictional data (`sample_events.xml`). Running without it reads the machine's real Security log (needs Administrator).

## Data and privacy
- Fictional data happens on the machine `WS-01`. All names and SIDs are made up, and every IP comes from the RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
- Reports from the real machine (CSV/JSON) go to `output/` only. `output/` and `*live*` files are excluded by the root `.gitignore` (for every project) and by each project's own `.gitignore`.
- Never write real-machine data inside `dashboard/`. It is published, so it may only hold sample results. Keep the guard in `export_json()` that enforces this.

## JSON format (as in login-analyzer)
`build_results()` in `login_analyzer.py` defines it. Reuse it for new projects and bump `schema_version` when it changes.
```
{
  "schema_version": 1,
  "source": "sample" | "live",
  "period":  { "start": ISO-8601, "end": ISO-8601 },
  "summary": { "events", "alerts",
               "events_by_status": {normal, attention, critical},
               "alerts_by_status": {normal, attention, critical} },
  "events": [ { id, event_id, name, category, status, time, user, actor, domain,
                source, workstation, logon_type, logon_type_name, failure_code,
                failure_reason, group, is_admin_group, target_server, alert_ids[] } ],
  "alerts": [ { id, kind, severity, status, title, time, time_end, duration_seconds,
                source, actor, users[], count, mitre[{id, name, url}], event_ids[], details[] } ]
}
```
The top-level keys, `summary` and `alerts` are the same in every project. The fields inside `events` are project-specific (e.g. process-analyzer uses `process`, `command_line`, `decoded_command`, `parent`, `pid`), but every event keeps `id`, `event_id`, `name`, `category`, `status`, `time`, `user` and `alert_ids`.
Status is always `normal` / `attention` / `critical`. Severity is `CRITICAL` / `HIGH` / `MEDIUM`, and only MEDIUM maps to `attention`.

## Dashboard
- Arabic, right-to-left, mobile-friendly, written for non-technical readers.
- Colours: 🟢 green = normal, 🟡 yellow = attention, 🔴 red = critical.
- Every card answers three questions: what happened, is it dangerous and why, and what to do. Technical details (event ID, MITRE, time, source) stay collapsed under the card.

## READMEs
- Write them in English. Every project README uses the same sections as `login-analyzer/README.md`: intro + demo link + screenshot, Events it reads, Detections (with MITRE ATT&CK), Usage, Dashboard, Sample scenario, What I learned, Privacy.

## Before any push to GitHub
1. Run a full privacy check. Run `git status` and `git ls-files`. Make sure nothing from `output/`, no `*live*` file, no `.venv/` and no `.idea/` is tracked or staged. Grep the staged files for real usernames, hostnames, emails, and any IP outside RFC 5737 or loopback. Check screenshots too.
2. Show the results and **ask the user before pushing**. Never push without explicit approval.
3. Commits are under the user's name only: no `Co-Authored-By` or AI attribution lines.

## Exception: soc-grc-platform only
These rules override the ones above **only inside `soc-grc-platform/`**. Every other project keeps the rules above unchanged.
- External libraries are allowed: Flask, python-dotenv, fpdf2 and uharfbuzz (plus their dependencies). Versions are pinned in `soc-grc-platform/requirements.txt`, and a virtual environment (`.venv/`, never committed) is used.
- The README is bilingual (Arabic + English) and may use its own sections instead of the login-analyzer layout.
- No AI and no external API calls: the SOC <-> GRC translation uses fixed templates and rules only.
- Secrets (`SECRET_KEY`, demo passwords) come from environment variables only; `.env.example` holds dummy values. The SQLite database is never committed; `seed.py` creates it and runs only when `APP_ENV=development`.
- All data rules above still apply: fictional users, RFC 5737 IPs only, no real-machine data.
