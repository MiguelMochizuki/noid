# Handoff

## Current status

- Branch `feat/operator-app-ui` (from `origin/main`) adds the operator app at `/app`: Home (chat), Tasks (kanban), Agents and Logs, plus a shared incident panel. Pushed; open as PR #41 (https://github.com/MiguelMochizuki/noid/pull/41).
- Built for the Hack IA Brasil demo (delivery 2026-11-28). It uses only the existing JSON API documented in `docs/integracao-frontend.md`; no backend behavior changed apart from serving the static files.
- PR #29 (operator queue at `/operacao`, `action_reviews`) is still an open draft. This branch does not depend on it.

## What was done

- `src/noid/operator_app.py` serves `src/noid/app/index.html` at `/app` and the assets at `/app/assets/` with `Cache-Control: no-cache`.
- `src/noid/app/`: static ES modules and CSS, no build step.
  - Shell: floating drawer (Tasks, Agents, Logs; operator name and settings at the bottom), top bar (Home, "Noid", wordmark), simulated-connector banner, side panel, confirm dialog, toast.
  - Theme: dark, from the Noid landing page (black, grays, green `#52c47a` for protection, orange `#ff8e37` for threat). Manrope is copied from the landing page into `app/fonts/` with its OFL license.
  - Some components are adapted from the private daiku repo (`ui/v2/shell.css`, `chat.js`/`chat.css`, `work.js`/`work-drag.js`, `purchasing.css`). Each adapted file says so in a header comment. The user approved making that code public here.
  - Home: chat with welcome text, topic and message suggestions, composer and inbound messages for new incidents. Replies come from keyword intents over API data. There is no chat or model endpoint.
  - Tasks: columns Revisão de identidade, Abertos, Em contenção, Contidos, Encerrados. Drag maps to approve, revert and resolve behind a confirmation. Agent cursors (colors in `agents-data.js`) glide to the cards each agent is working on, derived from real data. They are a visual indicator, not live agent telemetry.
  - Incident panel: machine, reason, investigation recommendation, triage, actions (failed, blocked and indeterminate in orange), approve with TTL, revert, resolve, triage, evidence and timeline.
  - Agents: one card per agent with activity from `/api/audit`.
  - Logs: per-device statistics table, sortable and searchable, with per-device actions (open latest incident, list incidents, contain, revert).
- `tests/test_operator_app.py` checks the page, every referenced asset, the font and the no-cache headers.

## Known limits

- With `NOID_ACCESS_JSON` set, the app does not work in a browser: every route needs `Authorization: Bearer` and the app sends none. Use lab mode for the demo.
- The panel shows "Aprovar contenção" on protected assets; the API refuses with 409 and records `approval_refused`. The kanban blocks that drag up front.
- Lists load everything (incidents up to 500, actions up to 1000) and poll every 4 to 10 seconds per view.
- Touch devices cannot drag cards; the panel buttons do the same actions.
- Mobile layout was checked at 390px in iframes, not on a device.

## Next steps

1. Get PR #41 reviewed and merged; then delete the branch locally and on the remote.
2. Decide browser auth for authenticated installs (cookie session or token login).
3. If the chat should use a model, add a backend chat endpoint and swap the intent router in `home.js`.

## How to run and test

```bash
uv venv .venv && uv pip install -e ".[dev]"
.venv/bin/noid replay
.venv/bin/noid serve          # open http://localhost:8080/app
.venv/bin/python -m pytest -q
```
