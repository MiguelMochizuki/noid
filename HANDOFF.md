# Handoff

## Current status

- The project is **Noid** (working name), previously "Xeque". The GitHub repo and the README still say Xeque.
- Noid is a Hack IA Brasil project (Segurança track). The product docs live on the `docs/noid-rfc` branch, which is not merged into `main` yet:
  - `docs/rfc-noid.md`: the RFC.
  - `docs/noid-guia-hack-ia-brasil.md`: hackathon answers, demo script and scope.
  - `docs/validacao-mercado-seguranca-redes-iot.md`: market validation.
- **Audience: enterprise / corporate networks** (decided by the user). The docs mention hospital networks as a first segment, but the site targets enterprise.
- **Production:** https://withnoid.com (Vercel project `noid`, team `guilopeszw's projects`, not connected to Git; deployed by hand with the Vercel CLI). The landing from branch `style/landing-cursor-and-cleanup` went live on 2026-11-30 (latest deployment `noid-n9buhqfiw`, promoted from preview after the files were checked). On 2026-12-01 that branch and the ones it stacked on (`fix/landing-demo-email`, `style/cta-quiet-zone-text`), plus `style/chat-avatar-ring`, were consolidated into branch `feat/landing-live-sync` and merged into `main` as one PR (#66, https://github.com/MiguelMochizuki/noid/pull/66) at the user's request, so the live landing code is now in the repo. On 2026-12-01 the whole static bundle also moved into the repo (`site/`, `scripts/build-site.sh`), and production was redeployed from `main` (see "Story exit, site bundle in the repo" at the end).
  - Since PR #65 it adds: demo request dialog (name, role, company, e-mail, phone, optional message; sending opens the visitor's mail app with the request filled in, since the site is static), a 3D ASCII donut in the intro that reacts to the mouse, step-by-step scrolling inside the "como funciona" story only (downward; upward stays continuous), control cards that play on hover with a soft external green glow, a full-width glowing `noid` wordmark seated on the page bottom, the header link "Teste o Noid" to `/app`, a phone hamburger menu with a glass drawer, step-by-step touch swipes on phones, the panel's ring as the tab icon, and assorted copy and layout trims.
  - The production deployment is a static bundle: `public/index.html` (landing), `public/app/` (operator app), `public/demo-data/*.json` (read-only demo data) and a `vercel.json`. It is now built from the repo by `scripts/build-site.sh` into `dist/site/` (gitignored). The read-only `api.js`, `incident.js`, `logs.js` and `tasks.js` and the demo data live in `site/`, and `app/index.html` gets a `noindex` tag at build time. The other app files come from `src/noid/app/`. See `site/README.md`.
  - **Do not run `vercel deploy` from the repo root.** `.vercelignore` there ships only `index.html`, so it would replace the bundle and take down `/app`. Deploy from `dist/site`.
  - To publish: `scripts/build-site.sh`, then in `dist/site` run `npx vercel deploy`, check the preview, and `npx vercel promote <preview-url>`. The script copies `.vercel/project.json` from the repo's local (gitignored) Vercel link. The original `vercel.json` was not recovered; `site/vercel.json` reproduces the same routes (`/`, `/app`, `/app/`, assets and demo data).
- Branch `feat/landing-page` has the landing page: `index.html`.

## What was done

- `index.html` is a self-contained Portuguese page with inline CSS/JS, no external assets, a black background, grayscale ASCII shading and green accents.
  - **Typography:** Manrope is embedded directly in `index.html` as a 24.5 KB Latin variable WOFF2, with the full SIL OFL notice in an HTML comment. No external font requests or deploy-allowlist changes are needed. Source: https://github.com/google/fonts/tree/main/ofl/manrope.
    - Manrope covers the wordmark, navigation, headings and body. System monospace remains in ASCII rendering and supporting technical labels/indices. The animation has no visible status caption or node labels.
    - The headline uses a larger 500-weight display scale with controlled tracking; mobile separates the smaller introductory phrase from the larger `agente`. Paragraphs use 16–17px text, workflow headings 18px, and navigation 13–14px. The explanatory animation caption has since been removed at the user's request.
    - Checks: embedded font bytes match the downloaded asset; its complete license is included; Portuguese accent coverage and heading/nav fit were measured with CoreText, including 320–1440px heading widths and 280–1440px header widths. Native desktop/mobile typography compositions were visually inspected. These previews are not browser screenshots. The animation script is byte-for-byte unchanged by the typography pass; full browser layout verification remains pending.
  - **Navigation:** a floating matte-glass capsule with the `noid` wordmark, links to `O agente` / `Como funciona`, and a white pill linking to `Conhecer o Noid`. A separate `::before` layer supplies the semi-translucent matte background with `backdrop-filter: blur(22px) saturate(85%)` and the Safari prefix. The border and foreground children remain crisp. An opaque fallback and reduced-transparency variant are included. On phones, the brand and primary link remain visible. Navigation uses real in-page targets, visible keyboard focus and a skip link.
  - **First viewport:** the centered one-line headline `Segurança é com a gente`, framed by eight 3D ASCII rings over a dark full-screen ASCII mesh; `a gente` darkens, sinks into the mesh and the mesh returns `agente` (see "Background mesh and one-line headline"). The capsule header is preserved. The animation communicates its state through motion and color; no visible explanatory caption remains.
  - **Simplified network animation:** rings represent connected devices, with a dotted lattice and continuously moving packets around the headline. All ring interiors are unlabeled: no `NOID` text or numeric device IDs are drawn. Ring surfaces now rotate fully on their own axes and translate together on a perspective orbit (now 32 seconds). Ring scale is increased by 45% and the orbital footprint is wider/taller; deliberate clipping at viewport edges and overlap behind the header are allowed.
    - The narrative now plays **once** (see "One-shot narrative" below); originally a 12-second loop showed a calm network, an orange alert on the left device, an orange packet moving toward Noid, a green defensive pulse, interception before the packet reaches Noid, then the device and network turning green. Protection propagates along the graph edges before fading back to the calm state.
    - Orange is now explicitly authorized by the user for the threat; green represents the protective response. The signal trajectory and interception provide the visual explanation; an accessible description remains on the scene container.
    - The perimeter lattice was replaced by the full-screen background mesh described below.
    - The render remains self-contained, uses a single scene canvas (the separate typography-fragments canvas was removed), with no external libraries, targets 30 fps, and supports deterministic `?t=<ms>` frames. Reduced-motion mode displays the protected network and fully reconstructed `agente` word, with no moving fragments. Hidden/offscreen animation pauses without a timeline jump on resuming.
  - **Below the first viewport:** a product story, described in "Product story below the hero" at the end of this file. It replaced the earlier three brief steps.
- Validation: a direct Node renderer harness checked 1440×900, 768×1024, 375×812 and 320×640, including deterministic frames, loop continuity, resize, visibility, reduced motion, and narrative transitions. Confirmed an orange threat during the attack and its absence after protection. Desktop and phone glyph output was inspected in local PNGs. JavaScript syntax, HTML IDs, anchor targets and `git diff --check` passed. Full browser layout verification remains pending under the local-file URL restriction; renderer previews are not browser screenshots.
- The devault.design ASCII library was evaluated and rejected. Its pieces are images and videos, not text, downloading requires a login, and no license was found.

## Next steps

1. **Demo e-mail inbox (urgent):** every "Agende uma demo" link and the footer contact use `bringel@withnoid.com`, and this is live. As of 2026-11-30, `withnoid.com` has **no MX record**, so demo requests bounce until a mail provider is set up for the domain (MX, SPF). Send a test message once it is.
2. Decide whether the operator app should show the simulated-connector notice again. `11759af` removed it from the banner and the Home overview, while the `src/noid/api.py` docstring still calls it a permanent UI notice.
3. Optional: a client logo or pilot results strip once there is a real pilot (the references use one; we have none yet, so nothing was invented).

## Open questions

- Which mail provider will host `bringel@withnoid.com`? Should the CTA later become a scheduling link or form?
- Hackathon rule: the guide reserves coding for event day. Confirm the landing page is acceptable as pitch material.
- Rename the README and repo to Noid?

## How to run

Open `index.html` in a browser, or serve the folder:

```sh
python3 -m http.server 8000
# then visit http://localhost:8000
# freeze the animation on one frame: http://localhost:8000/?t=1500
# freeze the product story on a step (0–5): http://localhost:8000/?step=4#como-funciona
```

## Latest refinement checks

- Ran combined renderer checks at 1440×900, 375×812 and 320×640 over six deterministic times per viewport. Confirmed seamless loop, unlabeled ASCII-only output, removal of the explanatory caption, reduced-motion/visibility/offscreen/resize behavior and removal of threat orange after containment.
- Compared colored glyphs outside ring surfaces with the prior implementation. Orange increased from 6 to 36 on desktop, 4 to 9 on phone and 4 to 8 on small phone; green increased from 141 to 170, 53 to 72 and 38 to 55 respectively at the sampled moments. Desktop and phone glyph previews were visually inspected.
- Checked that the header filter exists only on `::before`, with a 1px inset leaving the border outside that surface, and foreground children above it. The modern-browser supports guard, Safari prefix, opaque fallback and reduced-transparency override are present. JavaScript syntax, HTML IDs and anchor targets, and `git diff --check` passed.
- Header compositing and the complete HTML still require browser verification. The local-file browser URL restriction remains in effect; the glyph previews are not browser screenshots.

## Continuous data-flow refinement

- The page now has four continuously moving packets on a closed Catmull-Rom curve through the eight rings. The route is resampled into 512 equal screen-distance positions; a sinusoidal speed integral completes two laps per 12 seconds with smooth acceleration/deceleration and positive velocity throughout.
- Packet trails use approximately 0.3 seconds of analytical history with exponential light decay. Moving packet halos and low-amplitude cyclical node echoes maintain visible activity between attack/defense beats. Ripple birth and decay are eased. The orange threat/interception narrative remains intact.
- Static centers, lattice samples, edge samples and the route are cached at layout/resize time. The page targets 30 fps, keeps deterministic seeking and a seamless loop, and preserves offscreen/hidden-tab/reduced-motion behavior. Header glass, typography, content and label removal are unchanged.
- A standalone Python standard-library implementation is available in `examples/ascii_mesh.py`. Run `python3 examples/ascii_mesh.py`; use `--frame 3.6 --width 100 --height 36` for a plain deterministic snapshot. It supports ANSI truecolor, monochrome output, terminal resizing, an adjustable frame rate and cursor/screen restoration on Ctrl+C.
- Ran direct JS checks at 1440×900, 375×812 and 320×640: equal-distance route steps (max/min below 1.001), smooth positive speed with approximately 2.45× peak/minimum ratio, geometry-cache reuse, visible 33ms temporal changes, deterministic frames, seamless loop and lifecycle checks. Renderer glyph previews were inspected; full browser layout remains unverified under the existing local-file URL restriction.
- Ran Python checks at 40×14, 80×26 and 100×36: deterministic ASCII frames, loop continuity, temporal changes, path spacing and dimensions. Local median colored rendering cost was approximately 4.8–6.3ms/frame over six samples per size; this is a local measurement, not a guarantee on all terminals. A live pseudo-terminal smoke check confirmed multiple frames and cursor/alternate-screen restoration. Non-TTY output emits a single plain frame by default.

## Orbital perspective and typography wordplay

> Superseded in part: the two-line headline and the particle scatter below were replaced by the one-line headline and mesh swap described in the next section.

- The latest user correction explicitly restores axial rotation and collective translation in perspective, increases the scene zoom, permits rings to overlap behind the pill header, and makes the headline the primary element. The glass header and navigation are preserved.
- The headline now reads `A segurança é com a gente`. Its 500-weight Manrope keyword is 70–172px depending on viewport; the introductory line stays visible. A shared grid reserves the same layout width for `a gente` and `agente` so the transition causes no layout shift.
- On the shared 24-second clock: hold `a gente` (0–3s), dissolve to ASCII (3–4.4s), scatter in the moving lattice (4.4–4.8s), reconstruct `agente` (4.8–6.4s), hold the joined word (6.4–18s), then mirror the transition back to `a gente` (18–21.4s) and hold until the cycle repeats. This implements the latest typography request, not the withdrawn agent-mesh shader prompt.
- Glyph positions are sampled from offscreen font masks after the embedded font loads. Only actual ASCII text is displayed for fragments; no image assets or external libraries are used. Particle scatter destinations are attached to the orbiting lattice, and the introductory line is excluded from particle drawing. Scene ink fades behind the headline to preserve its hierarchy.
- Direct Node/VM checks used native Manrope mask fixtures at 1440×900, 375×812 and 320×640. Confirmed independent center translation, axial-rotation code, deterministic scene/particle frames, both word states and transition directions, a seamless 24s loop, non-alphanumeric ASCII fragments, a static joined-word reduced-motion fallback, and visibility/offscreen pause behavior. The mask fixtures yielded 743 desktop / 316 phone particles; production sampling is capped at 1100.
- Native font measurements confirmed the introductory line and both words fit the tested viewports. Native composited scene/type previews were inspected for initial, dissolving, reassembling and joined states. These are renderer proofs, not browser screenshots; complete browser verification is still pending under the local-file URL restriction.
- Checked JavaScript syntax, unique HTML IDs, real anchor targets, the accessible static headline label, and decorative canvas semantics. `examples/ascii_mesh.py` remains a standalone terminal flow example and is unchanged by this website-specific typography update.

## Background mesh and one-line headline

- User request (2026-11-28): a continuous, smooth, dark ASCII background that reacts to impacts and ring changes, and the headline on a single line with no particle scatter; `a gente` should simply darken until it vanishes into the mesh, and the mesh should give back `agente`.
- **Background mesh:** a screen-space ASCII grid (26px cells on desktop, 20px on phones) drawn in every cell not occupied by the scene. Rings press into it (outward displacement around each projected ring) and add a faint halo tinted by the ring state. Every scene wave (orange threat, green defense pulses, interception, ambient echoes and packet wakes) ripples through it as displacement plus light/tint. A slow drift and breathing keep it alive when calm. It dims toward the headline. Glyphs: `-`/`:` for calm lines, `=`/`|` on wave fronts, `+` at intersections.
- **Headline:** one line at all widths (`clamp(22px, 7.2vw, 112px)`, `nowrap`). The keyword slot still reserves the wider `a gente`; `agente` is left-aligned in it, so the line is ~half a space off-center while `agente` shows. On phones the line is ~27px tall (the trade-off of one line at 320–375px).
- **Word swap (superseded by the next section):** the outgoing word's color darkens from white to gray and fades while the same word appears as gray ASCII inside the mesh (per-cell coverage masks rendered from the real font/position); the ASCII letters then crumble cell by cell (seeded grain) into the mesh; the incoming word assembles from the mesh the same way and brightens into crisp white text. Reduced motion shows `agente` statically.
- Cells are now batched by quantized color, one `fillStyle` per bucket.
- **Checks:** first real browser screenshots via headless Chrome (`--headless=new --screenshot` on `file://…?t=N`), at 1440×900 for t = 1, 3.6, 4, 4.3, 4.8, 6.6, 6.9, 7.6, 9s, and in 375×812 / 320×640 iframes. Frame cost in headless Chrome: median ~11ms at 1440×813 (20.7k cells), ~12ms at 1920×993, ~5ms at 600px, all under the 33ms budget for 30fps. JS syntax and `git diff --check` passed.
- To screenshot a frame: `"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" --headless=new --hide-scrollbars --window-size=1440,900 --virtual-time-budget=3000 --screenshot=out.png "file://$PWD/index.html?t=4300"`. Headless windows can't go below 500px wide; wrap the page in a fixed-width iframe for phone sizes.

## One-shot narrative, text-to-ASCII transition, smaller header

- User request (2026-11-28): smaller header; slower, non-cyclic animation (it happens once, rings stay green, `agente` stays); background reacting more to ring translation; a text→ASCII transition like the user's reference (bright, glowing, pixel-like glyphs that coarsen and glitch); lower green intensity.
- **Header:** centered capsule capped at 720px wide (full width minus 32px on phones), 52px tall (50px on phones), 22px wordmark, 13px nav, 38px CTA pill.
- **Green:** shield color is now `rgb(82 196 122)` and green accents are drawn at 70% strength; `--green` (selection/focus) is `#52c47a`. Threat orange is unchanged.
- **One shot:** the narrative clock is page time ÷ 1.35 with no modulo and no reset. Alert, attack, interception and protection play once (all rings green by ~10.4s) and stay green. Orbit (32s period), axial spin, green packets and ambient mesh echoes keep running. Reduced motion and the default seek show the final state (`FINAL_MS = 16000`).
- **Mesh vs. ring translation:** each ring has a velocity from its orbit position 0.3s ago. Near the ring the mesh is pressed outward, dragged along that velocity, twisted by the ring's spin and lit by its speed. Two past positions (0.75s and 1.5s ago) leave a tinted wake where the mesh stays parted. The smooth field (displacement, light, tint) is evaluated on a coarse lattice (every 4 cols × 2 rows) and interpolated per cell.
- **Text→ASCII (one shot, 3.6–10.5s):** a `.type-ascii` canvas above the headline redraws the word from a font-accurate alpha mask as glyphs on a grid that is a subdivision of the mesh cell (k = 3 → 2 → 1), so the last step lands exactly on the mesh. Steps: crisp text cross-fades to fine bright glyphs with a blur bloom; the grid coarsens in steps while glyphs scramble; it dims and crumbles cell by cell into the mesh; then the mesh gives back `agente`, which brightens, de-scrambles, refines k = 1 → 2 → 3 and resolves into crisp type that stays. The bloom uses canvas `filter` where available; without it the glyphs draw unbloomed.
- **Checks:** headless Chrome screenshots at 1440×900 for t = 2, 3.9, 4.3, 4.5, 5.3, 6.5, 7.5, 8.8, 9.3, 9.8, 16s, and 375/320px iframes at t = 4.2s and 16s. Frame cost in headless Chrome after the coarse-field change: median 8.4ms / p90 10.2ms at 1440×813; median 14ms / p90 19ms at 1920×993 (it was ~24/33ms before the coarse field). JS syntax checked. Motion itself (drag/wake) was only judged from stills; confirm it live in a browser.

## Headline glow

- User request (2026-11-28): when the spaced word becomes `agente`, a glow starts on `agente`, travels to the rest of the sentence and stays, and it reverberates in the ASCII mesh too.
- **Text:** the prefix is split into per-letter spans at startup (it is `aria-hidden`; the `h1` keeps its accessible label). At `GLOW_AT` (= `WORD_START + 6.25`, about 9.85s, when `agente` resolves into type) `agente` flashes and each prefix letter follows with a delay set by its distance from `agente` (0.12–0.82s), so the glow runs back along the line. Each flash settles to a soft sustained glow (32% of peak) that breathes slightly. The glow is a three-layer `text-shadow`: white core, pale green, and soft green (`#52c47a`) halo, sized from the font size. Updates are quantized to avoid style churn. Reduced motion shows the sustained glow without the flash.
- **Mesh:** two pulses expand from the outline of `agente` and then of the whole line (rounded-box distance, not circles). They displace and light the grid, and an aura then keeps the mesh lit around the headline. These use a separate `shine` field channel that is not dimmed by the headline falloff.
- **Checks:** headless Chrome at 1440×900 for t = 9.8, 10.1, 10.5, 10.6, 11, 11.3, 12, 16s and 375/320px iframes at t = 10.6s. Frame cost: median 9.8ms / p90 17.8ms at 1440×813, median 14.4ms / p90 23.4ms at 1920×993. JS syntax checked.

## Headline intro, copy and centering

- User request (2026-11-28): word-by-word fade-in of the headline; drop the leading "A" (`Segurança é com a gente`); stronger glow after the swap to `agente`; vertically center the text on the animation's center.
- **Copy:** `Segurança é com a gente`. The `h1` label is now "Segurança é com a gente. Segurança é com agente."
- **Intro:** the prefix and the spaced keyword are split into `.intro-word` inline-blocks (prefix words still contain per-letter spans for the glow). Each word (Segurança, é, com, a, gente) fades in 0.22s after the previous one, starting at 0.35s, over 0.7s with a 10px→0 blur and a small rise. It runs on the page clock, so `?t=` is deterministic, and it is skipped under reduced motion.
- **Glow:** the sustained level went from 32% to 58% of peak, with a wider four-layer text-shadow (white core, pale green, two green halos). The mesh aura around the line went from 0.3 to 0.45.
- **Centering:** measured in headless Chrome, the visual center of the rings (mean ring bounding-box center over a full orbit) sat 37–45px above the ellipse center because the perspective makes the upper rings larger. The copy box was also centered on its line box, not on its lowercase letters. `placeCopy()` now computes the orbit's visual center at each layout and sets the copy's `top` so the x-height band sits on it. CSS `top: 53%` remains as the no-JS fallback. Measured at 1440×813: ring visual center ≈ 394px, previous copy center ≈ 431px.
- **Checks:** headless Chrome at 1440×900 for t = 0.3, 0.7, 1.1, 1.6, 2.5, 4.3, 10.6, 16s and the 375/320px iframes at 16s. JS syntax checked.

## Faster word swap

- User request (2026-11-28): faster transition from `a gente` to `agente`.
- The swap choreography is unchanged but plays `WORD_SPEED = 1.9`× faster. It now runs 2.4s → ~6.0s (`WORD_START` moved from 3.6s to 2.4s, right after the word-by-word intro ends at ~1.9s), and the glow fires at ~5.7s. Scramble flicker still ticks on real time. Checked in headless Chrome at t = 2.0, 2.7, 4.5, 5.8s.

## Operator app (`/app`, PR #41)

### Current status

- Branch `feat/operator-app-ui` (from `origin/main`) adds the operator app at `/app`: Home (chat), Tasks (kanban), Agents and Logs, plus a shared incident panel. Pushed; open as PR #41 (https://github.com/MiguelMochizuki/noid/pull/41).
- Built for the Hack IA Brasil demo (delivery 2026-11-28). It uses only the existing JSON API documented in `docs/integracao-frontend.md`; no backend behavior changed apart from serving the static files.
- PR #29 (operator queue at `/operacao`, `action_reviews`) is still an open draft. This branch does not depend on it.

### What was done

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

### Known limits

- With `NOID_ACCESS_JSON` set, the app does not work in a browser: every route needs `Authorization: Bearer` and the app sends none. Use lab mode for the demo.
- The panel shows "Aprovar contenção" on protected assets; the API refuses with 409 and records `approval_refused`. The kanban blocks that drag up front.
- Lists load everything (incidents up to 500, actions up to 1000) and poll every 4 to 10 seconds per view.
- Touch devices cannot drag cards; the panel buttons do the same actions.
- Mobile layout was checked at 390px in iframes, not on a device.

### Next steps

1. Get PR #41 reviewed and merged; then delete the branch locally and on the remote.
2. Decide browser auth for authenticated installs (cookie session or token login).
3. If the chat should use a model, add a backend chat endpoint and swap the intent router in `home.js`.

### How to run and test

```bash
uv venv .venv && uv pip install -e ".[dev]"
.venv/bin/noid replay
.venv/bin/noid serve          # open http://localhost:8080/app
.venv/bin/python -m pytest -q
```

## Product story below the hero

- User request (2026-11-30): the page had only a short text below the hero. Expand it into a product walkthrough, using decocms.com, tako.ai and tela.com as references, with chat and kanban UI showing the agents at work as the user scrolls. Replace the header "Teste o Noid" button with "Agende uma demo", pointing to an e-mail for now.
- Branch `feat/landing-product-story` (from `style/app-views-polish`, which holds the latest landing commit). Pushed and open as PR #65 (https://github.com/MiguelMochizuki/noid/pull/65), which also carries the local commit `11759af` (operator panel drawer and top bar; it removes the simulated-connector banner text). Next: review and merge, then delete the branch locally and on the remote.
- **Header:** now `position: fixed`, so the demo CTA stays visible. Links: `Como funciona`, `Agentes` and the white pill `Agende uma demo` (`mailto:`). Under 640px the `Agentes` link hides; under 480px both text links hide.
- **Sections, in order** (all Portuguese, same black/Manrope/mono style, palette taken from `src/noid/app/tokens.css`):
  1. `#sobre`: the existing intro, now with `Agende uma demo` and `Ver como funciona` buttons.
  2. ~~`#problema`~~: removed later at the user's request (see "Trims, FAQ motion and window halo"). It had devices without agents, the Sony/Dyn and IBM stat cards with sources, a 02:14 card and two persona cards; it is in git history (commit `d2077d9`) if it comes back.
  3. `#como-funciona`: a pinned app mockup that follows five scroll steps, like the decocms "O loop" section. Steps 1–3 play in the chat (inbound alert, device card, evidence and recommendation, with operator questions typed into the composer and agent typing indicators). Steps 4–5 switch to the kanban: an approval popover with TTL, the operator cursor clicks Aprovar, the incident card moves (FLIP animation) to Em contenção and then Contidos, agent cursors (same names and colors as `/app`) follow it, and an audit timeline with Reverter appears. Scrolling back restores earlier states instantly.
  4. `#agentes`: the five agents from `src/noid/app/agents-data.js`, lit one at a time with a typed log line while in view.
  5. `#controle`: four guardrail cards (approval, TTL and reversal, protected assets, audit trail), each with a small UI vignette.
  6. `#perguntas`: five `<details>` answers kept within what the RFC supports (no software on devices, approval required, TTL and rollback, local model for triage, lab pilot stage).
  7. Closing CTA band over a light ASCII canvas with a green ring, then a footer with links and contact.
- **Claims:** no logos, customer results or invented metrics. The mock's IPs use documentation ranges (`203.0.113.0/24`) and the device names are examples.
- **Motion:** reveals on scroll, the story, the agent relay and the CTA field all respect `prefers-reduced-motion` (end states, no typing or sliding). The CTA canvas runs at ~20 fps only while visible. Without JS, all content is visible (reveal hiding only applies under `html.js`).
- **Debug:** `?step=0..5` freezes the story on that step's end state (the scroll no longer drives it), like `?t=` for the hero.
- **Checks:** JS syntax for all three scripts (`node --check`), unique IDs, all in-page anchors resolve, `git diff --check`. Checked live in Chrome at 1414×820: each story step (chat steps 1–3, approval popover, move to Em contenção, Contidos with timeline), problem, agents, control, FAQ and CTA sections. Checked at 570×741 (Chrome's narrowest window): pinned mockup with steps underneath, 3-column kanban, and no horizontal overflow from top to bottom. No console errors. Not yet checked on a real phone or at 320–375px.

## Stacked headline on phones

- User request (2026-11-30): on mobile, put the keyword on its own line below `Segurança é com`, without wrapping, with both lines reaching the side margins; once `agente` is joined it should be centered between the margins. While `a gente` is shown, it may overflow.
- At ≤600px, `.headline-prefix` becomes a block line (line-height 1.05) and `.headline-keyword` a full-width centered grid (line-height .82; tightened on 2026-11-30 because the gap between the lines was too large). `fitHeadline()` (called at the start of the hero `layout()`) measures each line at 100px and sets `--prefix-size` and `--keyword-size` so the text spans the copy width (viewport minus 20px per side, like the content sections). The keyword is fitted to `agente`. Tracking is redeclared on both lines because an inherited `em` letter-spacing is fixed to the `h1` size. The hero clips horizontal overflow on phones, so the wider `a gente` causes no page scroll. Desktop is unchanged (one line).
- `placeCopy()` centers the two-line block on the rings' visual center. The glow rises from the center of `agente` into the line above, and prefix letters use their own font size for the halo.
- **Checks (Chrome):** 390×844 and 320×640 iframes at t = 1.4, 3.0, 4.6 and 16s: both lines measure exactly 20px from each side (e.g. 20 → 370 at 390px), the ASCII transition masks follow the larger keyword, no horizontal overflow, no console errors. Desktop at 1384px unchanged.

## Phone ring layout

- User request (2026-11-30): on mobile, rings a bit less spread out, more centered and a bit larger, and not hidden behind the header; they can sit lower.
- At ≤600px (same media query as the stacked headline): ring scale `width × 0.11` (was 0.08, about +37%), orbit footprint 36% of the width (was 47%) and 30% of the height (was 43%). The projection's vertical center is now a variable (`centerY`, `height × 0.53` by default).
- `fitPhoneOrbit()` checks the rings over a full orbit (48 phases). If any ring would rise above the header bottom + 16px or drop below the scroll cue, it tightens the vertical spread (up to four passes) and then centers the footprint in that band. The header's `offsetTop` is used, so the result doesn't depend on scroll. `placeCopy()` then centers the headline on the rings, as before.
- Desktop and tablet values are unchanged.
- **Checks (Chrome iframes):** 390×844 at t = 8, 16 and 24s; 320×640 at 5 and 20s; 375×667 at 12s; 430×932 at 4.3s (orange threat ring fully visible). No ring under the header in any frame. Desktop at 1384px unchanged, no console errors. On short phones (640–667px tall) the tighter vertical spread makes the rings overlap more.

## Demo button details

- The arrow icon in the demo pills is hollow at rest (black outline and arrow on white). On hover and keyboard focus it returns to the filled black circle with a white arrow (user request, 2026-11-30).
- Demo links (`data-demo`) drop focus after a mouse click. Before this, the green focus ring stayed around the pill when the user came back from the mail app. Keyboard activation keeps focus, so the ring still shows for keyboard users. Checked in Chrome with a simulated click (navigation cancelled): mouse → not focused, no ring; keyboard → focused, ring.

## Trims, FAQ motion and window halo

- User requests (2026-11-30): remove the mock's "ao vivo" badge, the whole "O problema" section and the uppercase eyebrows above section titles; make the demo arrow icon smaller; animate the FAQ; add an ASCII glow to the app window.
- **Removed:** the `ao vivo` badge; the `#problema` section and its CSS; the eyebrows of the intro, Como funciona, Agentes, Controle and Perguntas (section titles lost their top margin). The step indices (`01 / 05`) and footer column labels stay.
- **Icon:** the header icon was never enlarged (24px); the intro and closing buttons had 32px icons. Now 21px in the header and 26px in the buttons, with a 12px arrow.
- **FAQ:** answers sit in `.faq-body`; clicking a question animates its height and opacity (420ms open, 320ms close), and the `+` turns into `×` only while open. A closed `<details>` can still report its content height in Chrome, so opening starts from 0. Reduced motion uses the native toggle.
- **Window halo:** `.mock-halo` is a canvas behind the app window (56px wider on each side on desktop, 20px on phones). It draws ASCII glyphs (` .:-=+*#`) by distance to the window's rounded rectangle, with slow waves around the edge, a light twinkle and a two-pass blur bloom where canvas filters exist. Each forward story step sends a pulse outward: orange for the alert (step 1), green for the rest; a soft green pulse repeats every ~4.2s. It replaced the green box-shadow, runs at ~30fps only while the window is on screen, and is static under reduced motion. `main` clips horizontal overflow so the halo never adds page scroll.
- **Checks (Chrome):** orange pulse ring at step 1 on desktop; FAQ height samples while opening (25 → 57 → 70 → 76px) and closing (104 → 61 → 16 → 0px); icon widths 21/26/26px; no horizontal overflow at 1384px or in a 390px iframe at six scroll depths. A zero-size canvas error in the bloom pass (seen while the test replaced the page) is now guarded.

## Control section redesign

- User request (2026-11-30): improve the four guardrail cards, using tako.ai and https://tako.ai/pt/products/payroll/ as references. Viewed in Chrome; the model is its "Enterprise ready" block (one bordered bento with hairline dividers, a status pill per cell, an inner panel with a ring seal, a short caption) and its split section header.
- `#controle` now has a split header (title and text left, a ghost "Perguntas frequentes" button right, hidden on phones) under a soft green radial glow. Below it is one bento: three cells on top, two on the bottom (2 + 2 + 1 under 1000px, one column under 640px).
- Five guarantees (time limit and reversal are separate). The first version used ring seals; the user did not like them ("queria os componentes de UI mais criativos e polidos"), so each cell now holds a small animated product component:
  - **Aprovação humana:** a request card from the Contenção agent (`Conter cam-recepcao-02`, evidence chips, 1 h / 4 h / 24 h selector). The "Você" cursor clicks Aprovar, the button turns into "✓ Aprovado" and "Ana aprovou às 02:16" appears (8s loop).
  - **Prazo de validade:** a live countdown (`02:47:12`, ticks every second while visible, `data-countdown` in seconds), a 24-segment bar with the current segment blinking and the 02:16 → 06:16 scale.
  - **Reversão:** a firewall rule table. The cursor clicks Reverter, rule 15 (`block 10.0.30.42 → any`) is struck through and collapses, and the camera flips from "isolada" to "online" (9s loop).
  - **Ativos protegidos:** the `Conter erp-01` request drops onto the `erp-01` card, which shakes as its lock flashes; the request turns "✕ recusado" and "Enviado para revisão humana" appears (7s loop). The resting state is the refusal.
  - **Trilha de auditoria:** a timeline whose events enter one by one in each agent's color, ending in a green "Verificado" (9s loop, staggered).
- Loops are CSS animations gated by `.guards.is-live`, which an IntersectionObserver sets while the bento is on screen. Under reduced motion they don't run and every component rests in a readable state. To inspect a frame: pause the `ui-*` entries of `document.getAnimations()` and set their `currentTime`.
- Old guard vignettes (approval buttons, TTL bar, refusal box, log lines) and their CSS were removed.
- **Checks (Chrome):** desktop 1384px, 820px and 390px iframes, with the loops frozen at 1.9, 3.9, 4.3 and 5.3s; layout as above, agent colors on the timeline, no horizontal overflow.

## Control section: flatter components, ASCII-only highlights

- User feedback (2026-11-30): too many cards inside cards; the green radial glow (tako.ai-style) is not part of the Noid identity, and glows or highlights must always be ASCII. A stripped-down mono version was tried next and rejected as too simple ("ficou pior, muito simplificado"), so it was discarded (never committed).
- Kept the animated product components, now one level deep: each component card sits straight in its bento cell. The bordered inner panel (dot grid and tone glow) is gone, and the evidence chips are plain mono text.
- Removed non-ASCII glows the session had added: the radial glow behind `#controle`, the glow on status dots, the live dot ring, the time-bar segment glow, the lock flash and the timeline dot rings. In the agents section, the active agent no longer gets a tinted background or border; its index lights up in its color and a `_` blinks after its typed log line (`ascii-blink`). Black depth shadows, the brand ring (intro and chat avatar), the CTA band's dark vignette and the ASCII halo and hero bloom stay.
- **Checks (Chrome):** desktop 1384px and a 390px iframe with the loops frozen at 5.3s; no horizontal overflow.

## Closing CTA without a frame

- User request (2026-11-30): take the closing CTA out of its card and use a gradient. The band is now full-bleed with no border or radius; the ASCII field canvas is masked by two linear gradients (top/bottom and left/right), so it fades into the page on every edge. The dark center vignette behind the text stays. Checked in Chrome at 1384px and 390px: no horizontal overflow.

## Closing CTA: a giant ASCII ring

- User request (2026-11-30): make the closing CTA more detailed, as one giant ring with shading and motion like the hero rings. Then (mobile): hide the paragraph so the ring shows.
- The `.cta-field` canvas now renders one lit torus with the hero's method: per-sample normals, the same light and specular terms, a depth buffer and the ` .:-=+*#%@` ramp, ink mixed with the shield green. Faint bands around the tube make the spin visible. Motion: spin around its own axis, a slow sway and a slight nod. Three green packets with fading trails run along the side of the tube that faces the camera. The ring casts an offset shadow (light from the top left) on a dim ASCII grid mesh that drifts.
- Size: desktop rings are sized to 40% of the width per side and tilted so the outer height is about 80% of the band (taller padding, 160–260px). Phones size it to the height, more face on (cos 0.8), so its arcs pass above and below the copy and its sides run off screen. Samples are splatted over 2 × 2 cells so the near side has no gaps at this size.
- Copy stays readable: ring and mesh light drop near the heading, paragraph and button (a quiet zone like the hero headline's), plus a lighter CSS center vignette. A bug where the full-width `.actions` row made the quiet zone cover the whole band was fixed by measuring the buttons; hidden elements are skipped.
- Phones (≤600px) hide the CTA paragraph so the ring has room.
- Edges still fade into the page (shorter masks: 12% top/bottom, 6% sides). Reduced motion draws one still frame. It renders at ~30fps only while on screen.
- **Checks (Chrome):** 1384px desktop; draw cost median 5.2ms, p90 5.6ms per frame (measured with temporary timing, then removed; the automation window caps rAF at 30fps, so frame gaps can't show this). 390 × 780 and 320 × 640 iframes: arcs above and below the copy, no horizontal overflow.

## Chat avatar in the story mockup

- User request (2026-12-01): in the chat animation, remove the `Noid` name and use the simpler ring as the icon. Branch `style/chat-avatar-ring`, stacked on `style/landing-cursor-and-cleanup` (local, not pushed, not deployed).
- The three assistant messages now show only the agent tags and the time. `.msg-avatar` is the flat ring used by the operator panel and the tab icon (`src/noid/app/noid-ring.svg`, inlined as a data URI) instead of the glowing gradient ring. The orange avatar of the inbound alert is unchanged. Checked in Chrome with `?step=3#como-funciona`.

## Story exit, site bundle in the repo

- User requests (2026-12-01): (a) scrolling down past the last story step moved the caption up on its own while the window stayed pinned; the caption should stay centered on the window as both leave. (b) Bring the production bundle into the repo and (c) deploy everything.
- **(a)** The window is sticky inside `.story-grid`, and the grid used to run on for the rest of the full-screen last step plus 24svh of padding, so the caption scrolled about 330px on its own (at 900px tall). Now the last step is as tall as the window (`--stage-h`, moved up to `.story-grid`) and the list has no bottom padding: once step 5 is centered the grid ends with the window, and the two scroll away together. On phones (caption under the window) the last step takes only its own height, so the window lets go about 290px after the last stop instead of ~460px. Checked in Chrome with real wheel scrolling through all five stops at 1414×820, and by stepping the exit at 1000×624: step and window centers stay equal (e.g. 349/349 → −71/−71), step 5 stays active on the board. The user's screenshot also showed the chat state with step 5 dimmed; that did not reproduce.
- **(b)** `site/` holds the read-only app overrides, the synthetic demo data and `vercel.json` (copied from the deployed bundle after reviewing every diff and the data: fictional devices, no e-mails or credentials). `scripts/build-site.sh` assembles `dist/site/`. The build matched the deployed bundle file for file (`diff -rq`: only `index.html` differed, as expected).
