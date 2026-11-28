# Handoff

## Current status

- The project is **Noid** (working name), previously "Xeque". The GitHub repo and the README still say Xeque.
- Noid is a Hack IA Brasil project (Segurança track). The product docs live on the `docs/noid-rfc` branch, which is not merged into `main` yet:
  - `docs/rfc-noid.md`: the RFC.
  - `docs/noid-guia-hack-ia-brasil.md`: hackathon answers, demo script and scope.
  - `docs/validacao-mercado-seguranca-redes-iot.md`: market validation.
- **Audience: enterprise / corporate networks** (decided by the user). The docs mention hospital networks as a first segment, but the site targets enterprise.
- **Deployed (2026-11-28)** to Vercel project `noid` in the user's default Hobby team (`guilopeszws-projects-3be7ecb1`; the name is auto-generated, the user is the sole owner). Production URL: https://noid-five.vercel.app. Custom domain `withnoid.com` (registered at Cloudflare, DNS on Cloudflare) is attached, with `www.withnoid.com` redirecting (308) to the apex. See "Deploy" below.
- Branch `feat/landing-page` has the landing page: `index.html`.

## What was done

- **Official brand (decided 2026-11-28):** the wordmark is lowercase `noid` in Manrope 700 with the `o` in green (`#52c47a`) and no trailing dot. The symbol is that green ring alone; it is the app icon, the agent avatar in the operator app chat, and the favicon (inline SVG data URI here, since only `index.html` ships). Deployed to production (withnoid.com) on 2026-11-28.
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
  - **Below the first viewport:** enterprise positioning and three brief steps (identify, investigate, contain), preserving operator approval, evidence review and reversal. These are the actual header link destinations.
- Validation: a direct Node renderer harness checked 1440×900, 768×1024, 375×812 and 320×640, including deterministic frames, loop continuity, resize, visibility, reduced motion, and narrative transitions. Confirmed an orange threat during the attack and its absence after protection. Desktop and phone glyph output was inspected in local PNGs. JavaScript syntax, HTML IDs, anchor targets and `git diff --check` passed. Full browser layout verification remains pending under the local-file URL restriction; renderer previews are not browser screenshots.
- The devault.design ASCII library was evaluated and rejected. Its pieces are images and videos, not text, downloading requires a login, and no license was found.

## Next steps (expand the scroll)

Content comes from the docs on `docs/noid-rfc`. Keep the same ASCII style:

1. **Como funciona:** expand the brief three-step section with the four 60-second demo steps (alert → identify device → AI explains with evidence → operator approves → verify → revert, with timeline) as an ASCII flow.
2. **Para quem:** enterprise networks full of devices that can't run security software (cameras, printers, VoIP, access control), the on-call security analyst, and the security or infrastructure manager as the buyer.
3. **Por que importa:** Sony/Dyn US$ 2,7M (IoT-linked), IBM's R$ 7,19M average per breach in Brazil, and existing budget (Forescout, ClearPass). Link the sources. Don't present JBS or MGM as IoT cases.
4. **Limites:** human approval for every network action, rollback, lab pilot, simulated connector in the demo. Don't overstate.
5. **Conversion CTA:** still undecided (team contact, RFC link, or pilot interest). The current header CTA only navigates to the product overview.

## Open questions

- What should the CTA point to, and with what contact?
- Hackathon rule: the guide reserves coding for event day. Confirm the landing page is acceptable as pitch material.
- Rename the README and repo to Noid?

## Deploy

- Static site: `vercel.json` sets `framework: null` (Other), no build or install, output `.`. Without it Vercel detected FastAPI (from `examples/ascii_mesh.py`) and the build failed.
- `.vercelignore` ships only `index.html`; everything else (HANDOFF, examples) returns 404.
- Deploy from this branch's root: `npx vercel deploy --prod --yes` (CLI deploy; no Git integration is connected).
- DNS on Cloudflare, proxy off ("DNS only"): `A @ 216.198.79.1`, `A @ 64.29.17.1`, `CNAME www a898edd350a2d06e.vercel-dns-017.com`. Vercel issues the TLS certificate once these resolve. Check with `npx vercel domains inspect withnoid.com`.

## How to run

Open `index.html` in a browser, or serve the folder:

```sh
python3 -m http.server 8000
# then visit http://localhost:8000
# freeze the animation on one frame: http://localhost:8000/?t=1500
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
