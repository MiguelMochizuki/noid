# Handoff

## Current status

- The project is now **Noid** (working name). It was previously "Xeque". The GitHub repo and the README still say Xeque.
- The product definition lives in the RFC on the `docs/noid-rfc` branch (`docs/rfc-noid.md`), which is not merged into `main` yet.
- Branch `feat/landing-page` has a first static landing page: `index.html`.

## What was done

- `index.html` is a single self-contained page, in Portuguese, with inline CSS, no JS, and no external assets.
  - It has a pure black background, white monospace text, and one radiant green circle (`#00ff41`, CSS `border-radius: 50%` with a glow). There are no other colors.
  - "Noid" label at the top.
  - Headline "Cibersegurança é com a gente": first with "a" and "gente" separated, then together lower on the page.
  - ASCII geometric shapes run down the left and right edges. They are fixed, decorative, and `aria-hidden`.
  - A central ASCII diagram shows external requests from both sides converging on the green circle ("bloqueado"), with the protected assets list below.
- It was checked in headless Chrome at 1440px and 375px wide, with no horizontal scroll.

## Next steps

- Deploy (next task): the page is static, so any static host works (Vercel, Netlify, Cloudflare Pages, GitHub Pages).
- Decide whether to rename the README and the repo to Noid.
- Decide whether the page needs a call to action (pilot contact or waitlist). There is none yet.

## Open questions

- Who is the page's primary audience: pilot buyers (security or infrastructure managers) or a pitch or review audience?

## How to run

Open `index.html` in a browser, or serve the folder:

```sh
python3 -m http.server 8000
# then visit http://localhost:8000
```
