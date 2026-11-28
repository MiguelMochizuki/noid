# Handoff

## Current status

- The project is **Noid** (working name), previously "Xeque". The GitHub repo and the README still say Xeque.
- Noid is a Hack IA Brasil project (Segurança track). The product docs live on the `docs/noid-rfc` branch, which is not merged into `main` yet:
  - `docs/rfc-noid.md`: the RFC.
  - `docs/noid-guia-hack-ia-brasil.md`: hackathon answers, demo script and scope.
  - `docs/validacao-mercado-seguranca-redes-iot.md`: market validation.
- **Audience: enterprise / corporate networks** (decided by the user). The docs mention hospital networks as a first segment, but the site targets enterprise.
- **Deploy is on hold.** The repo is private, and the site is built and viewed locally only. A `.vercelignore` that ships only `index.html` is already committed for when deploy resumes.
- Branch `feat/landing-page` has the landing page: `index.html`.

## What was done

- `index.html` is a single self-contained page in Portuguese, with inline CSS and JS and no external assets.
  - It has a pure black background, white monospace text, and one radiant green circle (`#00ff41`). There are no other colors.
  - **Top of page:** the "Noid" label, and the headline "Cibersegurança é com a gente" with "a" and "gente" separated. Below it, the positioning line ("Agente autônomo de resposta defensiva para redes corporativas") and a terminal prompt with a blinking cursor.
  - **ASCII render:** a live text scene drawn into three stacked `<pre>` layers (faint field, diagram, bright foreground) plus the CSS green circle.
    - Requests from both sides travel along the lines and burst on the circle, and a `bloqueados` counter goes up. The protected corporate assets box sits below.
    - It runs at about 15 fps and is deterministic: `?t=<ms>` renders one still frame.
    - `prefers-reduced-motion` gets a static frame.
  - The ASCII geometric shapes are fixed on the left and right edges.
  - The full headline "Cibersegurança é com a gente" appears together at the end, before the footer.
- It was checked in headless Chrome at 1440px and 375px wide, with no horizontal scroll.
- The devault.design ASCII library was evaluated and rejected. Its pieces are images and videos, not text, downloading requires a login, and no license was found.

## Next steps (the scroll)

Content comes from the docs on `docs/noid-rfc`. Keep the same ASCII style:

1. **Como funciona:** the four 60-second demo steps (alert → identify device → AI explains with evidence → operator approves → verify → revert, with timeline) as an ASCII flow.
2. **Para quem:** enterprise networks full of devices that can't run security software (cameras, printers, VoIP, access control), the on-call security analyst, and the security or infrastructure manager as the buyer.
3. **Por que importa:** Sony/Dyn US$ 2,7M (IoT-linked), IBM's R$ 7,19M average per breach in Brazil, and existing budget (Forescout, ClearPass). Link the sources. Don't present JBS or MGM as IoT cases.
4. **Limites:** human approval for every network action, rollback, lab pilot, simulated connector in the demo. Don't overstate.
5. **CTA:** still undecided (team contact, RFC link, or pilot interest).

## Open questions

- What should the CTA point to, and with what contact?
- Hackathon rule: the guide reserves coding for event day. Confirm the landing page is acceptable as pitch material.
- Rename the README and repo to Noid?

## How to run

Open `index.html` in a browser, or serve the folder:

```sh
python3 -m http.server 8000
# then visit http://localhost:8000
# freeze the animation on one frame: http://localhost:8000/?t=1500
```
