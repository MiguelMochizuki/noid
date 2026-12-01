# Public site bundle

The pieces of https://withnoid.com that are not in the main code. `scripts/build-site.sh` combines them with the repo's `index.html` and `src/noid/app` into `dist/site/`.

- `app-readonly/`: replacements for four operator app files. `api.js` serves `/api/<endpoint>` from `/demo-data/<endpoint>.json` and refuses writes. `incident.js`, `logs.js` and `tasks.js` drop the action buttons, the contain/revert menu items and card dragging. They are full copies of the `src/noid/app` files with those edits. When the originals change, redo the edits here.
- `demo-data/`: a synthetic snapshot (8 fictional devices, 4 incidents) that the read-only app reads.
- `vercel.json`: a static output with no build step on Vercel.

Deploy (the Vercel project is not connected to Git):

```sh
scripts/build-site.sh
cd dist/site
npx vercel deploy        # preview; check it, then:
npx vercel promote <preview-url>
```

Never run `vercel deploy` from the repo root. `.vercelignore` there ships only `index.html`, which would replace the bundle and take down `/app`.
