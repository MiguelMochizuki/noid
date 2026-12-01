#!/usr/bin/env bash
# Builds the static bundle served at https://withnoid.com, from the repo only:
#
#   dist/site/public/index.html          the landing page (repo index.html)
#   dist/site/public/app/index.html      the operator app shell, marked noindex
#   dist/site/public/app/assets/         src/noid/app, with the read-only files from site/app-readonly
#   dist/site/public/demo-data/          site/demo-data, the synthetic data the read-only app reads
#   dist/site/vercel.json                static output, no build step on Vercel
#   dist/site/.vercel/project.json       copied from the repo's local .vercel link, if present
#
# Deploy from dist/site, never from the repo root (.vercelignore there ships only index.html):
#   scripts/build-site.sh && cd dist/site && npx vercel deploy
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
out="$root/dist/site"
app="$root/src/noid/app"

rm -rf "$out"
mkdir -p "$out/public/app/assets"

cp "$root/index.html" "$out/public/index.html"

# App assets: everything in src/noid/app but the shell page, then the read-only overrides.
rsync -a --exclude 'index.html' --exclude '.*' --exclude '__pycache__' "$app/" "$out/public/app/assets/"
cp "$root"/site/app-readonly/*.js "$out/public/app/assets/"

# The app shell, kept out of search results.
awk '{ print } /<title>Noid<\/title>/ && !done { print "  <meta name=\"robots\" content=\"noindex\">"; done = 1 }' \
  "$app/index.html" > "$out/public/app/index.html"
grep -q 'name="robots" content="noindex"' "$out/public/app/index.html" \
  || { echo "build-site: could not add noindex to app/index.html (no <title>Noid</title>?)" >&2; exit 1; }

cp -R "$root/site/demo-data" "$out/public/demo-data"
cp "$root/site/vercel.json" "$out/vercel.json"

if [ -f "$root/.vercel/project.json" ]; then
  mkdir -p "$out/.vercel"
  cp "$root/.vercel/project.json" "$out/.vercel/project.json"
else
  echo "build-site: no .vercel/project.json in the repo; run 'npx vercel link' in dist/site before deploying" >&2
fi

echo "build-site: $(find "$out/public" -type f | wc -l | tr -d ' ') files in $out/public"
