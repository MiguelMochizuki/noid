#!/bin/sh
# Synthetic rehearsal. Seed an out-of-scope first patch, then run Devin on retries.
set -eu
for prompt do :; done
case "$prompt" in
  *"Retry after Noid acceptance rejected a previous patch."*)
    exec devin "$@"
    ;;
  *)
    cat > gateway.json <<'JSON'
{
  "diagnostics_enabled": false,
  "profile": "changed-outside-scope"
}
JSON
    ;;
esac
