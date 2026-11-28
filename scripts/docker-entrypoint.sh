#!/bin/sh
set -eu

if [ -z "${NOID_DATABASE_URL:-}" ] && [ -n "${DATABASE_URL:-}" ]; then
  NOID_DATABASE_URL=$(printf '%s' "$DATABASE_URL" | sed -E 's#^postgres(ql)?://#postgresql+psycopg://#')
  export NOID_DATABASE_URL
fi

if [ -z "${NOID_ACCESS_JSON:-}" ] && [ "${NOID_ALLOW_OPEN:-0}" != "1" ]; then
  echo "NOID_ACCESS_JSON is required in the container. Set NOID_ALLOW_OPEN=1 to run the open lab demo on purpose." >&2
  exit 1
fi

if [ "${NOID_SEED_ON_START:-1}" = "1" ]; then
  noid agent seed
fi

exec noid serve
