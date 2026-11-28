#!/bin/sh
set -eu

if [ -z "${NOID_DATABASE_URL:-}" ] && [ -n "${DATABASE_URL:-}" ]; then
  NOID_DATABASE_URL=$(printf '%s' "$DATABASE_URL" | sed -E 's#^postgres(ql)?://#postgresql+psycopg://#')
  export NOID_DATABASE_URL
fi

if [ "${NOID_SEED_ON_START:-1}" = "1" ]; then
  noid agent seed
fi

exec noid serve
