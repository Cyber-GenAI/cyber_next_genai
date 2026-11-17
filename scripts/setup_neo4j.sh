#!/usr/bin/env bash
# =============================================================================
# Create the Neo4j constraints and indexes the project needs, then show the schema status.
# ساختن محدودیت‌ها (constraint) و ایندکس‌های لازم پروژه در Neo4j و نمایش وضعیت schema.
#
# It runs `attack-chain schema init --target neo4j` until Neo4j accepts it - a database that has
# only just started refuses connections for a while - and then `attack-chain schema status`.
# `schema init` is idempotent, so running this script again is safe.
# دستور `attack-chain schema init --target neo4j` را تا وقتی Neo4j بپذیرد تکرار می‌کند (پایگاهی که
# تازه بالا آمده مدتی اتصال را نمی‌پذیرد) و سپس `attack-chain schema status` را اجرا می‌کند.
# `schema init` تکرارپذیر است؛ اجرای دوبارهٔ این اسکریپت بی‌خطر است.
#
# Connection settings come from .env (NEO4J_URI, NEO4J_USER, NEO4J_PASSWORD), read by attack-chain
# from the directory this script is run in - run it from the repository root, where .env lives.
# تنظیمات اتصال از .env خوانده می‌شود؛ این اسکریپت را از ریشهٔ مخزن اجرا کنید، جایی که .env هست.
#
# Environment / متغیرهای محیطی:
#   SETUP_TIMEOUT    seconds to keep trying (default 120) / مهلت تلاش به ثانیه
#   SETUP_INTERVAL   seconds between attempts (default 3) / فاصلهٔ تلاش‌ها به ثانیه
#
# Exit code: 0 done, 1 Neo4j not ready in time or the schema is incomplete, 2 bad configuration
# or attack-chain not installed, 130 interrupted.
# =============================================================================
set -euo pipefail

timeout="${SETUP_TIMEOUT:-120}"
interval="${SETUP_INTERVAL:-3}"

for value in "$timeout" "$interval"; do
  if [[ ! "$value" =~ ^[0-9]+$ ]]; then
    echo "SETUP_TIMEOUT and SETUP_INTERVAL must be whole numbers of seconds." >&2
    exit 2
  fi
done

if ! command -v attack-chain >/dev/null 2>&1; then
  echo "attack-chain is not installed (or its virtual environment is not active)." >&2
  echo "Run:  pip install -e .   inside a virtual environment, from the repository root." >&2
  exit 2
fi

deadline=$((SECONDS + timeout))
while true; do
  code=0
  attack-chain schema init --target neo4j || code=$?
  case "$code" in
    0) break ;;
    2) echo "Configuration problem (see above): fix .env and run this script again." >&2; exit 2 ;;
    130) exit 130 ;;
  esac
  if ((SECONDS >= deadline)); then
    echo "Neo4j did not accept the schema within ${timeout}s (last exit code $code)." >&2
    exit 1
  fi
  echo "Neo4j is not ready yet (exit code $code); trying again in ${interval}s ..." >&2
  sleep "$interval"
done

attack-chain schema status --target neo4j
