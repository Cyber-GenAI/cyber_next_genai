#!/usr/bin/env bash
# =============================================================================
# Start Neo4j with Docker Compose.
# راه‌اندازی Neo4j با Docker Compose.
#
# What it does / کاری که انجام می‌دهد:
#   1. checks that Docker and Docker Compose v2 are installed
#      بررسی می‌کند Docker و Docker Compose v2 نصب باشند
#   2. creates .env from .env.example when there is none, and stops while NEO4J_PASSWORD is
#      missing, shorter than 8 characters, still the placeholder "change-me", or contains a "$"
#      that is not inside single quotes (Docker Compose would expand it, the tool would not)
#      اگر .env نباشد از روی .env.example می‌سازد؛ و تا وقتی NEO4J_PASSWORD تنظیم نشده، کمتر از
#      ۸ نویسه است، هنوز مقدار نمونهٔ "change-me" است یا نویسهٔ $ بیرون از تک‌نقل‌قول دارد
#      (Docker Compose آن را بسط می‌دهد و ابزار نه) متوقف می‌شود
#   3. starts the neo4j service (docker-compose.yml) and waits until it is healthy
#      سرویس neo4j را اجرا می‌کند و منتظر می‌ماند تا سالم شود
#
# Usage / نحوهٔ اجرا:
#   scripts/installs_neo4j.sh                    Neo4j only / فقط Neo4j
#   scripts/installs_neo4j.sh --with-dashboard   Neo4j and NeoDash / Neo4j و NeoDash
#
# It needs no root rights, writes nothing outside this repository and never overwrites an
# existing .env.  The data lives in the Docker volumes neo4j_data and neo4j_logs.  The Neo4j
# plugins APOC, GDS and n10s are not used by this project, so none is downloaded.
# اجرای آن به دسترسی root نیاز ندارد، بیرون از این مخزن چیزی نمی‌نویسد و .env موجود را هرگز
# بازنویسی نمی‌کند. دادهٔ پایگاه در volumeهای neo4j_data و neo4j_logs می‌ماند. افزونه‌های APOC و
# GDS و n10s در این پروژه لازم نیستند.
#
# NEO4J_AUTH only takes effect the first time Neo4j starts on an empty data volume.  To start over
# with a new password (this DELETES the graph):  docker compose down -v
# NEO4J_AUTH فقط وقتی اثر دارد که Neo4j بار اول روی volume خالی بالا بیاید. برای شروع دوباره با
# گذرواژهٔ تازه (گراف پاک می‌شود):  docker compose down -v
# =============================================================================
set -euo pipefail

usage() {
  cat <<'TEXT'
usage: scripts/installs_neo4j.sh [--with-dashboard]

  --with-dashboard   also start NeoDash (http://localhost:5005)
  -h, --help         show this text
TEXT
}

with_dashboard=0
case "${1:-}" in
  "") ;;
  --with-dashboard) with_dashboard=1 ;;
  -h | --help) usage; exit 0 ;;
  *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
esac

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

if ! command -v docker >/dev/null 2>&1; then
  echo "docker is not installed. / Docker نصب نیست." >&2
  exit 2
fi
if ! docker compose version >/dev/null 2>&1; then
  echo "Docker Compose v2 ('docker compose') is not available. / Docker Compose v2 در دسترس نیست." >&2
  exit 2
fi

if [[ ! -f .env ]]; then
  cp .env.example .env
  chmod 600 .env
  echo "Created $root/.env from .env.example." >&2
fi

# One variable of .env as it is written (quotes included), read without running the file (it may
# hold characters a shell would act on).  The last assignment wins, as in the file itself.
raw_value_of() {
  sed -n "s/^$1=//p" .env | tail -n 1
}

# The same without one pair of quotes around it.
value_of() {
  raw_value_of "$1" | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'\$/\1/"
}

password="$(value_of NEO4J_PASSWORD)"
if [[ "$password" == "change-me" || ${#password} -lt 8 ]]; then  # an empty password is shorter than 8, too
  echo "Set NEO4J_PASSWORD in $root/.env first: at least 8 characters, and not the placeholder 'change-me'." >&2
  echo "ابتدا NEO4J_PASSWORD را در $root/.env تنظیم کنید: دست‌کم ۸ نویسه و غیر از مقدار نمونهٔ change-me." >&2
  exit 1
fi

# Docker Compose expands a "$" in an unquoted or double-quoted value of .env, the attack-chain tool does
# not, so the two would disagree about the password.  Inside single quotes both take it literally.
single_quoted="^'[^']*'\$"
raw_password="$(raw_value_of NEO4J_PASSWORD)"
if [[ "$raw_password" == *'$'* && ! "$raw_password" =~ $single_quoted ]]; then
  echo 'NEO4J_PASSWORD contains a "$" that is not inside single quotes: Docker Compose expands it and the attack-chain tool does not.' >&2
  echo "Write the value in single quotes in $root/.env, for example NEO4J_PASSWORD='...'." >&2
  echo 'NEO4J_PASSWORD نویسهٔ "$" بیرون از تک‌نقل‌قول دارد؛ Docker Compose آن را بسط می‌دهد ولی ابزار نه. مقدار را در تک‌نقل‌قول بنویسید.' >&2
  exit 1
fi

if [[ $with_dashboard -eq 1 ]]; then
  docker compose --profile dashboard up -d --wait
else
  docker compose up -d --wait neo4j
fi

echo
echo "Neo4j is up.  Browser: http://localhost:7474   Bolt: bolt://localhost:7687"
echo "Next / گام بعد:  scripts/setup_neo4j.sh"
