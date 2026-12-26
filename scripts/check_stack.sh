#!/usr/bin/env bash
#
# check_stack.sh - health, connectivity and safety checks for cyber_next_genai
#
# Usage:   bash scripts/check_stack.sh [--no-public] [--no-logs] [--help]
# Exit:    0 = no FAIL   1 = at least one FAIL   2 = cannot run
# Safe:    changes nothing (starts one temporary --rm container for network
#          tests). Prints no passwords or keys; the report does contain
#          container names, domains and ports.
# Needs:   bash 4+, docker with compose v2, curl, and a .env in the project root.

set -u -o pipefail

NO_PUBLIC=0
NO_LOGS=0
for arg in "$@"; do
  case $arg in
    --no-public) NO_PUBLIC=1 ;;
    --no-logs)   NO_LOGS=1 ;;
    -h|--help)   sed -n '3,11p' "$0"; exit 0 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

# Project root: works from scripts/ or from the root itself
ROOT=$(cd "$(dirname "$0")" && pwd)
[ -f "$ROOT/docker-compose.yml" ] || ROOT=$(dirname "$ROOT")
cd "$ROOT" || exit 2
[ -f docker-compose.yml ] && [ -f .env ] || { echo "docker-compose.yml or .env not found in $ROOT" >&2; exit 2; }
docker info >/dev/null 2>&1 || { echo "cannot talk to Docker (run as root?)" >&2; exit 2; }

NET=cyber-next-genai-network
PROJECT=cyber-next-genai
TEST_IMAGE=${TEST_IMAGE:-registry.docker.ir/nginx:1.27-alpine}

if [ -t 1 ]; then G=$'\e[32m'; R=$'\e[31m'; Y=$'\e[33m'; N=$'\e[0m'; else G=; R=; Y=; N=; fi
RESULTS=$(mktemp) || exit 2
trap 'rm -f "$RESULTS"' EXIT

pass()  { echo P >>"$RESULTS"; printf '  %sPASS%s  %s\n' "$G" "$N" "$*"; }
fail()  { echo F >>"$RESULTS"; printf '  %sFAIL%s  %s\n' "$R" "$N" "$*"; }
warn()  { echo W >>"$RESULTS"; printf '  %sWARN%s  %s\n' "$Y" "$N" "$*"; }
info()  { printf '  info  %s\n' "$*"; }
title() { printf '\n== %s ==\n' "$*"; }

envval() { grep -E "^$1=" .env | tail -1 | cut -d= -f2- | tr -d "\"'\r"; }
cid()    { docker ps -aq --filter "label=com.docker.compose.project=$PROJECT" \
                      --filter "label=com.docker.compose.service=$1" | head -1; }
running(){ local i; i=$(cid "$1"); [ -n "$i" ] && [ "$(docker inspect -f '{{.State.Running}}' "$i")" = true ]; }

DOMAIN=$(envval PUBLIC_DOMAIN); DOMAIN=${DOMAIN:-iranbranch.ir}
UI_MODE=0; [ "$(envval APISIX_CONFIG)" = config.ui.yaml ] && UI_MODE=1

# ---------------------------------------------------------------------------
title "1. Configuration"
if SERVICES=$(docker compose --profile '*' config --services 2>/dev/null); then
  pass "compose files are valid"
else
  fail "compose files are invalid:"; docker compose --profile '*' config -q 2>&1 | head -5
  echo "Fix the compose error first."; exit 1
fi
EXTRA=deploy/guardrails/nemo-guardrails/docker-compose.yml
[ -f "$EXTRA" ] && SERVICES=$(printf '%s\nnemo-guardrails\n' "$SERVICES")
SERVICES=$(printf '%s\n' "$SERVICES" | sort -u)
[ "$UI_MODE" = 1 ] || SERVICES=$(printf '%s\n' "$SERVICES" | grep -vx apisix-etcd)

if git rev-parse --is-inside-work-tree >/dev/null 2>&1 && git ls-files --error-unmatch .env >/dev/null 2>&1; then
  warn ".env is tracked by git (run: git rm --cached .env, then rotate secrets)"
fi
WEAK=$(grep -iE '^[A-Z0-9_]*(PASSWORD|SECRET|KEY|MODIFIER|SALT|AUTH)[A-Z0-9_]*=.*(admin@1234|change-?me|password123|ShuffleOpenSearch1)' .env | cut -d= -f1 | tr '\n' ' ')
[ -z "$WEAK" ] && pass "no known weak values in .env" || warn "weak or placeholder values: $WEAK"
DUP=$(grep -oE '^[A-Za-z_][A-Za-z0-9_]*=' .env | sort | uniq -d | tr -d '=' | tr '\n' ' ')
[ -z "$DUP" ] && pass "no duplicate keys in .env" || warn "duplicate keys in .env (last one wins): $DUP"

# ---------------------------------------------------------------------------
title "2. Services"
docker network inspect "$NET" >/dev/null 2>&1 && pass "network $NET exists" || fail "network $NET is missing"
for s in $SERVICES; do
  id=$(cid "$s")
  if [ -z "$id" ]; then fail "$s: not created"; continue; fi
  IFS='|' read -r name state health code oom nets < <(docker inspect -f '{{.Name}}|{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}|{{.State.ExitCode}}|{{.State.OOMKilled}}|{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$id")
  name=${name#/}
  case $s in
    *-init)
      [ "$state" = exited ] && [ "$code" = 0 ] && pass "$s: finished successfully" || fail "$s: state=$state exit=$code" ;;
    *)
      if   [ "$state" != running ];  then fail "$s: state=$state exit=$code oom=$oom"
      elif [ "$health" = unhealthy ]; then fail "$s: unhealthy"
      elif [ "$health" = starting ];  then warn "$s: still starting"
      elif ! grep -qw -- "$NET" <<<"$nets"; then fail "$s: not attached to $NET"
      else pass "$s: running (health: $health)"; fi ;;
  esac
  [[ $name =~ ^[0-9a-f]{12}_ ]] && warn "$s: temporary name $name (interrupted recreate; docker rename it)"
done

# ---------------------------------------------------------------------------
title "3. Network and HTTP (from inside $NET)"
if ! docker image inspect "$TEST_IMAGE" >/dev/null 2>&1; then
  warn "test image $TEST_IMAGE not present, skipping (set TEST_IMAGE=...)"
else
  KEY=$(envval SHUFFLE_DEFAULT_APIKEY); export KEY
  OUT=$(docker run --rm -i --network "$NET" -e KEY -e SERVICES="$(echo $SERVICES)" --entrypoint sh "$TEST_IMAGE" -s <<'INNER'
has() { case " $SERVICES " in *" $1 "*) return 0;; esac; return 1; }
# service  host  port
while read -r s h p; do
  has "$s" || continue
  if ! getent hosts "$h" >/dev/null 2>&1; then echo "F|$h:$p name does not resolve"
  elif nc -z -w 3 "$h" "$p" 2>/dev/null; then echo "P|tcp $h:$p"
  else echo "F|tcp $h:$p closed"; fi
done <<'T'
neo4j neo4j 7474
neo4j neo4j 7687
redis redis 6379
minio minio 9000
qdrant qdrant 6333
clickhouse clickhouse 8123
apisix apisix 9080
apisix-etcd apisix-etcd 2379
bifrost bifrost 8080
ollama ollama 11434
open-webui open-webui 8080
neodash neodash 5005
graphlytic graphlytic 8080
presidio-analyzer presidio-analyzer 3000
presidio-anonymizer presidio-anonymizer 3000
nemo-guardrails nemo-guardrails 8000
mcp_cypher mcp-cypher 8000
mcp mcp 8001
rabbitmq rabbitmq 5672
postgres-mlflow postgres-mlflow 5432
mlflow mlflow 5000
postgres-langfuse postgres-langfuse 5432
langfuse-web langfuse-web 3000
postgres-keycloak postgres-keycloak 5432
keycloak keycloak 8080
kafka kafka 9092
streampipes-nats streampipes-nats 4222
streampipes-couchdb streampipes-couchdb 5984
streampipes-backend streampipes-backend 8030
streampipes-ui streampipes-ui 8088
shuffle-opensearch shuffle-opensearch 9200
shuffle-backend shuffle-backend 5001
shuffle-frontend shuffle-frontend 80
T
# service  method  expected  url
while read -r s m want url; do
  has "$s" || continue
  got=$(curl -s -o /dev/null -m 10 -X "$m" -w '%{http_code}' "$url")
  if [ "$got" = "$want" ]; then echo "P|$m $url -> $got"; else echo "F|$m $url -> $got (expected $want)"; fi
done <<'T'
apisix GET 200 http://apisix:9080/gw/health
apisix GET 401 http://apisix:9080/v1/models
apisix POST 401 http://apisix:9080/pii/analyze
keycloak GET 200 http://keycloak:8080/auth/realms/cyber/.well-known/openid-configuration
bifrost GET 200 http://bifrost:8080/health
ollama GET 200 http://ollama:11434/api/tags
qdrant GET 200 http://qdrant:6333/readyz
minio GET 200 http://minio:9000/minio/health/live
clickhouse GET 200 http://clickhouse:8123/ping
mlflow GET 200 http://mlflow:5000/health
langfuse-web GET 200 http://langfuse-web:3000/api/public/health
presidio-analyzer GET 200 http://presidio-analyzer:3000/health
presidio-anonymizer GET 200 http://presidio-anonymizer:3000/health
streampipes-couchdb GET 200 http://streampipes-couchdb:5984/_up
shuffle-frontend GET 200 http://shuffle-frontend/
T
if has shuffle-backend; then
  if [ -z "$KEY" ]; then echo "W|SHUFFLE_DEFAULT_APIKEY empty, Shuffle API not tested"
  else
    got=$(curl -s -o /dev/null -m 15 -H "Authorization: Bearer $KEY" -w '%{http_code}' http://shuffle-frontend/api/v1/users/getusers)
    case $got in 200) echo "P|Shuffle API end to end";; 401|403) echo "W|Shuffle API key in .env is not valid (rotated in UI?)";; *) echo "F|Shuffle API -> $got";; esac
  fi
fi
echo DONE
INNER
  )
  unset KEY
  while IFS='|' read -r r msg; do
    case $r in P) pass "$msg";; F) fail "$msg";; W) warn "$msg";; esac
  done <<<"$OUT"
  grep -qx DONE <<<"$OUT" || fail "network test container did not finish"
fi

# ---------------------------------------------------------------------------
title "4. Application checks"
if running shuffle-opensearch; then
  es=$(docker exec "$(cid shuffle-opensearch)" sh -c 'curl -ks -m 10 -u "admin:$OPENSEARCH_INITIAL_ADMIN_PASSWORD" https://localhost:9200/_cluster/health')
  case $es in
    *'"status":"green"'*)  pass "Shuffle OpenSearch: green" ;;
    *'"status":"yellow"'*) pass "Shuffle OpenSearch: yellow (normal on a single node)" ;;
    *) fail "Shuffle OpenSearch: red or not answering / wrong password" ;;
  esac
fi
if running shuffle-orborus && [ "$(envval SHUFFLE_SWARM_CONFIG)" = run ]; then
  [ "$(docker info -f '{{.Swarm.LocalNodeState}}')" = active ] && pass "Docker Swarm active" || fail "Docker Swarm not active"
  while read -r n rep; do
    [ -z "$n" ] && continue
    [ "${rep%%/*}" = "${rep##*/}" ] && pass "swarm $n $rep" || fail "swarm $n $rep"
  done < <(docker service ls --format '{{.Name}} {{.Replicas}}' 2>/dev/null | awk '{print $1, $2}')
fi
if running streampipes-couchdb; then
  dbs=$(docker exec "$(cid streampipes-couchdb)" sh -c 'curl -s -m 10 -u "$COUCHDB_USER:$COUCHDB_PASSWORD" http://127.0.0.1:5984/_all_dbs')
  [[ $dbs == *'"_users"'* && $dbs == *'"_replicator"'* ]] && pass "CouchDB system databases" || fail "CouchDB: _users/_replicator missing or login failed"
fi
if running ollama; then
  m=$(docker exec "$(cid ollama)" ollama list 2>/dev/null | tail -n +2 | wc -l)
  [ "$m" -gt 0 ] && pass "Ollama models installed: $m" || fail "Ollama has no models"
fi
if [ "$UI_MODE" = 1 ] && running apisix; then
  n=$(curl -s -m 8 --noproxy '*' -o /dev/null -w '%{http_code}' http://127.0.0.1:9180/ui/)
  [ "$n" = 200 ] && pass "APISIX dashboard answers" || fail "APISIX dashboard -> $n"
fi

# ---------------------------------------------------------------------------
title "5. Nginx and domains"
if running nginx; then
  NGX=$(cid nginx)
  docker exec "$NGX" nginx -t >/dev/null 2>&1 && pass "nginx -t" || fail "nginx -t failed"
  HOSTS=$(grep -E '^[[:space:]]*server_name' deploy/nginx/nginx.conf | tr -d ';\r' | awk '{for(i=2;i<=NF;i++) if($i!="_") print $i}' | sort -u)
  JAR=$(mktemp)
  for h in $HOSTS; do
    h=${h/iranbranch.ir/$DOMAIN}
    code=$(curl -s -m 10 --noproxy '*' -o /dev/null -w '%{http_code}' -H "Host: $h" http://127.0.0.1/)
    case $code in
      000|502|503|504) if [ "$h" = "apisix.$DOMAIN" ] && [ "$UI_MODE" = 0 ]; then info "$h local $code (dashboard is off)"
                       else fail "$h local -> $code (upstream down)"; fi ;;
      *) pass "$h local -> $code" ;;
    esac
    if [ "$NO_PUBLIC" = 0 ]; then
      : >"$JAR"   # the CDN may answer 307 with a cookie first, so follow with a cookie jar
      pub=$(curl -sL --max-redirs 5 -m 15 -c "$JAR" -b "$JAR" -o /dev/null -w '%{http_code}' "https://$h/")
      case $pub in
        000*|5*) warn "$h public -> $pub (DNS, CDN or certificate)" ;;
        *) pass "$h public -> $pub" ;;
      esac
    fi
  done
  rm -f "$JAR"
else
  fail "nginx is not running"
fi

# ---------------------------------------------------------------------------
title "6. Exposure (ports open on all interfaces)"
OPEN=$( { docker ps --format '{{.Ports}}' | tr ',' '\n' | grep -oE '(0\.0\.0\.0|\[::\]):[0-9]+(-[0-9]+)?' | sed 's/.*://'
          docker service ls --format '{{.Ports}}' 2>/dev/null | grep -oE '\*:[0-9]+' | sed 's/.*://'
        } | sort -un | grep -vxE '80|443' | tr '\n' ' ')
[ -z "$OPEN" ] && pass "only 80/443 published" || warn "published besides 80/443: $OPEN(check the external firewall)"

# ---------------------------------------------------------------------------
title "7. Leftovers, logs, resources"
dead=$(docker ps -a --filter status=exited --filter status=created --filter status=dead --format '{{.Names}}|{{.Label "com.docker.compose.project"}}' | awk -F'|' '$2==""{print $1}' | wc -l)
[ "$dead" -eq 0 ] && pass "no stopped containers outside compose" || warn "$dead stopped container(s) outside compose (docker ps -a)"
if [ "$NO_LOGS" = 0 ]; then
  for s in $SERVICES; do
    id=$(cid "$s"); [ -z "$id" ] && continue
    n=$(docker logs --since 10m "$id" 2>&1 | grep -ciE '\b(error|fatal|panic)\b')
    [ "$n" -gt 50 ] && warn "$s: $n error lines in 10 minutes"
  done
fi
use=$(df -P / | awk 'NR==2{gsub("%","",$5); print $5}')
[ "$use" -lt 85 ] && pass "disk usage ${use}%" || warn "disk usage ${use}%"
info "$(free -h | awk '/^Mem:/{print "memory available: "$7" of "$2}')"

# ---------------------------------------------------------------------------
P=$(grep -c P "$RESULTS"); W=$(grep -c W "$RESULTS"); F=$(grep -c F "$RESULTS")
printf '\n== Summary: %s PASS, %s WARN, %s FAIL ==\n' "$P" "$W" "$F"
[ "$F" -eq 0 ]