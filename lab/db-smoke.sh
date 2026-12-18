#!/usr/bin/env bash
set -euo pipefail

# All credentials and SQL data are disposable, randomly generated, and never
# written to source control. The two services have no published host ports.
network="skyski-azul-lab-$$"
database="skyski-azul-db-$$"
cleanup() {
  docker rm -fv "$database" >/dev/null 2>&1 || true
  docker network rm "$network" >/dev/null 2>&1 || true
}
trap cleanup EXIT
docker pull mariadb:11.4
docker network create --internal "$network" >/dev/null
test "$(docker network inspect --format '{{.Internal}}' "$network")" = true

export MARIADB_ROOT_PASSWORD="$(python -c 'import secrets; print(secrets.token_hex(32))')"
export AZUL_LAB_DB_PASSWORD="$(python -c 'import secrets; print(secrets.token_hex(32))')"
docker run --detach --name "$database" --network "$network" --network-alias db \
  -e MARIADB_ROOT_PASSWORD mariadb:11.4 >/dev/null
ready=false
for i in $(seq 1 60); do
  if docker exec "$database" healthcheck.sh --connect --innodb_initialized >/dev/null 2>&1; then
    ready=true
    break
  fi
  sleep 2
done
if [[ "$ready" != true ]]; then
  echo "MariaDB did not become ready" >&2
  exit 1
fi
# Hex-only synthetic password; fixed lab-only database and account names.
docker exec -i -e MYSQL_PWD="$MARIADB_ROOT_PASSWORD" "$database" mariadb -uroot <<SQL
CREATE DATABASE azul_lab CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE DATABASE azul_stats CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'azul_lab'@'%' IDENTIFIED BY '$AZUL_LAB_DB_PASSWORD';
GRANT ALL PRIVILEGES ON azul_lab.* TO 'azul_lab'@'%';
GRANT ALL PRIVILEGES ON azul_stats.* TO 'azul_lab'@'%';
SQL
docker run --rm --network "$network" --read-only --tmpfs /tmp --cap-drop ALL \
  --security-opt no-new-privileges --user 65534:65534 \
  -e AZUL_LAB_DB_PASSWORD -v "$PWD/candidate:/candidate:ro" \
  -v "$PWD/lab/probe.py:/probe.py:ro" skyski-azul-lab:ci python /probe.py db
