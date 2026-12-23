#!/bin/sh
# Create ./secrets, the files docker-compose.yml mounts into the containers.
#
# Secrets are files, not environment variables: a variable shows in
# `docker inspect`, is inherited by every child process and lands in crash
# reports; a file is seen only by the containers it is mounted in.
#
# Each password is drawn once, and the URLs that carry it are written from
# that one value, so a URL and the server it opens cannot disagree.
# Refuses to overwrite: new passwords for an existing database would lock the
# engine out of it.
set -eu
cd "$(dirname "$0")"
if [ -e secrets ]; then
  echo "secrets/ already exists; remove it first to start over" >&2
  exit 1
fi
umask 077
mkdir secrets
umask 022 # the files are mounted into containers that run as other users

put() { printf '%s' "$2" > "secrets/$1"; }

owner=$(openssl rand -hex 16)
app=$(openssl rand -hex 16)
redis=$(openssl rand -hex 32)

put postgres-password "$owner"
put app-db-password "$app"
put redis-password "$redis"
put database-url-owner "postgresql://sawabona:$owner@postgres:5432/sawabona"
put database-url-app "postgresql://sawabona_app:$app@postgres:5432/sawabona"
put redis-url "redis://:$redis@redis:6379"
put encryption-key "$(openssl rand -base64 32)"
put admin-api-key "$(openssl rand -hex 32)"
put jwt-secret "$(openssl rand -hex 48)"
put edge-secret "$(openssl rand -hex 32)"

echo "secrets/ written (the directory is readable by you only)"
