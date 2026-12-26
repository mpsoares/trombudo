#!/bin/sh
# Restores /backup/backup.tar into an empty database. Deletes nothing: files that exist are moved aside.
set -eu
umask 077
work=/backup/work
rm -rf "$work"
mkdir -p "$work"
tar -C "$work" -xf /backup/backup.tar
cd "$work"
sha256sum -c SHA256SUMS

tables=$(psql -v ON_ERROR_STOP=1 -Atc "select count(*) from pg_class where relkind = 'r' and pg_get_userbyid(relowner) = current_user")
if [ "$tables" != 0 ]; then
  echo "The database $PGDATABASE is not empty. Nothing was changed." >&2
  exit 1
fi

pg_restore --dbname="$PGDATABASE" --no-owner --no-privileges --exit-on-error --single-transaction database.dump

aside="/data/before-restore-$(date -u +%Y%m%d%H%M%S)"
for folder in keys reports; do
  if [ -e "/data/$folder" ]; then
    mkdir -p "$aside"
    mv "/data/$folder" "$aside/"
  fi
done
tar -C /data -xf files.tar
echo "Restored a backup of portal version $(cat portal-version)."
rm -rf "$work"
