#!/bin/sh
# Writes /backup/backup.tar: the database, the encryption keys and the reports of this company.
set -eu
umask 077
work=/backup/work
rm -rf "$work" /backup/backup.tar
mkdir -p "$work" /data/reports
if ! ls /data/keys/key-*.xml > /dev/null 2>&1; then
  echo "The volume holds no encryption keys, so a backup would be incomplete. Nothing was written." >&2
  exit 1
fi
# The database first: every report it lists was already written when the files are copied.
pg_dump --format=custom --file="$work/database.dump"
tar -C /data -cf "$work/files.tar" keys reports
echo "$PORTAL_VERSION" > "$work/portal-version"
cd "$work"
sha256sum database.dump files.tar portal-version > SHA256SUMS
tar -cf /backup/backup.tar SHA256SUMS portal-version database.dump files.tar
rm -rf "$work"
sha256sum /backup/backup.tar
