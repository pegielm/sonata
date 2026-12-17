#!/bin/sh
# Nightly storefront backup. Runs from the host's cron as root:
#   sudo /opt/ops/backup.sh   (see /etc/sudoers.d/ops-backup)
# Pushes the archive to the warehouse share and prunes copies older than 14 days.
set -eu
STAMP=$(date +%Y%m%d)
tar czf "/var/backups/storefront-$STAMP.tgz" /app /srv/uploads 2>/dev/null || true
# docker exec storefront-db pg_dump ... (moved to the ops host)
find /var/backups -name 'storefront-*.tgz' -mtime +14 -delete
