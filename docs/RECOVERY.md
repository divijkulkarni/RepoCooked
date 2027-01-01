# Backup and recovery

Keep operator backups encrypted outside the checkout and outside build contexts. Restrict access to the database owner and recovery team. Store the original secret set separately. Never regenerate credentials to restore an existing cluster.

## Desktop

Stop the launcher and verify no active local workers. Back up the configured SQLite database and any associated WAL and shared-memory files as one consistent set. Test a copy using a separate DATABASE_URL and run SQLite integrity_check before returning to service. Exported reviews and downloaded reports require their own backup.

## Hardened PostgreSQL 16

Stop accepting work and drain all jobs. Stop the host supervisor after the last job. Leave the database running. Use a trusted Linux shell and the original Compose project. These commands write a new backup and a new isolated restore database. Set BACKUP_DIR to an existing protected directory outside the project. Do not redirect binary output through Windows PowerShell.

```bash
set -euo pipefail
umask 077
dc=(docker compose --env-file .env.production -f compose.production.yml)
: "${BACKUP_DIR:?set a protected backup directory}"
stamp=$(date -u +%Y%m%d%H%M%S)
dump="$BACKUP_DIR/repocooked-$stamp.dump"
test ! -e "$dump"
"${dc[@]}" exec -T db pg_dump -U repocooked -Fc repocooked > "$dump"
test -s "$dump"
sha256sum "$dump" > "$dump.sha256"
sha256sum -c "$dump.sha256"
restore="restore_$stamp"
"${dc[@]}" exec -T db createdb -U repocooked "$restore"
"${dc[@]}" exec -T db pg_restore --exit-on-error -U repocooked -d "$restore" < "$dump"
for database in repocooked "$restore"; do
  "${dc[@]}" exec -T db psql -X -v ON_ERROR_STOP=1 -U repocooked -d "$database" -c 'SELECT version_num FROM alembic_version; SELECT status,count(*) FROM scans GROUP BY status; SELECT count(*) FROM findings;'
done
```

The example assumes the isolated stack's local socket authentication and existing database roles. On a different host provision matching roles and protected authentication first. Only restore trusted dumps into an empty isolated target. Verify owners, grants, exact scan IDs, timestamps, finding counts and sampled reports. [PostgreSQL restore documentation](https://www.postgresql.org/docs/16/app-pgrestore.html)

For recovery, keep writes stopped, verify the candidate against the restored copy and obtain operator approval before switching the protected database URL. Recheck migration head and login. Consider session revocation because restored auth rows can reappear. Redis grants and volatile archives do not survive a complete loss. Resubmit affected work. Preserve old volumes and tested image IDs until acceptance. A source patch cannot roll back a database migration.
