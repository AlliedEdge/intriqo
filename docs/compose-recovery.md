# Compose backup and recovery

Keep the prior release archive, its checksum manifest, the matching images, the private configuration, PostgreSQL backup and retained evidence together. Use an empty compatible volume set for restoration. Replaying the old binaries against an already migrated database can lose data.

## Capture a recovery point

1. Record the release version, project name and output of `./intriqo version`. Store each verified release artifact and image inventory. Back up `intriqo.env` with mode `0600`. It contains credentials and the signing key.
2. Stop evidence writers with `./intriqo stop sensor spool investigation app`. If you enabled ML, add `./intriqo --profile ml stop ml` before taking volume snapshots. Leave PostgreSQL running during the dump. Wait for the stop commands to finish.
3. Run the dump from the verified release directory.

   ```bash
   umask 077
   ./intriqo exec -T postgres sh -e -c \
     'PGPASSWORD="$POSTGRES_PASSWORD" pg_dump -U postgres -Fc intriqo' > intriqo-db.dump
   ./intriqo exec -T postgres pg_restore --list < intriqo-db.dump > intriqo-db.contents
   ```

4. Snapshot the named capture, spool and optional ML volumes with your volume backup tool while the writers remain stopped. `docker volume ls --filter label=com.docker.compose.project=PROJECT` identifies the volumes for your project. Record the mapping from each volume to its backup, and retain checksums plus the original ownership and modes. Keep evidence, model paths and the private configuration under restricted access. The PostgreSQL dump is the database recovery point.
5. Resume the installed release with `./intriqo up -d --wait` and confirm `/operational` returns ready. Add `--profile ml` for an ML deployment.

## Restore into a separate project

Use the exact release and PostgreSQL major version that produced the dump. Provision a separate host or use an isolated project and a separate loopback port. Keep the database passwords and signing key from the original configuration. If restoring to a different browser origin, update the origin, port, and trusted hosts together and sign in again.

1. Start PostgreSQL alone with `./intriqo -p RESTORE up -d --wait postgres`. Initialization creates the database roles from the restored private configuration.
2. Confirm this is the disposable restore project with `./intriqo -p RESTORE ps`. Restore into the newly initialized, empty `intriqo` database with its roles present.

   ```bash
   ./intriqo -p RESTORE exec -T postgres sh -e -c \
     'PGPASSWORD="$POSTGRES_PASSWORD" pg_restore --exit-on-error --single-transaction -U postgres -d intriqo' \
     < intriqo-db.dump
   ```

3. Restore the capture, spool and optional ML volume snapshots to the corresponding volumes for `RESTORE`, with all writers stopped. Keep the original SQLite database and retained inputs from the same recovery point. Use a trusted volume restore tool that preserves numeric ownership. Point the ML profile at your verified operator-supplied models.
4. Start the rest of the prior release with `./intriqo -p RESTORE up -d --wait`. Check migration output, `/operational`, administrator login, expected event IDs and representative investigation state before accepting the restore. Start the ML profile if applicable.
5. Move operators to the verified restored installation. Keep the failed deployment stopped and retain its evidence for review. Records created after the backup require a separate reconciliation step and may only exist in the stopped deployment.
