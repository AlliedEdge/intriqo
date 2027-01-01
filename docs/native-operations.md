# Native package operations

The amd64 package targets Ubuntu 26.04 with PostgreSQL 18, Python 3.14 and systemd. Install the operating system dependencies before an offline install. The package bundles the Python wheels for its runtime.

Install the package, run `sudo intriqo-native configure`, then get the first-run code with `sudo intriqo-native setup-code`. Use `sudo intriqo-native status` to check the whole deployment. The console's `/ready` endpoint reports API readiness and `/operational` covers the sensor, spool and investigation worker. Configure the capture interface in `/etc/intriqo-native/sensor.env` and restart `intriqo-native-sensor.service`.

The app signs short-lived worker tokens. Each worker has a separate UID and credential directory under `/run/intriqo-native/credentials`. The sensor and spool share a group only for the capture handoff. The app reads health files from separate directories and has no access to the spool database. Tokens and health files are recreated on boot. Preserve the root-owned configuration and signing key with the database backups.

## Upgrade and recovery

Back up the database, the root-owned configuration, the capture files and SQLite spool before upgrading. Stop the writers before making a filesystem snapshot of capture and spool storage. The package stops all runtime units before replacing files. PostgreSQL is the last service to stop. An enabled target restarts after migration. The RC6 upgrade retires the old credential files and invalidates the old service tokens while keeping the administrator and signing configuration.

If package configuration fails during migration, resolve the database or configuration error first, then run `sudo dpkg --configure intriqo-native`. Check `sudo intriqo-native status` and the native unit journals after recovery. Reuse the original `/etc/intriqo-native/database.env` for an existing PostgreSQL cluster. A schema downgrade or incompatible binary rollback may require restoring the pre-upgrade backup.

The usual Phase 1 delivery boundary applies to native installations. An event can replay after it reaches the retained capture file as a complete record. PostgreSQL deduplicates by event ID. Keep SQLite, capture and database backups together as appropriate for the recovery point. See [delivery and health details](runtime-reliability.md).

## Removal and purge

`sudo apt remove intriqo-native` and `sudo apt purge intriqo-native` stop the managed services and remove the volatile tokens and health state. Both operations preserve the operator configuration and application data for recovery. Reinstall and configure the package with its original configuration to reopen the retained installation.

## Destructive cleanup

Only after package purge and backup verification, separately remove these directories if you explicitly intend to destroy the corresponding data.

- `/etc/intriqo-native` contains the configuration, setup code and signing key.
- `/var/lib/intriqo-native` contains capture and delivery data and the staged Python runtime.
- `/var/lib/intriqo-native-db` contains PostgreSQL users, events and investigation data.

Deleting those directories prevents recovery without a backup. The service accounts may remain after purge so retained files keep their original ownership across reinstalls.
