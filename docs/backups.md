# Backups and restoring

[← Documentation](README.md)

Every run backs up the whole source and destination before changing either
vault. The files use the standard [age](https://age-encryption.org) format, so
recovery needs neither vault-mirror nor either server.

## What's in the backup directory

```text
backups/
├── key.age                    # the backup key, encrypted with BACKUP_PASSPHRASE
├── last-run.json              # the last run's outcome
├── state.json                 # login device ids
├── run.lock                   # held while a command uses the directory
├── folders/                   # ids of the folders runs created
├── source/
│   └── 20261014T030000Z/      # one snapshot
│       ├── vault.json.age
│       └── attachments/
│           └── <attachment id>.age
└── dest/
    └── …
```

A **snapshot** contains the configured personal vault or organization without
the trash, with every attachment. On file systems with hard links, a new
snapshot shares the attachment files the one before it holds instead of
downloading and storing them again. An unchanged vault gets no new snapshot.

Retention applies to directories that contain a snapshot document. Other files
and directories with snapshot IDs stay in place.
Snapshots are kept like this:

- everything from the last 24 hours,
- the newest of each older day, for `RETENTION_DAYS` (30 by default),
- and always the newest snapshot.

## Keep the key

The first run creates a random backup key and stores it in `key.age`, encrypted
with `BACKUP_PASSPHRASE`. You need **both** to read the backups, so keep copies
of both somewhere other than the backup disk. If `key.age` goes missing, runs
stop until you put it back.

If the newest snapshot is dated in the future, check the system clock. If the
clock is already correct, stop the daemon and make a separate copy of the
entire backup directory, including `key.age`. Verify you can export the
future-dated snapshots from that copy before moving those directories out of
the active `source` or `dest` directory. Then resume runs.

## Restore with vault-mirror

Stop the daemon first with `docker compose stop vault-mirror` or Ctrl-C in
the terminal running the native daemon.

Listing snapshots needs only `BACKUPS_DIR`. Exporting also needs
`BACKUP_PASSPHRASE` or `BACKUP_PASSPHRASE_FILE`. Neither command needs access to
the servers.

These commands list the source snapshots and export the newest one.
To recover a different snapshot, add `--snapshot ID` to `export`. For the
destination, add `--from dest` to **both** commands. Destination snapshots
show the vault before a run changes it.

The output directory must be new. It will contain **unencrypted vault data**.

**Docker Compose** writes to `backups/recovered` on the host. Pause anything
that copies or syncs the backup directory before exporting.

```sh
docker compose run --rm vault-mirror snapshots
docker compose run --rm vault-mirror export --output /data/recovered
```

**Without Docker**, export to `recovered` in your working directory.

```sh
vault-mirror --env-file vault-mirror.env snapshots
vault-mirror --env-file vault-mirror.env export --output ./recovered
```

If you're just testing the export, check the item and attachment counts on
the `Finished` line. Skip the import and delete the output directory.

To restore, import `export.json` from the output directory into an empty vault
with any Bitwarden client. Attach the files from
`attachments/<attachment id>/attachment` to their items. Each entry in
`vaultMirror.attachments` in `export.json` gives the attachment id, item id
and original file name. Use that name when you attach the file again.
Bitwarden imports do not restore the time a password last changed.

The export leaves out the hidden `vault-mirror` fields, so imported items are
not copies. To rebuild a lost destination, mirror into an empty one instead.

After importing, delete the output directory. Resume backup copies or syncs
only after you delete the unencrypted files.

If you restored into the same source account, the imported items have new ids.
The next run can stop because it would replace more than half of the old copies.
Preview that replacement, then apply it if the plan matches your recovery:

```sh
docker compose run --rm vault-mirror check --allow-mass-delete
docker compose run --rm vault-mirror run --allow-mass-delete
```

The flag applies to that run only. Without Docker, replace
`docker compose run --rm vault-mirror` with `vault-mirror --env-file vault-mirror.env`.

When you're done, restart the daemon with `docker compose up -d` or
`vault-mirror --env-file vault-mirror.env daemon`.

## An attachment without a file

An upload that stopped part way can leave an attachment that has no file. A
backup can't download it, so every run stops before it changes anything, with
an error such as:

```text
error: vault-mirror FAILED; during destination backup: downloading attachment <attachment id> of item <item id>: …
```

Until you fix it, no new snapshot of that vault is made and none is pruned, so
the last complete one stays. To export it, find its id with `snapshots` and pass
it to `export`:

```sh
docker compose run --rm vault-mirror snapshots --from dest
docker compose run --rm vault-mirror export --from dest --snapshot ID --output /data/recovered
```

For the source, use `--from source` instead.

To fix it, open the item in a Bitwarden client you trust, delete the attachment
the error names, and attach the file again if you have it, for example from the
export. If a later run stops at that copy because its attachments changed, see
[How copies are recognized](how-it-works.md#how-copies-are-recognized).

## Restore without vault-mirror

These commands write secrets unencrypted. Work in a private directory and
delete the files when done.

1. Decrypt the key. `age` asks for the passphrase:

   ```sh
   umask 077
   age -d -o key.txt backups/key.age
   ```

2. Set `snapshot` to the directory name you want from `backups/source`,
   then decrypt it:

   ```sh
   snapshot=20261014T030000Z
   age -d -i key.txt -o vault.json "backups/source/$snapshot/vault.json.age"
   ```

3. Import `vault.json` as **Bitwarden (json)**.

4. `vaultMirror.attachments` in `vault.json` lists each attachment's item,
   id and file name. Set `attachment_id` to the entry's `attachmentId` and
   decrypt it. Attach the recovered file to that item under its original name:

   ```sh
   attachment_id=3cf7629e91ba42c1
   age -d -i key.txt -o recovered-file "backups/source/$snapshot/attachments/$attachment_id.age"
   ```
