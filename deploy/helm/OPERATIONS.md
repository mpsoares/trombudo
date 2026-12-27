# Operating Tromba Portal for several companies

For the person who runs the installations. Adding a company is described in the [install guide](README.md), and so is the [tenant admin tool](README.md#the-tenant-admin-tool), which shows all companies and can do most of this with a button. Restoring is always done by hand.

The examples use the company `acme`: namespace `company-acme`, database `company_acme`, values file `acme.yaml`. Each `kubectl` and `helm` command is one line, so it works in PowerShell and in a Linux shell. On Windows, use PowerShell and not Git Bash, which changes paths such as `/scripts`. **Check first that `kubectl config current-context` names the right cluster.**

In this guide, *apply* means this command, with the options that a step adds at the end:

```sh
helm upgrade --install tromba deploy/helm/tromba-portal -n company-acme -f acme.yaml --wait --timeout 6m
```

Options given with `--set` last until the next *apply* without them.

A company that the tenant admin tool created has no values file. Get it before the first *apply*: `helm get values tromba -n company-acme -o yaml`, saved as `acme.yaml`.

## Back up one company

A backup holds the database, the encryption keys and the reports. The database alone is not enough: without the keys, the saved Azure DevOps and GitHub tokens cannot be read and everybody has to sign in again. The portal keeps running meanwhile.

The tenant admin tool has a button for it, and keeps the last five backups of each company. By hand:

1. *Apply* with `--set maintenance.enabled=true`. This starts a pod with the backup scripts.
2. Create the backup. The command prints a checksum.

   ```sh
   kubectl -n company-acme exec maintenance-0 -- sh /scripts/backup.sh
   ```

3. Copy it to your computer, and compare the checksum with `Get-FileHash acme-backup.tar` or `sha256sum acme-backup.tar`. A cluster can cut off a long copy. `--retries` then continues it.

   ```sh
   kubectl -n company-acme cp --retries=50 maintenance-0:/backup/backup.tar acme-backup.tar
   ```

4. *Apply* without the option. The pod goes away, and the backup in it too.

Store the file encrypted and only where you may keep data of this company. Whoever has it can read the findings and the saved tokens.

Nothing makes these backups by itself. For daily backups, switch on the automatic backups of the managed PostgreSQL server, and snapshots of the volume `portal-data` in every namespace. How to use them for one company is described [below](#from-an-automatic-backup-of-the-server). Make a backup as above before each upgrade and before you remove a company.

## Upgrade all companies

With the tenant admin tool: upgrade the tool itself first, then use *Upgrade* for one company after the other, in the order below. It makes the backup, and does not start when that fails. By hand:

1. Read the release notes, and back up every company that you are about to upgrade.
2. Set the new `image.tag` for one company, best a test company of your own, and *apply*.
3. Check it: the pods are ready, you can sign in, a pipeline can upload a scan, and the job list in the Admin console shows no failures.
4. Continue with a few companies, then with the rest.

Each company is unavailable for a moment, while the new version migrates its database.

**Going back:** do not use `helm rollback` or an older `image.tag` alone. The database is already migrated, and an older version may not work with it. Restore the backup from before the upgrade together with the old `image.tag`.

## Restore one company

A restore deletes nothing. It works only on an empty database, and moves files that exist aside. Other companies are not affected. Whatever happened after the backup is missing afterwards. In particular:

- API keys that were revoked, users that were disabled and passwords that were changed since then are **valid again as they were**. Repeat these changes at once.
- Messages that were waiting at the time of the backup can be sent a second time, and the portal does not know tickets that were created later.

A backup from the tenant admin tool is downloaded on its page. While the maintenance pod is on, the tool refuses to back up, upgrade or remove this company.

1. **If the company still exists**, stop its API: *apply* with `--set suspended=true --set maintenance.enabled=true`. Then keep the old database under another name, and create an empty one, as the admin of the PostgreSQL server:

   ```sql
   ALTER DATABASE company_acme RENAME TO company_acme_old;
   CREATE DATABASE company_acme OWNER company_acme;
   REVOKE ALL ON DATABASE company_acme FROM PUBLIC;
   ```

   **If everything is gone**, follow steps 1 to 3 of the install guide. Then *apply* with the same two options, so that the API does not start on the empty database.

   In both cases, use the `image.tag` that the company had at the time of the backup. The backup contains it: `tar -xOf acme-backup.tar portal-version`.

2. Copy the backup into the pod, and restore it:

   ```sh
   kubectl -n company-acme cp acme-backup.tar maintenance-0:/backup/backup.tar
   kubectl -n company-acme exec maintenance-0 -- sh /scripts/restore.sh
   ```

   A damaged backup is refused before anything changes.

3. *Apply* without the options. Sign in, and look at a project and a report.
4. When all is well, delete what was kept: the database `company_acme_old`, and the folder `before-restore-...` in the volume. With `maintenance.enabled=true`, `kubectl -n company-acme exec maintenance-0 -- ls /data` shows the folder.

Try this once with a test company before you need it.

### From an automatic backup of the server

A managed service usually restores the whole server as a new one, next to the old. Take the one company out of it, and leave the others alone:

1. Restore the server at the provider, to the time you need. Note its address.
2. *Apply* with `--set suspended=true --set maintenance.enabled=true --set database.host=<address of the restored server>`. The API has to stay suspended: it must never run on that server.
3. If the volume `portal-data` is lost too, bring back its snapshot first, under the same name. It has to be as new as the database or newer, because the keys of a later day include the earlier ones.
4. Back up the company as described above, steps 2 and 3. This takes the old database from the restored server, and the keys from the volume.
5. *Apply* with `--set suspended=true --set maintenance.enabled=true`, without the other address, and restore the file as described above.
6. Delete the restored server.

## Suspend a company

The tenant admin tool has a button for it. By hand:

*Apply* with `--set suspended=true`, or set `suspended: true` in the values file so that it lasts. The API stops, and with it sign-in, uploads and all background jobs. No e-mail reminders go out, but the legal deadlines of the company go on. The page itself still loads and shows errors, and pipelines cannot reach the portal. The data stays. *Apply* with `suspended: false` to continue.

## Change a password

- **Database:** change it on the PostgreSQL server and in the Secret `tromba-portal`, then run `kubectl -n company-acme rollout restart deployment/backend`.
- **Mail server:** add the new password as described in [E-mail](README.md#e-mail).
- **First Admin:** `bootstrap-admin-password` is used only while no Admin exists. Later changes are made in the portal.

## Remove a company

This cannot be undone. Make a backup first, unless the company wants all its data deleted. Its [cases about exploited vulnerabilities](../../docs/cra.md#keep-the-records) and its [releases with their SBOMs](../../docs/cra.md#keep-what-you-released) go too. The law asks for some of them for ten years, so the company should download the [evidence report](../../docs/cra.md#download-the-evidence-report) of each product and the SBOMs first.

The tenant admin tool has a button for it, once the company is suspended. It does steps 1 and 2; steps 3 and 4 stay with you, and so do the backups in the tool. By hand:

1. Delete the installation with its volumes and secrets. Read the name twice.

   ```sh
   helm uninstall tromba -n company-acme
   kubectl delete namespace company-acme
   ```

   Whether the disks are deleted too depends on the storage class. With the reclaim policy `Retain` they stay, and have to be deleted at the cloud provider.

2. Delete the database, as the admin of the PostgreSQL server:

   ```sql
   DROP DATABASE company_acme;
   DROP ROLE company_acme;
   ```

3. Remove its values file, and its DNS entry and certificate if it had its own.
4. Automatic backups of the server, volume snapshots and copied backup files still contain the data. Delete them, or tell the company when they expire.
