# Import script on staging

28 Nov: first run of the import script on staging failed. Acme's export has
accounts with duplicate emails, and the unique index on `accounts.email`
rejected the batch.

Fix: added a dedupe step before insert. It keeps the most recently updated
row for each email and writes the dropped rows to `import_rejects.csv`.
Second run on staging passed: 4,812 accounts loaded, 37 rejected as duplicates.

Edge cases still open:
- Emails that differ only by case are treated as duplicates. Acme agreed.
- Accounts with no email are skipped, not rejected.
