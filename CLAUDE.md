# Selection Race — rules for every update

The racers use this app daily. **An update must never delete or hide their targets, ticks, names or photos.**

## Data safety (do not break)
- Storage key `selrace:v1` (plus `selrace:backup`, `selrace:vault`, `selrace:left`) must never be renamed or cleared by an update.
- `load()` / `parseState()` must keep reading every older saved format (v1 used `me.slot` and `done.a/b`). Add fields; never drop or rename existing ones without a migration that keeps the old data.
- Never write a fresh/empty state over a race without `stash()`-ing it first.
- The sync doc is merged last-writer-wins; never send deletes for data you didn't explicitly delete.
- Bump `APP_VERSION` in `app.js` and `VERSION` in `sw.js` together.

## Before pushing
Run the upgrade check — it creates a race with the oldest version and loads every later version on the same origin (service worker on):

```
node tests/upgrade-check.js
```
It must end with "All versions kept every target and tick."
