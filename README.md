# directus-permissions-guard

Blocking filter hook for Directus 11+ that enforces per-band access rules on `items.create` across content collections (and on sharing a song note with the band through `items.update`), and keeps the disk location of files out of reach of non-admins. Uses `@directus/errors.ForbiddenError` for clean HTTP 403 responses.

## Rules

| Collection | Required access on target band |
|------------|-------------------------------|
| `songs`, `setlists` | `manager` OR `owner` |
| `albums`, `bands_files` | `owner` only |
| `invitations` | `owner` only |
| `songs_files`, `songs_authors`, `songs_genres`, `songs_translation_authors` | `manager` OR `owner` of the song's band |
| `setlists_songs`, `setlist_participants`, `setlists_files` | `manager` OR `owner` of the setlist's band |
| `albums_songs` | `owner` of the album's band |
| `access_band_roles` | `owner` of the access row's band |
| `song_notes` with `visibility: 'band'` | `manager` OR `owner` of the song's band |

`items.update` is guarded in two cases:

- `song_notes` with `visibility: 'band'` in the payload. Sharing a note with the band (also switching an own private note to `band`) needs `manager` OR `owner` of the band of the note's song, the same as creating a band note.
- `band` in the payload of `songs`, `setlists` (`manager` OR `owner` of the target band) and `albums` (`owner` of the target band), since 1.0.13. Moving an item to another band needs the same level there as creating it. The same band passes (an import with `id` and the band updates an existing song). The Directus permission limits `band` to bands with an access row of the user (validation); this adds the level.

Other updates pass through to Directus permissions.

`items.create` of every collection and `presets.create` (Data Studio presets) refuse an own primary key when the key is auto-increment (`AUTO_INCREMENT` in the schema), since 1.0.13. After an insert with an explicit id Directus sets the Postgres sequence to the largest id, so an id near 2147483647 would block every later create in that collection. A related item given by an existing id in a nested write is no create. Admin and internal calls without accountability pass.

File location (`directus_files.filename_disk` and `storage`), since 1.0.14 (spevnik-34). A user who may update a file could set
`filename_disk` to any path: Directus moves the file there, and a later delete or rename deletes every file on the disk whose
name starts with the same prefix (an own file renamed to `<id of a foreign file>.x` and deleted took the foreign file with it).
Replacing a file (`PATCH /files/:id` multipart, "Replace File" in the Data Studio) writes both fields from the existing record,
so the update permissions keep them and the guard refuses what the client sends:

- `files.create` and `files.update` (JSON): `filename_disk` or `storage` in the payload is refused on create, and on update
  unless it equals the current value of every updated file;
- uploads, replacements and imports from a URL (`FilesService.uploadOne`, which writes with `emitEvents: false`, so no filter
  sees it): any `filename_disk` or `storage` in the form data is refused. The guard wraps `uploadOne` of the `FilesService`
  class from the extension context, the same class the files controller uses (checked in `@directus/api` 43.0.0, Directus
  12.8.0). If the class or method is missing after a Directus upgrade, the guard logs an error and mails the admins.

Administrator role bypasses all checks. Internal calls without accountability pass.

## Band resolution

For parent collections (`songs`, `setlists`, `albums`, `invitations`), the target band is read directly from `payload.band`. For junction collections, the hook fetches the parent row to get its `band` FK. For `bands_files`, `payload.bands_id` IS the target band.

The band or parent reference must be an id of the column's type, or `{ id }` with one: an integer id (`5`, `"5"`) for every rule except `access_band_roles`, whose `access_id` is a uuid (`access.id`), accepted only in canonical lower-case form. Anything else, including a missing reference, `" 5"` or `"+"`, is denied with 403: Postgres would read some of those as a valid id. The one exception is a junction that creates its parent inline (an object without an `id` key), where the parent's own rule applies. Nested creates are not affected: Directus fills in the real parent id before the filter runs.

## Build

```bash
cd directus/directus-permissions-guard
npm install
npm run build
```

Output: `dist/index.js`.

## Deploy

Drop the folder (or its `dist/`) into the Directus `extensions/` directory on the server, same as the other `directus-*` extensions in this workspace. Restart Directus.

## Error handling

- `ForbiddenError` (expected 403 rejections) — thrown silently, surfaces to the client as HTTP 403. Not logged, not emailed.
- Anything else (DB failure, bug, unhandled case) — emailed to all admin users via `MailService` and re-thrown so the CREATE fails safe (the guard never silently lets an unverified payload through).

The notifier resolves admin recipients at runtime by joining `directus_users` / `directus_access` / `directus_policies` on `admin_access = true`. Sensitive payload keys (`password`, `token`, `access_token`, `refresh_token`, `secret`, `otp`) are redacted before the email is sent.

## Why not a Directus Flow

Attempted first — Directus Flow `Run Script` operation runs in an isolated sandbox that cannot import `@directus/errors`, so a `throw` always becomes HTTP 500 with a masked message. Only a proper extension hook (running in host context) can raise `ForbiddenError` and yield a clean 403.
