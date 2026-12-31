import { notifyAdmins } from './shared/notify-admin.js';

// Directus recognises a DirectusError purely by DUCK TYPING — `isDirectusError()` checks
// `value.name === 'DirectusError'` (plus code/status/extensions). No symbol, no instanceof,
// no `@directus/errors` import. That matters here: importing `@directus/errors` at module
// scope silently breaks extension load on this host (module never registers its filters →
// unguarded pass-through; see directus/directus#16640). And the previous local class returned
// 500 for one reason only: it set `name = 'ForbiddenError'`, so isDirectusError() returned
// false and the REST handler fell through to a generic 500. Setting `name = 'DirectusError'`
// on a hand-rolled error — no import at all — yields a clean 403 while loading reliably.
class ForbiddenError extends Error {
  constructor(message = 'Nemáš oprávnenie vytvárať v tejto kapele (vyžaduje sa manager alebo owner).') {
    super(message);
    this.name = 'DirectusError';
    this.code = 'FORBIDDEN';
    this.status = 403;
    this.extensions = { code: 'FORBIDDEN' };
  }
}

// Access level required per collection for items.create:
//   'manager'  → current user must have manager OR owner of target band
//   'owner'    → current user must have owner of target band
//
// Band resolution:
//   bandField       → payload[bandField] IS the target band id (direct FK or bands_id junction)
//   parentLookup    → payload[fk] points to parent; fetch parent row and read parent.band
//
// Optional:
//   idType          → type of the reference in payload: 'int4' (default) or 'uuid'. It must match
//                     the live column type of the FK (access.id is uuid, every other one int4).
//   guardWhen(payload) → when present, only enforce the guard if it returns true; otherwise
//                        pass through to Directus core permissions (e.g. song_notes only
//                        needs a band check for band-visibility notes, not private ones).
const RULES = {
  // Parent collections — band FK on payload
  songs:     { level: 'manager', bandField: 'band' },
  setlists:  { level: 'manager', bandField: 'band' },
  albums:    { level: 'owner',   bandField: 'band' },

  // Junctions with payload.<fk> → parent collection → parent.band
  songs_files:               { level: 'manager', parentLookup: { collection: 'songs',    fk: 'songs_id' } },
  songs_authors:             { level: 'manager', parentLookup: { collection: 'songs',    fk: 'songs_id' } },
  songs_genres:              { level: 'manager', parentLookup: { collection: 'songs',    fk: 'songs_id' } },
  songs_translation_authors: { level: 'manager', parentLookup: { collection: 'songs',    fk: 'songs_id' } },
  setlists_songs:            { level: 'manager', parentLookup: { collection: 'setlists', fk: 'setlists_id' } },
  setlist_participants:      { level: 'manager', parentLookup: { collection: 'setlists', fk: 'setlists_id' } },
  setlists_files:            { level: 'manager', parentLookup: { collection: 'setlists', fk: 'setlists_id' } },
  albums_songs:              { level: 'owner',   parentLookup: { collection: 'albums',   fk: 'albums_id' } },

  // access_band_roles: a band role on a member's access row. Assigning roles is owner-only
  // (policy 5 updates and deletes them only in the owner's band), so the create must be too.
  // access.id is a uuid (not int4), so the reference is checked as one.
  access_band_roles:         { level: 'owner',   parentLookup: { collection: 'access',   fk: 'access_id' }, idType: 'uuid' },

  // bands_files: bands_id IS the target band
  bands_files:               { level: 'owner',   bandField: 'bands_id' },

  // invitations: accepting one grants its role_type (up to owner) in the band, so only an owner
  // may create it.
  invitations:               { level: 'owner',   bandField: 'band' },

  // song_notes: band-visibility notes require manager/owner of the parent song's band.
  // Private notes (visibility !== 'band') are self-scoped — pass through (see guardWhen).
  song_notes:                { level: 'manager', parentLookup: { collection: 'songs',    fk: 'song' }, guardWhen: (p) => p?.visibility === 'band' },
};

// Nested writes through a parent (e.g. PATCH /items/albums/7 with nested M2M create)
// can pass FK fields as reference objects ({ id: 7 }) instead of scalar ids. Knex then
// serializes the object into the bind param and Postgres rejects it with
// "invalid input syntax for type integer". Coerce to scalar before any DB query.
function normalizeId(v) {
  if (v == null) return null;
  if (typeof v === 'object') return v.id ?? null;
  return v;
}

const INT4_MAX = 2147483647;

// The id / band columns are Postgres int4 (except access.id, a uuid: see toUuidId). Only a plain integer — a number or a string of
// digits, in range — counts as an id; anything else is null, which guardCreate denies. Do not
// loosen this to Number(): Postgres also reads " 5", "5 ", "+5" (and "0x5", "5_0") as integers, so
// every spelling not recognised here must be refused, never passed on to the insert.
function toInt4Id(v) {
  const n = normalizeId(v);
  if (typeof n !== 'number' && typeof n !== 'string') return null;
  if (!/^\d+$/.test(String(n))) return null;
  const num = Number(n);
  return num >= 1 && num <= INT4_MAX ? num : null;
}

// Same rule for uuid columns: only the canonical lower-case form, which Directus generates and
// returns, counts as an id. Postgres also reads upper case, no hyphens or braces as a uuid, so
// those spellings are refused, never passed on to the insert.
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function toUuidId(v) {
  const n = normalizeId(v);
  return typeof n === 'string' && UUID_RE.test(n) ? n : null;
}

const ID_PARSERS = { int4: toInt4Id, uuid: toUuidId };

// A junction can create its parent inline: { songs_id: { title, band } }. Without an `id` key
// Directus always inserts a new parent, and that insert runs the parent's own create guard.
function isNewParent(ref) {
  return ref !== null && typeof ref === 'object' && !Array.isArray(ref) && !('id' in ref);
}

async function userHasAccess(userId, bandId, level, database) {
  const query = database('access').where({ user: userId, band: bandId });
  if (level === 'owner') {
    query.whereNotNull('owner');
  } else {
    query.andWhere(function () {
      this.whereNotNull('manager').orWhereNotNull('owner');
    });
  }
  const row = await query.select('id').first();
  return !!row;
}

async function guardCreate(collection, payload, accountability, ctx) {
  if (accountability?.admin === true) return payload;

  if (!accountability?.user) {
    throw new ForbiddenError();
  }

  const rule = RULES[collection];

  // Conditional rule: only a subset of payloads needs a band check (e.g. a private song_note
  // is self-scoped and requires no manager/owner). Defer the rest to core permissions.
  if (rule.guardWhen && !rule.guardWhen(payload)) {
    return payload;
  }

  // In a nested create Directus replaces the client's "+" placeholder with the real parent id
  // before this filter runs (PayloadService.processO2M), so a legitimate reference is always an
  // id of the rule's idType, { id } with one, or a new inline parent. Everything else is denied.
  const ref = payload?.[rule.bandField ?? rule.parentLookup.fk];
  if (rule.parentLookup && isNewParent(ref)) return payload;

  const refId = ID_PARSERS[rule.idType ?? 'int4'](ref);
  if (refId == null) throw new ForbiddenError();

  let bandId = refId;
  if (rule.parentLookup) {
    const parent = await ctx.database(rule.parentLookup.collection).where({ id: refId }).select('band').first();
    // In a nested create — a song duplicated or created together with its authors/genres/albums/
    // files/translation_authors — the parent row is not yet committed, so this read finds nothing.
    // The parent's OWN create guard already authorized the band, and a genuinely bogus FK is
    // rejected by the foreign-key constraint — so DEFER here instead of denying (throwing 403s
    // legitimate owners/managers on every nested create, e.g. duplication).
    if (parent?.band == null) return payload;
    bandId = parent.band;
  }

  const allowed = await userHasAccess(accountability.user, bandId, rule.level, ctx.database);
  if (!allowed) {
    ctx.logger.debug(
      `[permissions-guard] blocked ${collection}.create user=${accountability.user} band=${bandId} required=${rule.level}`
    );
    throw new ForbiddenError();
  }

  return payload;
}

// Updates that would let a user reach what the create guard forbids. song_notes: switching an
// own private note to visibility 'band' shares it with the band, which is the same as creating a
// band note, so only a manager or owner of the band of the note's song may do it (spevnik-18).
// Policy 3 lets the author update visibility of an own private note; without this a member
// could create a private note and switch it to 'band' (PR spevnik#16).
const UPDATE_RULES = {
  song_notes: { level: 'manager', parent: { collection: 'songs', fk: 'song' }, guardWhen: (p) => p?.visibility === 'band' },
};

// Moving an item to another band by updating its band (spevnik-31): the target band needs the same level as a create there.
// The update permission lets a manager (albums: owner) edit only items of his band, and its validation limits band to bands
// the user has an access row in; this adds the level in the target band. The band in the payload is checked whether or not
// it changes: an import with id and the same band passes, because the user has the level in his own band.
const BAND_MOVE_RULES = {
  songs:    { level: 'manager' },
  setlists: { level: 'manager' },
  albums:   { level: 'owner' },
};

const BAND_MOVE_MESSAGE = 'Presunúť do inej kapely môžeš iba do kapely, kde máš rovnaké oprávnenie (správca alebo vlastník).';

async function guardBandMove(collection, payload, accountability, ctx) {
  if (accountability?.admin === true) return payload;
  if (!payload || typeof payload !== 'object' || payload.band === undefined) return payload;
  if (!accountability?.user) throw new ForbiddenError(BAND_MOVE_MESSAGE);
  const bandId = toInt4Id(payload.band);
  if (bandId == null) throw new ForbiddenError(BAND_MOVE_MESSAGE);
  if (!(await userHasAccess(accountability.user, bandId, BAND_MOVE_RULES[collection].level, ctx.database))) {
    ctx.logger.debug(`[permissions-guard] blocked ${collection}.update band=${bandId} user=${accountability.user}`);
    throw new ForbiddenError(BAND_MOVE_MESSAGE);
  }
  return payload;
}

// An own id on create (spevnik-31): after an insert with an explicit id Directus sets the Postgres sequence to the largest
// id, so an id near 2147483647 blocks every later create in that collection. Permissions do not list id in create fields;
// this refuses it for every collection with an auto-increment key, also for collections added later and for directus_presets,
// whose create permission is built into Directus (app access) and cannot be changed. Admin and internal calls (no
// accountability) pass. A related item given by id in a nested write ({ authors_id: { id: 5 } }) is not a create when it exists.
const OWN_ID_MESSAGE = 'Vlastné id pri vytvorení nie je povolené, id pridelí databáza.';

async function guardOwnId(collection, payload, accountability, ctx) {
  if (!accountability || accountability.admin === true) return payload;
  if (!payload || typeof payload !== 'object') return payload;
  const schema = await ctx.getSchema();
  const info = schema.collections[collection];
  const pk = info?.primary;
  if (!pk || payload[pk] === undefined || payload[pk] === null) return payload;
  if (info.fields[pk]?.defaultValue !== 'AUTO_INCREMENT') return payload;
  ctx.logger.debug(`[permissions-guard] blocked own id in ${collection}.create user=${accountability.user}`);
  throw new ForbiddenError(OWN_ID_MESSAGE);
}

const BAND_NOTE_MESSAGE = 'Poznámku pre členov kapely môže zdieľať iba správca alebo vlastník kapely.';

async function guardUpdate(collection, payload, keys, accountability, ctx) {
  if (accountability?.admin === true) return payload;
  const rule = UPDATE_RULES[collection];
  if (!rule.guardWhen(payload)) return payload;
  if (!accountability?.user) throw new ForbiddenError(BAND_NOTE_MESSAGE);

  const fk = rule.parent.fk;
  const parentIds = new Set();
  // The song in the payload, if any (the update permission has no song field, so core refuses it
  // anyway; checked here too, so the guard does not depend on that).
  if (payload[fk] !== undefined) {
    const id = toInt4Id(payload[fk]);
    if (id == null) throw new ForbiddenError(BAND_NOTE_MESSAGE);
    parentIds.add(id);
  }
  const list = Array.isArray(keys) ? keys : keys == null ? [] : [keys];
  if (list.length) {
    const rows = await ctx.database(collection).whereIn('id', list).select('id', fk);
    for (const row of rows) {
      if (payload[fk] !== undefined) continue;
      const id = toInt4Id(row[fk]);
      if (id == null) throw new ForbiddenError(BAND_NOTE_MESSAGE);
      parentIds.add(id);
    }
  }

  for (const parentId of parentIds) {
    const parent = await ctx.database(rule.parent.collection).where({ id: parentId }).select('band').first();
    if (parent?.band == null) throw new ForbiddenError(BAND_NOTE_MESSAGE);
    if (!(await userHasAccess(accountability.user, parent.band, rule.level, ctx.database))) {
      ctx.logger.debug(
        `[permissions-guard] blocked ${collection}.update user=${accountability.user} band=${parent.band} required=${rule.level}`
      );
      throw new ForbiddenError(BAND_NOTE_MESSAGE);
    }
  }
  return payload;
}

// Location of a file on the disk (spevnik-34): directus_files.filename_disk and storage. A user who may update a file record
// could set filename_disk to any path. Directus then moves the file there, and on a later delete or rename it deletes every
// file on the disk whose name starts with the same prefix, so a member could wipe the files of other bands (tested on the test
// Directus: an own file renamed to "<id of a foreign file>.x" and deleted took the foreign file with it). The update
// permissions must keep both fields, because replacing a file (PATCH /files/:id multipart, "Replace File" in the Data Studio)
// writes them from the existing record. So the guard refuses a location the client sends:
// - JSON create and update (files.create, files.update filters): a value other than the current one;
// - an upload, a replacement or an import from a URL (FilesService.uploadOne): any filename_disk or storage in the form data.
//   These writes run with emitEvents false, so no filter sees them; the guard wraps uploadOne of the FilesService class that
//   the files controller uses. The location Directus sets itself (default storage, "<id>.<ext>", the existing record on a
//   replacement) is added inside uploadOne, after the check.
// Admin and internal calls (no accountability) pass.
const LOCATION_FIELDS = ['filename_disk', 'storage'];
const FILE_LOCATION_MESSAGE = 'Umiestnenie súboru na disku (filename_disk, storage) môže meniť iba administrátor.';
const UPLOAD_ORIGINAL = Symbol.for('spevnik.permissions-guard.FilesService.uploadOne');

const locationKeys = (data) => (data && typeof data === 'object' ? LOCATION_FIELDS.filter((f) => Object.prototype.hasOwnProperty.call(data, f)) : []);
const isUser = (accountability) => !!accountability && accountability.admin !== true;

async function guardFileLocationCreate(payload, accountability) {
  if (!isUser(accountability)) return payload;
  if (locationKeys(payload).length) throw new ForbiddenError(FILE_LOCATION_MESSAGE);
  return payload;
}

async function guardFileLocationUpdate(payload, keys, accountability, ctx) {
  if (!isUser(accountability)) return payload;
  const fields = locationKeys(payload);
  if (!fields.length) return payload;
  const list = [...new Set(Array.isArray(keys) ? keys : keys == null ? [] : [keys])];
  if (!list.length) throw new ForbiddenError(FILE_LOCATION_MESSAGE);
  const rows = await ctx.database('directus_files').whereIn('id', list).select('id', ...fields);
  if (rows.length !== list.length) throw new ForbiddenError(FILE_LOCATION_MESSAGE);
  for (const row of rows) {
    for (const f of fields) {
      if (payload[f] !== row[f]) {
        ctx.logger.debug(`[permissions-guard] blocked files.update ${f} file=${row.id} user=${accountability.user}`);
        throw new ForbiddenError(FILE_LOCATION_MESSAGE);
      }
    }
  }
  return payload;
}

// Wraps FilesService.prototype.uploadOne once per process; a reload of the extension wraps the original again, not the wrapper.
function guardFileUploads(ctx) {
  const proto = ctx.services?.FilesService?.prototype;
  if (!proto || typeof (proto[UPLOAD_ORIGINAL] ?? proto.uploadOne) !== 'function') {
    ctx.logger.error('[permissions-guard] FilesService.uploadOne not found: uploads are not guarded (filename_disk, storage)');
    return false;
  }
  if (!proto[UPLOAD_ORIGINAL]) proto[UPLOAD_ORIGINAL] = proto.uploadOne;
  const original = proto[UPLOAD_ORIGINAL];
  proto.uploadOne = async function guardedUploadOne(stream, data, primaryKey, opts) {
    if (isUser(this.accountability) && locationKeys(data).length) {
      ctx.logger.debug(`[permissions-guard] blocked upload with ${locationKeys(data).join(',')} file=${primaryKey ?? 'new'} user=${this.accountability.user}`);
      throw new ForbiddenError(FILE_LOCATION_MESSAGE);
    }
    return original.call(this, stream, data, primaryKey, opts);
  };
  return true;
}

export default ({ filter }, context) => {
  const { services, database, getSchema, logger, env } = context;
  const ctx = { services, database, getSchema, logger, env };

  if (!guardFileUploads(ctx)) {
    notifyAdmins(ctx, 'permissions-guard:files.upload', new Error('FilesService.uploadOne not found'), { collection: 'directus_files' }).catch(() => {});
  }
  filter('files.create', async (payload, _meta, { accountability }) => {
    try {
      return await guardFileLocationCreate(payload, accountability);
    } catch (err) {
      return failSafe('directus_files.create.location', 'directus_files', payload, accountability, err);
    }
  });
  filter('files.update', async (payload, meta, { accountability }) => {
    try {
      return await guardFileLocationUpdate(payload, meta?.keys, accountability, ctx);
    } catch (err) {
      return failSafe('directus_files.update.location', 'directus_files', payload, accountability, err);
    }
  });

  for (const collection of Object.keys(RULES)) {
    filter(`${collection}.items.create`, async (payload, _meta, { accountability }) => {
      try {
        return await guardCreate(collection, payload, accountability, ctx);
      } catch (err) {
        // Expected: the FORBIDDEN error we raise deliberately. Silent (no admin mail).
        if (err instanceof ForbiddenError) throw err;

        // Unexpected: DB error, bug, unhandled edge case. Mail admins, then re-throw
        // so Directus still surfaces the error to the caller (do not swallow —
        // the CREATE must fail safe, never let an unverified payload through).
        await notifyAdmins(ctx, `permissions-guard:${collection}`, err, {
          collection,
          user: accountability?.user,
          admin: accountability?.admin === true,
          payloadKeys: payload && typeof payload === 'object' ? Object.keys(payload) : null,
        });
        throw err;
      }
    });
  }

  // Unexpected errors (DB, bug) mail the admins and still fail the write, as in the create guard.
  const failSafe = async (label, collection, payload, accountability, err) => {
    if (err instanceof ForbiddenError) throw err;
    await notifyAdmins(ctx, `permissions-guard:${label}`, err, {
      collection,
      user: accountability?.user,
      admin: accountability?.admin === true,
      payloadKeys: payload && typeof payload === 'object' ? Object.keys(payload) : null,
    });
    throw err;
  };

  for (const collection of Object.keys(BAND_MOVE_RULES)) {
    filter(`${collection}.items.update`, async (payload, _meta, { accountability }) => {
      try {
        return await guardBandMove(collection, payload, accountability, ctx);
      } catch (err) {
        return failSafe(`${collection}.update.band`, collection, payload, accountability, err);
      }
    });
  }

  // every user collection (items.create carries the collection in meta) and the presets of the Data Studio
  filter('items.create', async (payload, meta, { accountability }) => {
    try {
      return await guardOwnId(meta?.collection, payload, accountability, ctx);
    } catch (err) {
      return failSafe(`${meta?.collection}.create.id`, meta?.collection, payload, accountability, err);
    }
  });
  filter('presets.create', async (payload, _meta, { accountability }) => {
    try {
      return await guardOwnId('directus_presets', payload, accountability, ctx);
    } catch (err) {
      return failSafe('directus_presets.create.id', 'directus_presets', payload, accountability, err);
    }
  });

  for (const collection of Object.keys(UPDATE_RULES)) {
    filter(`${collection}.items.update`, async (payload, meta, { accountability }) => {
      try {
        return await guardUpdate(collection, payload, meta?.keys, accountability, ctx);
      } catch (err) {
        if (err instanceof ForbiddenError) throw err;
        await notifyAdmins(ctx, `permissions-guard:${collection}.update`, err, {
          collection,
          user: accountability?.user,
          admin: accountability?.admin === true,
          payloadKeys: payload && typeof payload === 'object' ? Object.keys(payload) : null,
        });
        throw err;
      }
    });
  }
};
