const crypto = require("crypto");
const { ObjectId } = require("mongodb");
const {
  systemDatabaseName,
  systemProjectCode,
  systemProjectCollectionName,
} = require("../constants");
const { getDocument } = require("../core/db_service");
const { ProjectDocCache } = require("../core/project_doc_cache");
const { hashProjectToken } = require("../utils/helper");

// ── Per-request project document cache ──────────────────────────────────────
//
// projectApiAuth used to hit Mongo on every single request just to load a
// document that only changes when an admin edits it (PUT rules, add/remove
// credential, delete project, ...). Under load that lookup became the
// dominant per-request cost, so the fetched document is cached in memory
// here, keyed by project code.
//
// The TTL backstop, the explicit-invalidation stamp and the bound all live in
// core/project_doc_cache.js, shared with the change-stream driver. Only the
// two settings that genuinely differ between the two callers are set here:
// misses are never memoised (a project created moments ago must be usable on
// the very next request), and every document handed to a request is cloned.
const PROJECT_CACHE_TTL_MS = 30 * 1000;
const projectCache = new ProjectDocCache({
  ttlMs: PROJECT_CACHE_TTL_MS,
  cacheMisses: false,
  clone: cloneProjectDoc,
});

// A deep-enough clone: rebuilds every plain object/array level so a
// downstream handler that does `req.project.someField = x`, or mutates an
// array in place (push/splice on credentials, say), can never reach through
// req.project and corrupt the entry the NEXT request would read from the
// cache. ObjectId/Date leaves are returned as-is rather than cloned — nothing
// in this codebase mutates them in place, only replaces the reference, and
// replacing a reference inside a clone never touches the original.
function cloneProjectDoc(value) {
  if (value === null || typeof value !== "object") return value;
  if (value instanceof Date) return value;
  if (value instanceof ObjectId || value._bsontype === "ObjectId") return value;
  if (Array.isArray(value)) return value.map(cloneProjectDoc);
  const out = {};
  for (const key of Object.keys(value)) out[key] = cloneProjectDoc(value[key]);
  return out;
}

// Called synchronously right after every successful write to the project
// document (see system/projects.routes.js). Deleting the entry — rather than
// updating it in place — means the next request always re-fetches from Mongo
// instead of risking a second stale copy being cached from a racing request.
function invalidateProjectCache(code) {
  projectCache.invalidate(code);
  // The change-stream driver runs outside the request cycle and so keeps its
  // own copy of the project document, including realtimeChangeStreams. Clear
  // that too, or toggling the flag would not take effect until its TTL lapsed.
  // Required lazily: core/change_streams.js pulls in the socket layer, which
  // would otherwise be loaded from inside a middleware module at import time.
  try {
    require("../core/change_streams").invalidateProject(code);
  } catch {
    // The driver is optional — a deployment that never starts it must not
    // fail its project writes because of this.
  }
}

async function projectApiAuth(req, res, next) {
  if (!req.params.projectCode)
    return res.status(404).json({ message: "Project code not provided!" });
  // Inclusion projection: anything NOT listed here is absent from req.project,
  // whatever its value in Mongo. Every per-project feature flag must therefore
  // be listed, or it reads as `undefined` on the REST path and the feature it
  // gates is unreachable no matter what an admin sets on the document.
  //
  // That is exactly what happened to realtimePerDocCheck and manualIndexes:
  // both were added to PROJECT_UPDATABLE_FIELDS so they could be written, and
  // both were read from req.project, but neither was ever added here — so the
  // realtime per-document rule re-check could not be switched on at all, and
  // manual-index mode never suppressed auto-indexing. The socket path was
  // unaffected because socket_auth.middleware.js fetches the document with no
  // projection, which is why storageRealtimeCheck (read off socket.project)
  // worked while these two silently did not.
  const select = {
    name: 1,
    code: 1,
    description: 1,
    isPublic: 1,
    isActive: 1,
    userId: 1,
    dbRules: 1,
    authRules: 1,
    storageRules: 1,
    credentials: 1,
    // per-project feature flags — see the note above before removing any
    realtimePerDocCheck: 1,
    storageRealtimeCheck: 1,
    manualIndexes: 1,
    realtimeChangeStreams: 1,
    authTokenExpiry: 1,
  };

  if (req.params.projectCode === "_system" && req.byAdmin) {
    req.project = {
      userId: systemDatabaseName,
      code: systemProjectCode,
      name: "System",
      isActive: true,
      isPublic: true,
    };
    next();
    return;
  }

  // The cache clones on the way out, on a hit and on a fresh fetch alike, so
  // req.project is never the object the cache itself holds — a handler that
  // mutates it (see the clone comment above) cannot corrupt what the next
  // request reads back.
  //
  // Wrapped because Express 4 does not forward a rejected async middleware:
  // an unreachable Mongo here used to leave the request hanging with no
  // response at all and surface only as an unhandledRejection. Handing it to
  // next() routes it through the centralized error handler like any other
  // failure, which is also what keeps a DB blip from being fatal when
  // EXIT_ON_UNHANDLED_REJECTION is switched on (see index.js).
  let project;
  try {
    project = await projectCache.getOrFetch(req.params.projectCode, () =>
      getDocument({
        userId: systemDatabaseName,
        projectCode: systemProjectCode,
        collectionName: systemProjectCollectionName,
        query: { code: req.params.projectCode },
        select,
      }),
    );
  } catch (error) {
    return next(error);
  }

  if (!project) {
    return res.status(404).json({ message: "Project was not found!" });
  }

  if (!req.byAdmin && !project.isActive) {
    return res.status(404).json({ message: "Project was not found!" });
  }

  if (!req.byAdmin && !project.isPublic) {
    const publicRoutes = [
      "/login-with-email",
      "/register-with-email",
      "/login-with-token",
      "/anonymous-login",
      "/register-with-phone",
      "/send-email-verification",
      "/send-reset-password-email",
    ];

    if (!publicRoutes.includes(req.path)) {
      const projectToken = req.headers["project-token"];
      if (!projectToken)
        return res.status(404).json({ message: "This project is private!" });
      const incomingHash = hashProjectToken(projectToken);
      const incomingBuf = Buffer.from(incomingHash, "hex");
      const validToken = project.credentials.find((i) => {
        const storedHash = i.creds.projectTokenHash;
        if (!storedHash) return false;
        const storedBuf = Buffer.from(storedHash, "hex");
        return storedBuf.length === incomingBuf.length &&
          crypto.timingSafeEqual(storedBuf, incomingBuf);
      });
      if (!validToken)
        return res.status(404).json({ message: "This project is private!" });
    }
  }
  req.project = project;
  next();
}

// implement storage rules

module.exports = {
  projectApiAuth,
  invalidateProjectCache,
};
