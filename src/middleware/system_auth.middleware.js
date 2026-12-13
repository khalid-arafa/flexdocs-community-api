const {
  systemDatabaseName,
  systemProjectCode,
  authCollectionName,
  authCookieNames,
  apiTokensCollectionName,
} = require("../constants");
const { getDocument, updateDocument } = require("../core/db_service");
const { verifyToken } = require("../utils/encryptions");
const { isApiToken, hashApiToken } = require("../utils/api_tokens");
const Logger = require("../utils/logger");

const LAST_USED_TOUCH_MS = 60 * 1000;

function hasAdminRole(user) {
  return Boolean(
    user &&
      Array.isArray(user.roles) &&
      ["admin", "superadmin"].some((role) => user.roles.includes(role)),
  );
}

function attachSender(req, user, tokenRecord = null) {
  req.sender = user;
  req.isDbAdmin = true;
  req.byAdmin = hasAdminRole(user);
  req.bySuperAdmin = Boolean(
    user.roles && Array.isArray(user.roles) && user.roles.includes("superadmin"),
  );
  if (tokenRecord) req.apiToken = tokenRecord;
}

/**
 * Resolve an `fdx_…` API token to its owning system admin.
 *
 * Returns `{ user, tokenRecord }` when the token is live, or `null` when it is
 * unknown, disabled, expired, or its owner has been deactivated. The plaintext
 * token is never stored; the lookup is by SHA-256 hash.
 */
async function resolveApiToken(token) {
  const tokenRecord = await getDocument({
    userId: systemDatabaseName,
    projectCode: systemProjectCode,
    collectionName: apiTokensCollectionName,
    query: { tokenHash: hashApiToken(token) },
  });
  if (!tokenRecord) return null;
  if (tokenRecord.enabled === false) return null;
  if (tokenRecord.expiresAt) {
    const expiresMs = new Date(tokenRecord.expiresAt).getTime();
    // A corrupted expiry is treated as expired, not as "never expires".
    if (!Number.isFinite(expiresMs) || expiresMs <= Date.now()) return null;
  }

  const user = await getDocument({
    userId: systemDatabaseName,
    projectCode: systemProjectCode,
    collectionName: authCollectionName,
    query: { _id: tokenRecord.adminId },
    select: {
      password: 0,
      resetPasswordToken: 0,
      failedLoginAttempts: 0,
      lockedUntil: 0,
    },
  });
  if (!user) return null;
  if (user.isActive === false) return null;

  // Fire-and-forget, throttled: every request would otherwise be a write. A
  // failure here must never affect the request or crash the process, so it is
  // explicitly caught.
  const lastUsedMs = tokenRecord.lastUsedAt
    ? new Date(tokenRecord.lastUsedAt).getTime()
    : 0;
  if (!lastUsedMs || Date.now() - lastUsedMs > LAST_USED_TOUCH_MS) {
    updateDocument({
      userId: systemDatabaseName,
      projectCode: systemProjectCode,
      collectionName: apiTokensCollectionName,
      query: { _id: tokenRecord._id },
      updateData: { lastUsedAt: new Date() },
    }).catch((error) =>
      Logger.error("Failed to update API token lastUsedAt", {
        stack: error.stack,
      }),
    );
  }

  return { user, tokenRecord };
}

async function systemApiAuth(req, res, next) {
  let token;
  const cookieToken = req.cookies && req.cookies[authCookieNames.system];
  const authHeader = req.headers.authorization;
  const bearerToken =
    authHeader && authHeader.startsWith("Bearer ")
      ? authHeader.split(" ")[1]
      : null;
  token = cookieToken || bearerToken;

  if (!token) {
    return res.status(403).json({
      message: "Access denied. No token provided.",
    });
  }

  try {
    // Opaque admin API tokens are a different credential from session JWTs.
    // Detect them before the JWT path; a JWT can never start with the prefix.
    if (isApiToken(token)) {
      const resolved = await resolveApiToken(token);
      if (!resolved)
        return res.status(401).json({
          message: "Access denied. Invalid token.",
        });
      attachSender(req, resolved.user, resolved.tokenRecord);
      return next();
    }

    const decodedToken = verifyToken(token);
    if (!decodedToken) {
      return res.status(401).json({
        message: "Access denied. Invalid token.",
      });
    }
    if (decodedToken.expired) {
      return res.status(401).json({
        message: "Session expired. Please log in again.",
        expired: true,
      });
    }
    // A project user token is signed with the same key but is bound to a
    // project. Never treat one as a system token, even if its userId happens to
    // collide with a system operator.
    if (
      decodedToken.project &&
      decodedToken.project !== systemProjectCode
    )
      return res.status(401).json({
        message: "Access denied. Invalid token.",
      });
    // user
    const user = await getDocument({
      userId: systemDatabaseName,
      projectCode: systemProjectCode,
      collectionName: authCollectionName,
      query: { _id: decodedToken.userId },
    });
    if (!user)
      return res.status(404).json({
        message: "Access denied. Token user was not found.",
      });
    if (user.isActive === false)
      return res.status(403).json({
        message: "Your account is deactivated!",
      });

    attachSender(req, user);
    next();
  } catch (error) {
    req.sender = false;
    return res.status(401).json({
      message: "Access denied. Invalid token.",
    });
  }
}

// check
async function checkSystemApiAuth(req, res, next) {
  let token;
  const cookieToken = req.cookies && req.cookies[authCookieNames.dbUser];
  const authHeader = req.headers.authorization;
  const bearerToken =
    authHeader && authHeader.startsWith("Bearer ")
      ? authHeader.split(" ")[1]
      : null;
  // Deliberately NOT read from `req.query`. An admin session token in a query
  // string lands in browser history, proxy and access logs, and the Referer
  // header of every outbound link on the page — none of which a cookie or an
  // Authorization header does. The dashboard has never used it: its only
  // query-string token is the PROJECT token on file-download links, which the
  // storage file-serve route verifies itself and is unaffected by this.
  token = cookieToken || bearerToken;

  if (!token) {
    next();
    return;
  }

  try {
    if (isApiToken(token)) {
      const resolved = await resolveApiToken(token);
      if (!resolved)
        return res.status(401).json({
          message: "Access denied. Invalid token.",
        });
      attachSender(req, resolved.user, resolved.tokenRecord);
      next();
      return;
    }

    const decodedToken = verifyToken(token);

    if (!decodedToken) {
      next();
      return;
    }

    if (decodedToken.expired) {
      return res.status(401).json({
        message: "Session expired. Please log in again.",
        expired: true,
      });
    }

    // Ignore project-bound tokens here; project auth handles them.
    if (
      decodedToken.project &&
      decodedToken.project !== systemProjectCode
    ) {
      next();
      return;
    }

    // user
    const user = await getDocument({
      userId: systemDatabaseName,
      projectCode: systemProjectCode,
      collectionName: authCollectionName,
      query: { _id: decodedToken.userId },
      select: { password: 0, lastLoginAt: 0, createdAt: 0 },
    });

    if (!user) {
      next();
      return;
    }

    if (!user.isActive)
      return res.status(403).json({
        message: "Your account is deactivated!",
      });

    attachSender(req, user);
    next();
  } catch (error) {
    req.sender = false;
    return res.status(401).json({
      message: "Access denied. Invalid token.",
    });
  }
}

async function adminAuth(req, res, next) {
  if (!req.byAdmin)
    return res.status(403).json({
      message: "Access denied. You are not authorized to perform this action.",
    });
  next();
}

async function superAdminAuth(req, res, next) {
  if (!req.bySuperAdmin)
    return res.status(403).json({
      message: "Access denied. You are not authorized to perform this action.",
    });
  next();
}

module.exports = {
  systemApiAuth,
  adminAuth,
  superAdminAuth,
  checkSystemApiAuth,
};
