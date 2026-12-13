const { tokenExpiry } = require("../constants");
const Logger = require("./logger");

/**
 * Per-project auth token lifetime (N6 / B9's expiry ladder).
 *
 * FlexDocs JWTs are stateless and were minted with a flat 30-day expiry, which
 * means a stolen token is good for a month. Shortening that is only safe once
 * the clients for a project can refresh — the Flutter SDK gained
 * `refreshToken()` in 0.2.0, the JS SDK separately — so the lifetime is a
 * per-project setting rather than a global change. A project whose clients
 * cannot refresh keeps 30 days by leaving it unset.
 *
 * Intended progression per project, each rung soaked before the next:
 * 30d (default) → 7d → 1d.
 *
 * **This governs USER auth tokens only — never project tokens.** Those are
 * minted separately by `generateProjectCreds` in utils/helper.js with no
 * `expiresIn`, and the distinction is load-bearing: a project token is baked
 * into client bundles at build time, is handed to every anonymous visitor, and
 * has no refresh path anywhere, so shortening one takes a site down until it
 * is rebuilt and redeployed. Keep the two knobs apart.
 */

// A whole number of minutes, hours or days. Deliberately not accepting
// seconds: nothing legitimate needs a sub-minute auth token, and `30s` is far
// more likely to be a typo for `30d` than a real intent.
const DURATION_PATTERN = /^(\d+)([mhd])$/;
const MINUTES_PER_UNIT = { m: 1, h: 60, d: 24 * 60 };

// Bounds exist so a fat-fingered value cannot lock every user of a project out
// on their next request, nor quietly issue a token that outlives the default.
const MIN_MINUTES = 5;
const MAX_MINUTES = 30 * 24 * 60;

// Admin API tokens are a different credential with a different risk profile:
// they are minted deliberately from an authenticated admin session, can be
// disabled individually, and may be long-lived. They therefore use their own
// bounds and support an explicit non-expiring form.
const API_MIN_MINUTES = 5;
const API_MAX_MINUTES = 365 * 24 * 60;
const API_TOKEN_EXPIRY_MESSAGE =
  'expiresIn must be "never" or a duration like "30d", "12h" or "90m" (5 minutes to 365 days).';

/** Duration in minutes, or null if the string isn't a valid bounded duration. */
function boundedDurationMinutes(value, minMinutes, maxMinutes) {
  if (typeof value !== "string") return null;
  const match = DURATION_PATTERN.exec(value.trim());
  if (!match) return null;
  const minutes = Number(match[1]) * MINUTES_PER_UNIT[match[2]];
  if (!Number.isFinite(minutes)) return null;
  if (minutes < minMinutes || minutes > maxMinutes) return null;
  return minutes;
}

function durationMinutes(value) {
  return boundedDurationMinutes(value, MIN_MINUTES, MAX_MINUTES);
}

function isValidAuthTokenExpiry(value) {
  return durationMinutes(value) !== null;
}

/**
 * Parse an admin API token lifetime.
 *
 * `"never"` / `"forever"` deliberately produce `expiresAt: null`; the middleware
 * treats a null expiry as "no expiry", and disabling the token is the only way
 * to end it. Every other value is a bounded `m`/`h`/`d` duration.
 *
 * Returns `{ valid, expiresAt, message }` so both the zod boundary and the
 * route can produce the same clear error.
 */
function parseApiTokenExpiry(value, now = Date.now()) {
  if (typeof value !== "string") {
    return { valid: false, expiresAt: null, message: API_TOKEN_EXPIRY_MESSAGE };
  }
  const trimmed = value.trim().toLowerCase();
  if (trimmed === "never" || trimmed === "forever") {
    return { valid: true, expiresAt: null, message: "" };
  }
  const minutes = boundedDurationMinutes(trimmed, API_MIN_MINUTES, API_MAX_MINUTES);
  if (minutes === null) {
    return { valid: false, expiresAt: null, message: API_TOKEN_EXPIRY_MESSAGE };
  }
  return {
    valid: true,
    expiresAt: new Date(now + minutes * 60 * 1000),
    message: "",
  };
}

function isValidApiTokenExpiry(value) {
  return parseApiTokenExpiry(value).valid;
}

/**
 * The expiry to mint this project's auth tokens with.
 *
 * Fails SAFE in both directions: an unset value gives the 30-day default, and
 * a stored value that is somehow invalid (hand-edited in Mongo, or written
 * before validation existed) also gives the default rather than throwing —
 * refusing to mint a token would lock the project's users out entirely, which
 * is a far worse outcome than an expiry that is longer than intended.
 */
function authTokenExpiryFor(project) {
  const configured = project && project.authTokenExpiry;
  if (configured === undefined || configured === null || configured === "") {
    return tokenExpiry.auth;
  }
  if (!isValidAuthTokenExpiry(configured)) {
    Logger.warn(
      `Ignoring invalid authTokenExpiry ${JSON.stringify(configured)} on project ` +
        `${project && project.code}; falling back to ${tokenExpiry.auth}`,
    );
    return tokenExpiry.auth;
  }
  return configured;
}

module.exports = {
  authTokenExpiryFor,
  isValidAuthTokenExpiry,
  durationMinutes,
  parseApiTokenExpiry,
  isValidApiTokenExpiry,
  API_TOKEN_EXPIRY_MESSAGE,
  ALLOWED_RANGE: { minMinutes: MIN_MINUTES, maxMinutes: MAX_MINUTES },
  API_ALLOWED_RANGE: { minMinutes: API_MIN_MINUTES, maxMinutes: API_MAX_MINUTES },
};
