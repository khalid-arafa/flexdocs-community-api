const crypto = require("crypto");
const { apiTokenPrefix } = require("../constants");

// Admin API tokens are opaque, high-entropy bearer credentials. They are stored
// as a SHA-256 hash so a database read cannot recover a usable token, and the
// hash is what the auth middleware looks up on every request. bcrypt is
// deliberately not used here: it is intentionally slow, and this lookup happens
// on the request path — the token's 256 bits of randomness already make offline
// guessing infeasible.
const TOKEN_BYTES = 32;

function hashApiToken(token) {
  return crypto.createHash("sha256").update(String(token)).digest("hex");
}

function isApiToken(token) {
  return typeof token === "string" && token.startsWith(apiTokenPrefix);
}

function generateApiToken() {
  const secret = crypto.randomBytes(TOKEN_BYTES).toString("base64url");
  const token = `${apiTokenPrefix}${secret}`;
  return {
    token,
    tokenHash: hashApiToken(token),
    // Enough to identify a token in a list without revealing the secret.
    tokenHint: `${apiTokenPrefix}…${secret.slice(-4)}`,
  };
}

module.exports = {
  TOKEN_BYTES,
  apiTokenPrefix,
  hashApiToken,
  isApiToken,
  generateApiToken,
};
