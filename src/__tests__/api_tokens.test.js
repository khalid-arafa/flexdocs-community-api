const {
  generateApiToken,
  hashApiToken,
  isApiToken,
} = require("../utils/api_tokens");
const {
  parseApiTokenExpiry,
  isValidApiTokenExpiry,
} = require("../utils/token_expiry");
const { apiTokenPrefix } = require("../constants");

describe("api token generation", () => {
  it("mints an fdx_ token with a stable hash and a non-secret hint", () => {
    const generated = generateApiToken();
    expect(generated.token.startsWith(apiTokenPrefix)).toBe(true);
    expect(generated.tokenHash).toBe(hashApiToken(generated.token));
    expect(generated.tokenHash).toHaveLength(64);
    expect(generated.tokenHint.startsWith(apiTokenPrefix)).toBe(true);
    expect(generated.token.includes(generated.tokenHint)).toBe(false);
  });

  it("recognizes only fdx_ tokens", () => {
    expect(isApiToken("fdx_abc")).toBe(true);
    expect(isApiToken("eyJhbGciOiJIUzI1NiJ9.x.y")).toBe(false);
    expect(isApiToken(undefined)).toBe(false);
  });

  it("produces different tokens each time", () => {
    expect(generateApiToken().token).not.toBe(generateApiToken().token);
  });
});

describe("parseApiTokenExpiry", () => {
  it("accepts hours and days within the bounds", () => {
    const now = Date.now();
    const hours = parseApiTokenExpiry("12h", now);
    expect(hours.valid).toBe(true);
    expect(hours.expiresAt.getTime()).toBe(now + 12 * 60 * 60 * 1000);

    const days = parseApiTokenExpiry("365d", now);
    expect(days.valid).toBe(true);
    expect(days.expiresAt.getTime()).toBe(now + 365 * 24 * 60 * 60 * 1000);
  });

  it('treats "never" and "forever" as no expiry', () => {
    for (const value of ["never", "forever", "NEVER"]) {
      const parsed = parseApiTokenExpiry(value);
      expect(parsed.valid).toBe(true);
      expect(parsed.expiresAt).toBeNull();
    }
  });

  it("rejects seconds, zero, out-of-range and malformed durations", () => {
    for (const value of ["30s", "0d", "4m", "366d", "7days", "", null, 30]) {
      expect(isValidApiTokenExpiry(value)).toBe(false);
      expect(parseApiTokenExpiry(value).valid).toBe(false);
    }
  });

  it("accepts the 5 minute lower bound", () => {
    expect(isValidApiTokenExpiry("5m")).toBe(true);
  });
});
