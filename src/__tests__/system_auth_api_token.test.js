jest.mock("../utils/logger", () => ({
  log: jest.fn(),
  error: jest.fn(),
  info: jest.fn(),
  warn: jest.fn(),
}));
jest.mock("../core/db_service", () => ({
  getDocument: jest.fn(),
  updateDocument: jest.fn().mockResolvedValue({ matchedCount: 1 }),
}));
jest.mock("../utils/encryptions", () => ({ verifyToken: jest.fn() }));

const { getDocument, updateDocument } = require("../core/db_service");
const { verifyToken } = require("../utils/encryptions");
const { generateApiToken } = require("../utils/api_tokens");
const {
  systemApiAuth,
  checkSystemApiAuth,
} = require("../middleware/system_auth.middleware");
const { mockReq, mockRes, mockNext } = require("./helpers/express-mocks");
const { apiTokensCollectionName, authCollectionName } = require("../constants");

const admin = {
  _id: { toString: () => "admin-1" },
  email: "admin@example.com",
  isActive: true,
  roles: ["admin"],
};

function tokenRecord(overrides = {}) {
  return {
    _id: { toString: () => "token-1" },
    adminId: "admin-1",
    enabled: true,
    expiresAt: null,
    lastUsedAt: null,
    ...overrides,
  };
}

function routeGetDocument({ record = tokenRecord(), user = admin } = {}) {
  getDocument.mockImplementation(({ collectionName }) => {
    if (collectionName === apiTokensCollectionName) return Promise.resolve(record);
    if (collectionName === authCollectionName) return Promise.resolve(user);
    return Promise.resolve(null);
  });
}

function bearer(token) {
  return { headers: { authorization: `Bearer ${token}` } };
}

describe("system API token authentication", () => {
  beforeEach(() => {
    getDocument.mockReset();
    updateDocument.mockClear();
    verifyToken.mockReset();
  });

  it("authenticates a valid API token as its owning admin", async () => {
    routeGetDocument();
    const { token } = generateApiToken();
    const req = mockReq(bearer(token));
    const res = mockRes();
    const next = mockNext();

    await systemApiAuth(req, res, next);

    expect(next).toHaveBeenCalled();
    expect(req.sender).toBe(admin);
    expect(req.byAdmin).toBe(true);
    expect(req.apiToken).toBeTruthy();
    // The raw token is never stored or echoed.
    expect(JSON.stringify(req.apiToken)).not.toContain(token);
  });

  it("rejects a disabled token", async () => {
    routeGetDocument({ record: tokenRecord({ enabled: false }) });
    const { token } = generateApiToken();
    const res = mockRes();
    const next = mockNext();

    await systemApiAuth(mockReq(bearer(token)), res, next);

    expect(res.status).toHaveBeenCalledWith(401);
    expect(next).not.toHaveBeenCalled();
  });

  it("rejects an expired token", async () => {
    routeGetDocument({
      record: tokenRecord({ expiresAt: new Date(Date.now() - 1000) }),
    });
    const { token } = generateApiToken();
    const res = mockRes();
    const next = mockNext();

    await systemApiAuth(mockReq(bearer(token)), res, next);

    expect(res.status).toHaveBeenCalledWith(401);
    expect(next).not.toHaveBeenCalled();
  });

  it("rejects a token with a corrupted expiry", async () => {
    routeGetDocument({ record: tokenRecord({ expiresAt: "not-a-date" }) });
    const { token } = generateApiToken();
    const res = mockRes();
    const next = mockNext();

    await systemApiAuth(mockReq(bearer(token)), res, next);

    expect(res.status).toHaveBeenCalledWith(401);
    expect(next).not.toHaveBeenCalled();
  });

  it("rejects a token whose admin has been deactivated", async () => {
    routeGetDocument({ user: { ...admin, isActive: false } });
    const { token } = generateApiToken();
    const res = mockRes();
    const next = mockNext();

    await systemApiAuth(mockReq(bearer(token)), res, next);

    expect(res.status).toHaveBeenCalledWith(401);
    expect(next).not.toHaveBeenCalled();
  });

  it("still accepts session JWTs unchanged", async () => {
    verifyToken.mockReturnValue({ userId: "admin-1", project: "_system" });
    getDocument.mockResolvedValue(admin);
    const req = mockReq(bearer("eyJ.session.jwt"));
    const res = mockRes();
    const next = mockNext();

    await systemApiAuth(req, res, next);

    expect(next).toHaveBeenCalled();
    expect(req.byAdmin).toBe(true);
  });

  it("also resolves API tokens on project data routes", async () => {
    routeGetDocument();
    const { token } = generateApiToken();
    const req = mockReq(bearer(token));
    const res = mockRes();
    const next = mockNext();

    await checkSystemApiAuth(req, res, next);

    expect(next).toHaveBeenCalled();
    expect(req.byAdmin).toBe(true);
  });

  it("returns 401 for an invalid API token on project data routes", async () => {
    getDocument.mockResolvedValue(null);
    const { token } = generateApiToken();
    const res = mockRes();
    const next = mockNext();

    await checkSystemApiAuth(mockReq(bearer(token)), res, next);

    expect(res.status).toHaveBeenCalledWith(401);
    expect(next).not.toHaveBeenCalled();
  });
});
