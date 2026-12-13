jest.mock("../utils/logger", () => ({
  log: jest.fn(),
  error: jest.fn(),
  info: jest.fn(),
  warn: jest.fn(),
}));

jest.mock("../core/db_service", () => ({
  getDocument: jest.fn(),
  getManyDocuments: jest.fn(),
  countDocuments: jest.fn(),
  createDocument: jest.fn(),
  updateDocument: jest.fn().mockResolvedValue({ matchedCount: 1 }),
  deleteDocument: jest.fn().mockResolvedValue({ deletedCount: 1 }),
  deleteManyDocuments: jest.fn().mockResolvedValue({ deletedCount: 1 }),
  dropDatabase: jest.fn().mockResolvedValue(true),
}));
jest.mock("../core/auth_service", () => ({
  registerWithEmailAndPassword: jest.fn(),
}));
jest.mock("../utils/encryptions", () => ({
  hashPassword: jest.fn().mockResolvedValue("hashed"),
  verifyPassword: jest.fn().mockResolvedValue({ match: true }),
}));
jest.mock("../sockets/auth.sockets", () => ({
  sendAuthSocketEvent: jest.fn(),
}));
jest.mock("../utils/audit", () => ({ auditLog: jest.fn() }));
jest.mock("../middleware/system_auth.middleware", () => ({
  systemApiAuth: (req, _res, next) => {
    req.sender = {
      _id: "507f1f77bcf86cd799439011",
      email: "admin@example.com",
      roles: ["admin"],
      isActive: true,
    };
    req.byAdmin = true;
    next();
  },
  adminAuth: (_req, _res, next) => next(),
  superAdminAuth: (_req, _res, next) => next(),
  checkSystemApiAuth: (_req, _res, next) => next(),
}));

const request = require("supertest");
const express = require("express");
const { ObjectId } = require("mongodb");

const {
  getDocument,
  getManyDocuments,
  countDocuments,
  createDocument,
  updateDocument,
  deleteDocument,
} = require("../core/db_service");
const { registerWithEmailAndPassword } = require("../core/auth_service");
const {
  apiTokensCollectionName,
  authCollectionName,
} = require("../constants");

const ADMIN_ID = "507f1f77bcf86cd799439011";
const TOKEN_ID = "507f1f77bcf86cd799439012";

function makeApp() {
  const app = express();
  app.use(express.json());
  app.use("/admin", require("../system/admin.routes"));
  return app;
}

function adminDoc(overrides = {}) {
  return {
    _id: new ObjectId(ADMIN_ID),
    name: "Admin",
    email: "admin@example.com",
    roles: ["admin"],
    isActive: true,
    ...overrides,
  };
}

function tokenDoc(overrides = {}) {
  return {
    _id: new ObjectId(TOKEN_ID),
    adminId: new ObjectId(ADMIN_ID),
    name: "CI key",
    tokenHash: "a".repeat(64),
    tokenHint: "fdx_…abcd",
    enabled: true,
    expiresAt: null,
    lastUsedAt: null,
    createdAt: new Date(),
    ...overrides,
  };
}

afterEach(() => jest.clearAllMocks());

describe("system admin management", () => {
  it("lists admins without secrets", async () => {
    getManyDocuments.mockResolvedValue([adminDoc()]);
    countDocuments.mockResolvedValue(1);

    const res = await request(makeApp()).get("/admin/accounts");

    expect(res.status).toBe(200);
    expect(res.body.accounts[0].email).toBe("admin@example.com");
    expect(res.body.accounts[0].password).toBeUndefined();
  });

  it("creates an admin and never returns a session token", async () => {
    registerWithEmailAndPassword.mockResolvedValue({
      uid: ADMIN_ID,
      token: "session-jwt",
    });
    getDocument.mockResolvedValue(adminDoc());

    const res = await request(makeApp()).post("/admin/accounts").send({
      name: "New Admin",
      email: "new@example.com",
      password: "Password1!",
    });

    expect(res.status).toBe(200);
    expect(res.body.account.email).toBe("admin@example.com");
    expect(res.body.account.password).toBeUndefined();
    expect(JSON.stringify(res.body)).not.toContain("session-jwt");
  });

  it("refuses to deactivate the last active admin", async () => {
    getDocument.mockResolvedValue(adminDoc());
    countDocuments.mockResolvedValue(1);

    const res = await request(makeApp())
      .put(`/admin/accounts/${ADMIN_ID}`)
      .send({ isActive: false });

    expect(res.status).toBe(400);
    expect(res.body.message).toMatch(/at least one active/i);
    expect(updateDocument).not.toHaveBeenCalled();
  });

  it("refuses to delete the last active admin", async () => {
    getDocument.mockResolvedValue(adminDoc());
    countDocuments.mockResolvedValue(1);

    const res = await request(makeApp()).delete(`/admin/accounts/${ADMIN_ID}`);

    expect(res.status).toBe(400);
    expect(res.body.message).toMatch(/at least one active/i);
    expect(deleteDocument).not.toHaveBeenCalled();
  });
});

describe("admin API tokens", () => {
  it("lists tokens without their hashes", async () => {
    getDocument.mockResolvedValue(adminDoc());
    getManyDocuments.mockResolvedValue([tokenDoc()]);

    const res = await request(makeApp()).get(
      `/admin/accounts/${ADMIN_ID}/tokens`,
    );

    expect(res.status).toBe(200);
    expect(res.body.tokens[0].tokenHint).toBe("fdx_…abcd");
    expect(res.body.tokens[0].tokenHash).toBeUndefined();
  });

  it("creates a token, returns the plaintext once, and stores only its hash", async () => {
    getDocument.mockResolvedValue(adminDoc());
    countDocuments.mockResolvedValue(0);
    createDocument.mockResolvedValue(new ObjectId(TOKEN_ID));

    const res = await request(makeApp())
      .post(`/admin/accounts/${ADMIN_ID}/tokens`)
      .send({ name: "CI key", expiresIn: "12h" });

    expect(res.status).toBe(200);
    expect(res.body.token.startsWith("fdx_")).toBe(true);
    expect(res.body.tokenHash).toBeUndefined();

    const stored = createDocument.mock.calls[0][0].data;
    expect(stored.tokenHash).toHaveLength(64);
    expect(stored.tokenHash).not.toBe(res.body.token);
    expect(stored.expiresAt).toBeInstanceOf(Date);
  });

  it("disables a token belonging to the admin", async () => {
    getDocument.mockResolvedValue(tokenDoc());

    const res = await request(makeApp())
      .put(`/admin/accounts/${ADMIN_ID}/tokens/${TOKEN_ID}`)
      .send({ enabled: false });

    expect(res.status).toBe(200);
    expect(updateDocument).toHaveBeenCalledWith(
      expect.objectContaining({
        updateData: { enabled: false },
      }),
    );
  });

  it("does not let one admin operate another admin's token", async () => {
    // findOwnedToken scopes by adminId; a mismatched owner returns no document.
    getDocument.mockResolvedValue(null);

    const res = await request(makeApp())
      .delete(`/admin/accounts/507f1f77bcf86cd799439099/tokens/${TOKEN_ID}`);

    expect(res.status).toBe(404);
    expect(deleteDocument).not.toHaveBeenCalled();
  });

  it("rejects an invalid expiry at the boundary", async () => {
    getDocument.mockResolvedValue(adminDoc());
    countDocuments.mockResolvedValue(0);

    const res = await request(makeApp())
      .post(`/admin/accounts/${ADMIN_ID}/tokens`)
      .send({ name: "bad", expiresIn: "30s" });

    expect(res.status).toBe(400);
    expect(createDocument).not.toHaveBeenCalled();
  });
});
