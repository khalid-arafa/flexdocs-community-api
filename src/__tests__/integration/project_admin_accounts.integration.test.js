/**
 * HTTP-level check that a normal project account with the `admin` role can
 * manage users, even when email registration is disabled. Uses the real
 * project auth middleware, real tokens, and a real MongoDB.
 */
const express = require("express");
const request = require("supertest");
const { ObjectId } = require("mongodb");

const {
  describeIntegration,
  projectCodeFor,
  rawDb,
  resetDb,
  closeConnections,
} = require("./helpers/db");

const PROJECT = projectCodeFor("project_admin_accounts");
const OWNER_ID = new ObjectId();
const ADMIN_ID = new ObjectId();
const USER_ID = new ObjectId();

describeIntegration("integration: project admin account management", () => {
  let app;
  let adminToken;
  let userToken;

  beforeAll(async () => {
    process.env.JWT_SECRET =
      process.env.JWT_SECRET || "test-jwt-secret-key-for-unit-tests";
    const { getToken } = require("../../utils/encryptions");

    const systemDb = await rawDb("_system");
    await systemDb.collection("projects").insertOne({
      _id: new ObjectId(),
      name: "Admin Accounts",
      code: PROJECT,
      description: "",
      isPublic: true,
      isActive: true,
      userId: OWNER_ID,
      credentials: [],
      dbRules: {},
      authRules: { allowEmailRegistration: false },
      storageRules: {},
    });

    const db = await rawDb(PROJECT);
    await db.collection("_users").insertMany([
      {
        _id: ADMIN_ID,
        name: "Project Admin",
        email: "project-admin@test.com",
        roles: ["admin"],
        isActive: true,
        tokenVersion: 0,
        password: "unused",
      },
      {
        _id: USER_ID,
        name: "Normal User",
        email: "normal@test.com",
        roles: ["user"],
        isActive: true,
        tokenVersion: 0,
        password: "unused",
      },
    ]);

    adminToken = getToken({
      userId: ADMIN_ID.toString(),
      project: PROJECT,
      tokenVersion: 0,
    });
    userToken = getToken({
      userId: USER_ID.toString(),
      project: PROJECT,
      tokenVersion: 0,
    });

    app = express();
    app.use(express.json());
    app.use("/projects", require("../../routes/routes"));
    app.use((err, _req, res, _next) => {
      res.status(err.statusCode || err.status || 500).json({
        message: err.message || "Internal server error",
      });
    });
  });

  afterAll(async () => {
    const systemDb = await rawDb("_system");
    await systemDb.collection("projects").deleteOne({ code: PROJECT });
    await resetDb(PROJECT);
    await closeConnections();
  });

  const bearer = (req, token) =>
    req.set("Authorization", `Bearer ${token}`);

  test("lets a project admin list accounts", async () => {
    const res = await bearer(
      request(app).post(`/projects/${PROJECT}/auth/accounts`).send({}),
      adminToken,
    );
    expect(res.status).toBe(201);
    expect(res.body.accounts.map((account) => account.email)).toEqual(
      expect.arrayContaining(["project-admin@test.com", "normal@test.com"]),
    );
  });

  test("lets a project admin create a user while registration is disabled", async () => {
    const res = await bearer(
      request(app)
        .post(`/projects/${PROJECT}/auth/accounts/add`)
        .send({
          name: "New Staff",
          email: "staff@test.com",
          password: "Password1!",
          roles: ["user"],
        }),
      adminToken,
    );
    expect(res.status).toBe(200);
    const db = await rawDb(PROJECT);
    const created = await db.collection("_users").findOne({ email: "staff@test.com" });
    expect(created).toBeTruthy();
    expect(created.roles).toEqual(["user"]);
  });

  test("lets a project admin register via the public route while disabled", async () => {
    const res = await bearer(
      request(app)
        .post(`/projects/${PROJECT}/auth/register-with-email`)
        .send({
          name: "Registered Staff",
          email: "registered@test.com",
          password: "Password1!",
          roles: ["admin"],
        }),
      adminToken,
    );
    expect(res.status).toBe(200);
    const db = await rawDb(PROJECT);
    const created = await db
      .collection("_users")
      .findOne({ email: "registered@test.com" });
    expect(created).toBeTruthy();
    expect(created.roles).toEqual(["admin"]);
  });

  test("rejects a normal project user", async () => {
    const res = await bearer(
      request(app).post(`/projects/${PROJECT}/auth/accounts`).send({}),
      userToken,
    );
    expect(res.status).toBe(403);
  });

  test("blocks anonymous registration while disabled", async () => {
    const res = await request(app)
      .post(`/projects/${PROJECT}/auth/register-with-email`)
      .send({
        email: "anon@test.com",
        password: "Password1!",
      });
    expect(res.status).toBe(403);
  });
});
