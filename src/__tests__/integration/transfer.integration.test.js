/**
 * HTTP-level collection transfer checks. These exercise the real multer and
 * streaming wiring, not just the transfer service.
 */
const fs = require("fs");
const os = require("os");
const path = require("path");
const express = require("express");
const request = require("supertest");

const {
  describeIntegration,
  projectCodeFor,
  TEST_USER_ID,
  rawDb,
  resetDb,
  closeConnections,
} = require("./helpers/db");

const PROJECT = projectCodeFor("transfer");
const COL = "items";

describeIntegration("integration: collection import/export", () => {
  let db;
  let app;
  let tempFiles = [];

  function createApp({ admin = true } = {}) {
    const application = express();
    application.use(express.json());
    application.use((req, _res, next) => {
      req.project = {
        userId: TEST_USER_ID,
        code: PROJECT,
        dbRules: {},
        manualIndexes: false,
      };
      req.isDbAdmin = admin;
      req.byAdmin = false;
      req.sender = { _id: "u1", email: "admin@test.com", roles: admin ? ["admin"] : ["user"] };
      next();
    });
    application.use("/db", require("../../routes/db.routes"));
    application.use((err, _req, res, _next) => {
      res.status(err.statusCode || err.status || 500).json({
        message: err.message || "Internal server error",
      });
    });
    return application;
  }

  beforeAll(async () => {
    await resetDb(PROJECT);
    db = await rawDb(PROJECT);
    await db.collection(COL).insertMany([
      { name: "a", n: 1, createdAt: new Date("2026-01-01T00:00:00Z") },
      { name: "b", n: 2, nested: { ok: true } },
    ]);
    app = createApp();
  });

  afterAll(async () => {
    for (const file of tempFiles) await fs.promises.rm(file, { force: true });
    await resetDb(PROJECT);
    await closeConnections();
  });

  test("exports NDJSON", async () => {
    const res = await request(app)
      .post(`/db/${COL}/export`)
      .send({ format: "ndjson" })
      .buffer(true)
      .parse((response, callback) => {
        let data = "";
        response.on("data", (chunk) => (data += chunk));
        response.on("end", () => callback(null, data));
      });
    expect(res.status).toBe(200);
    expect(res.body).toContain('"name":"a"');
    expect(res.body).toContain('"name":"b"');
  });

  test("exports JSON", async () => {
    const res = await request(app)
      .post(`/db/${COL}/export`)
      .send({ format: "json" })
      .buffer(true)
      .parse((response, callback) => {
        let data = "";
        response.on("data", (chunk) => (data += chunk));
        response.on("end", () => callback(null, data));
      });
    expect(res.status).toBe(200);
    const parsed = JSON.parse(res.body);
    expect(Array.isArray(parsed)).toBe(true);
    expect(parsed).toHaveLength(2);
  });

  test("exports CSV", async () => {
    const res = await request(app)
      .post(`/db/${COL}/export`)
      .send({ format: "csv" })
      .buffer(true)
      .parse((response, callback) => {
        let data = "";
        response.on("data", (chunk) => (data += chunk));
        response.on("end", () => callback(null, data));
      });
    expect(res.status).toBe(200);
    expect(res.body.split("\n")[0]).toContain("name");
  });

  test("imports NDJSON", async () => {
    const temp = path.join(os.tmpdir(), `transfer-${Date.now()}.ndjson`);
    tempFiles.push(temp);
    fs.writeFileSync(
      temp,
      [
        JSON.stringify({ name: "c", n: 3 }),
        JSON.stringify({ name: "d", n: 4 }),
      ].join("\n"),
    );
    const res = await request(app)
      .post(`/db/items_imported/import`)
      .field("format", "ndjson")
      .field("mode", "insert")
      .field("onConflict", "skip")
      .attach("file", temp);
    expect(res.status).toBe(200);
    expect(res.body.inserted).toBe(2);
    expect(await db.collection("items_imported").countDocuments()).toBe(2);
  });

  test("fails on a duplicate when onConflict is fail", async () => {
    const { EJSON } = require("bson");
    const existing = await db.collection(COL).findOne({ name: "a" });
    const temp = path.join(os.tmpdir(), `transfer-fail-${Date.now()}.ndjson`);
    tempFiles.push(temp);
    fs.writeFileSync(
      temp,
      EJSON.stringify({ _id: existing._id, name: "changed" }, { relaxed: true }),
    );
    const res = await request(app)
      .post(`/db/${COL}/import`)
      .field("format", "ndjson")
      .field("mode", "insert")
      .field("onConflict", "fail")
      .attach("file", temp);
    expect(res.status).toBe(400);
    const unchanged = await db.collection(COL).findOne({ _id: existing._id });
    expect(unchanged.name).toBe("a");
  });

  test("overwrites an existing document when onConflict is overwrite", async () => {
    const { EJSON } = require("bson");
    const existing = await db.collection(COL).findOne({ name: "a" });
    const temp = path.join(os.tmpdir(), `transfer-overwrite-${Date.now()}.ndjson`);
    tempFiles.push(temp);
    fs.writeFileSync(
      temp,
      EJSON.stringify({ _id: existing._id, name: "overwritten" }, { relaxed: true }),
    );
    const res = await request(app)
      .post(`/db/${COL}/import`)
      .field("format", "ndjson")
      .field("mode", "insert")
      .field("onConflict", "overwrite")
      .attach("file", temp);
    expect(res.status).toBe(200);
    expect(res.body.updated).toBe(1);
    const changed = await db.collection(COL).findOne({ _id: existing._id });
    expect(changed.name).toBe("overwritten");
  });

  test("rejects a non-admin project account", async () => {
    const res = await request(createApp({ admin: false }))
      .post(`/db/${COL}/export`)
      .send({ format: "ndjson" });
    expect(res.status).toBe(403);
  });
});
