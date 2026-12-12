/**
 * HTTP-level project import/export checks. These exercise the real system
 * routes, real auth middleware, real multer, and the real archive code.
 */
const fs = require("fs");
const path = require("path");
const os = require("os");
const express = require("express");
const request = require("supertest");
const unzipper = require("unzipper");
const archiver = require("archiver");
const { ObjectId } = require("mongodb");

const {
  describeIntegration,
  projectCodeFor,
  rawDb,
  resetDb,
  closeConnections,
} = require("./helpers/db");

const PROJECT = projectCodeFor("project_transfer");
const NEW_PROJECT = projectCodeFor("project_transfer_copy");
const EXISTING_PROJECT = projectCodeFor("project_transfer_existing");
const BAD_RULES_PROJECT = projectCodeFor("project_transfer_bad_rules");
const BAD_COLLECTION_PROJECT = projectCodeFor("project_transfer_bad_collection");
const ADMIN_ID = new ObjectId();
const ADMIN_EMAIL = "transfer-admin@test.com";
const FILE_ID = new ObjectId();
const storageDir = path.join("data", "storage", PROJECT, FILE_ID.toString());
const storagePath = path.join(storageDir, "org.txt");

async function makeZip(entries) {
  const tmp = path.join(os.tmpdir(), `bundle-${Date.now()}-${Math.random()}.zip`);
  await new Promise((resolve, reject) => {
    const out = fs.createWriteStream(tmp);
    const archive = archiver("zip");
    archive.on("error", reject);
    out.on("close", resolve);
    out.on("error", reject);
    archive.pipe(out);
    for (const [name, content] of Object.entries(entries)) {
      archive.append(content, { name });
    }
    archive.finalize();
  });
  const buffer = await fs.promises.readFile(tmp);
  await fs.promises.rm(tmp, { force: true });
  return buffer;
}

describeIntegration("integration: project import/export HTTP", () => {
  let app;
  let adminToken;
  let projectDoc;

  beforeAll(async () => {
    process.env.JWT_SECRET =
      process.env.JWT_SECRET || "test-jwt-secret-key-for-unit-tests";
    const { getToken } = require("../../utils/encryptions");
    adminToken = getToken({
      userId: ADMIN_ID,
      project: "_system",
      tokenVersion: 0,
    });

    process.env.MONGODB_URI = process.env.FLEXDOCS_IT_URI || process.env.MONGODB_URI;
    const systemDb = await rawDb("_system");
    await systemDb.collection("_users").insertOne({
      _id: ADMIN_ID,
      name: "Transfer Admin",
      email: ADMIN_EMAIL,
      roles: ["admin"],
      isActive: true,
      tokenVersion: 0,
      password: "not-used",
      createdAt: new Date(),
    });

    projectDoc = {
      _id: new ObjectId(),
      name: "Transfer Source",
      code: PROJECT,
      description: "source project",
      isPublic: false,
      isActive: true,
      userId: ADMIN_ID,
      credentials: [],
      dbRules: { "/items": "true" },
      authRules: { allowEmailRegistration: true },
      storageRules: { "/files": "true" },
    };
    await systemDb.collection("projects").insertOne(projectDoc);

    const db = await rawDb(PROJECT);
    await db.collection("items").insertMany([
      {
        _id: new ObjectId(),
        name: "one",
        nested: { ok: true },
        when: new Date("2026-01-01T00:00:00Z"),
      },
      { _id: new ObjectId(), name: "two" },
    ]);
    await db.collection("_buckets").insertOne({
      _id: new ObjectId(),
      name: "docs",
      type: "bucket",
      isPublic: false,
    });
    await db.collection("_files").insertOne({
      _id: FILE_ID,
      name: "note",
      type: "file",
      ext: "txt",
      size: 11,
      projectCode: PROJECT,
      dir: storageDir,
      isPublic: true,
    });
    fs.mkdirSync(storageDir, { recursive: true });
    fs.writeFileSync(storagePath, "hello world");

    app = express();
    app.use(express.json());
    app.use("/", require("../../system/routes"));
    app.use((err, _req, res, _next) => {
      res.status(err.statusCode || err.status || 500).json({
        message: err.message || "Internal server error",
      });
    });
  });

  afterAll(async () => {
    const systemDb = await rawDb("_system");
    await systemDb
      .collection("_users")
      .deleteOne({ _id: ADMIN_ID });
    await systemDb
      .collection("projects")
      .deleteMany({
        code: {
          $in: [
            PROJECT,
            NEW_PROJECT,
            EXISTING_PROJECT,
            BAD_RULES_PROJECT,
            BAD_COLLECTION_PROJECT,
          ],
        },
      });
    await resetDb(PROJECT);
    await resetDb(NEW_PROJECT);
    await resetDb(EXISTING_PROJECT);
    await resetDb(BAD_RULES_PROJECT);
    await resetDb(BAD_COLLECTION_PROJECT);
    await fs.promises.rm(storageDir, { recursive: true, force: true });
    await fs.promises.rm(path.join("data", "storage", NEW_PROJECT), {
      recursive: true,
      force: true,
    });
    await fs.promises.rm(path.join("data", "storage", EXISTING_PROJECT), {
      recursive: true,
      force: true,
    });
    await closeConnections();
  });

  const auth = (req) => req.set("Authorization", `Bearer ${adminToken}`);

  test("requires a system admin token", async () => {
    const res = await request(app).get(`/my/projects/${PROJECT}/export`);
    expect(res.status).toBe(403);
  });

  test("exports a project ZIP with collections, rules, and files", async () => {
    const res = await auth(request(app).get(`/my/projects/${PROJECT}/export`))
      .buffer(true)
      .parse((response, callback) => {
        const chunks = [];
        response.on("data", (chunk) => chunks.push(chunk));
        response.on("end", () => callback(null, Buffer.concat(chunks)));
      });
    expect(res.status).toBe(200);
    expect(res.headers["content-type"]).toContain("application/zip");

    const zip = await unzipper.Open.buffer(res.body);
    const names = zip.files.map((entry) => entry.path);
    expect(names).toEqual(
      expect.arrayContaining([
        "project.json",
        "rules/db.json",
        "rules/auth.json",
        "rules/storage.json",
        `collections/items.ndjson`,
        "storage/files.ndjson",
        `storage/files/${FILE_ID}/note.txt`,
      ]),
    );
  });

  let exportedZip;

  test("captures an export for import", async () => {
    const res = await auth(request(app).get(`/my/projects/${PROJECT}/export`))
      .buffer(true)
      .parse((response, callback) => {
        const chunks = [];
        response.on("data", (chunk) => chunks.push(chunk));
        response.on("end", () => callback(null, Buffer.concat(chunks)));
      });
    expect(res.status).toBe(200);
    exportedZip = res.body;
  });

  test("imports into a new inactive project", async () => {
    const res = await auth(
      request(app)
        .post("/my/projects/import")
        .field("code", NEW_PROJECT)
        .field("name", "Transfer Copy")
        .attach("file", exportedZip, "bundle.zip"),
    );
    expect(res.status).toBe(201);
    expect(res.body.projectCode).toBe(NEW_PROJECT);

    const systemDb = await rawDb("_system");
    const created = await systemDb
      .collection("projects")
      .findOne({ code: NEW_PROJECT });
    expect(created).toBeTruthy();
    expect(created.isActive).toBe(false);
    expect(created.isPublic).toBe(false);

    const db = await rawDb(NEW_PROJECT);
    expect(await db.collection("items").countDocuments()).toBe(2);
    const file = await db.collection("_files").findOne({ _id: FILE_ID });
    expect(file).toBeTruthy();
    expect(fs.existsSync(path.join(file.dir, "org.txt"))).toBe(true);
  });

  test("rejects a new project whose code already exists", async () => {
    const res = await auth(
      request(app)
        .post("/my/projects/import")
        .field("code", NEW_PROJECT)
        .field("name", "Duplicate Code")
        .attach("file", exportedZip, "bundle.zip"),
    );
    expect(res.status).toBe(409);
  });

  test("requires an inactive project for existing-project import", async () => {
    const systemDb = await rawDb("_system");
    await systemDb.collection("projects").insertOne({
      ...projectDoc,
      _id: new ObjectId(),
      code: EXISTING_PROJECT,
      name: "Transfer Existing",
      isActive: true,
    });
    const res = await auth(
      request(app)
        .post(`/my/projects/${EXISTING_PROJECT}/import`)
        .attach("file", exportedZip, "bundle.zip"),
    );
    expect(res.status).toBe(409);
  });

  test("imports into an inactive existing project", async () => {
    const systemDb = await rawDb("_system");
    await systemDb.collection("projects").updateOne(
      { code: EXISTING_PROJECT },
      { $set: { isActive: false } },
    );
    const res = await auth(
      request(app)
        .post(`/my/projects/${EXISTING_PROJECT}/import`)
        .field("onConflict", "skip")
        .attach("file", exportedZip, "bundle.zip"),
    );
    expect(res.status).toBe(200);
    const db = await rawDb(EXISTING_PROJECT);
    expect(await db.collection("items").countDocuments()).toBe(2);
  });

  test("rejects an invalid archive with 400", async () => {
    const res = await auth(
      request(app)
        .post("/my/projects/import")
        .field("code", projectCodeFor("bad_archive"))
        .attach("file", Buffer.from("not a zip"), "bad.zip"),
    );
    expect(res.status).toBe(400);
  });

  test("rejects invalid rules and does not create the project", async () => {
    const zip = await makeZip({
      "project.json": JSON.stringify({ name: "Bad Rules" }),
      "rules/db.json": JSON.stringify({ "bad path": "true" }),
      "rules/auth.json": JSON.stringify({}),
      "rules/storage.json": JSON.stringify({}),
    });
    const res = await auth(
      request(app)
        .post("/my/projects/import")
        .field("code", BAD_RULES_PROJECT)
        .attach("file", zip, "bad-rules.zip"),
    );
    expect(res.status).toBe(400);
    const systemDb = await rawDb("_system");
    const created = await systemDb
      .collection("projects")
      .findOne({ code: BAD_RULES_PROJECT });
    expect(created).toBeNull();
  });

  test("rejects invalid collection names and cleans up the new project", async () => {
    const zip = await makeZip({
      "project.json": JSON.stringify({ name: "Bad Collection" }),
      "rules/db.json": JSON.stringify({}),
      "rules/auth.json": JSON.stringify({}),
      "rules/storage.json": JSON.stringify({}),
      "collections/bad name.ndjson": "",
    });
    const res = await auth(
      request(app)
        .post("/my/projects/import")
        .field("code", BAD_COLLECTION_PROJECT)
        .attach("file", zip, "bad-collection.zip"),
    );
    expect(res.status).toBe(400);
    const systemDb = await rawDb("_system");
    const created = await systemDb
      .collection("projects")
      .findOne({ code: BAD_COLLECTION_PROJECT });
    expect(created).toBeNull();
  });
});
