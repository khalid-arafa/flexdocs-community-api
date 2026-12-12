const fs = require("fs");
const path = require("path");
const os = require("os");
const crypto = require("crypto");
const { Readable } = require("stream");
const readline = require("readline");
const archiver = require("archiver");
const unzipper = require("unzipper");
const { parse } = require("csv-parse");
const { stringify } = require("csv-stringify");
const { EJSON } = require("bson");
const { ObjectId } = require("mongodb");

const {
  systemDatabaseName,
  systemProjectCode,
  systemProjectCollectionName,
  reservedCollectionNames,
  bucketsCollectionName,
  filesCollectionName,
  uploadsPath,
} = require("../constants");
const { getUserDB, DatabaseClient } = require("./client");
const {
  getDocument,
  createDocument,
  updateDocument,
  deleteDocument,
  formatQueryObj,
  sanitizeWriteData,
} = require("./db_service");
const Logger = require("../utils/logger");
const { AppError } = require("../utils/app_error");
const { isValidAuthTokenExpiry } = require("../utils/token_expiry");
const {
  validateDbRulesStructure,
  validateAuthRules,
} = require("../utils/validators");
const { invalidateProjectCache } = require("../middleware/project_auth.middleware");

const BATCH_SIZE = 500;
const MAX_CSV_COLUMN_SAMPLE = 500;
const UNSAFE_DOC_KEYS = new Set(["__proto__", "prototype", "constructor"]);
const DEFAULT_IMPORT_MAX_BYTES =
  Number(process.env.MAX_IMPORT_MB || 500) * 1024 * 1024;

function flattenForCsv(value, prefix = "", out = {}) {
  if (value === null || value === undefined) {
    out[prefix] = value;
    return out;
  }
  if (value instanceof Date) {
    out[prefix] = value.toISOString();
    return out;
  }
  if (value instanceof ObjectId || value._bsontype === "ObjectId") {
    out[prefix] = value.toString();
    return out;
  }
  if (Array.isArray(value)) {
    out[prefix] = JSON.stringify(value);
    return out;
  }
  if (typeof value === "object") {
    for (const [key, child] of Object.entries(value)) {
      flattenForCsv(child, prefix ? `${prefix}.${key}` : key, out);
    }
    return out;
  }
  out[prefix] = value;
  return out;
}

function parseCsvValue(value) {
  if (value === null || value === undefined) return value;
  const trimmed = String(value).trim();
  if (trimmed === "") return "";
  if (trimmed === "true") return true;
  if (trimmed === "false") return false;
  if (trimmed === "null") return null;
  if (/^-?\d+(\.\d+)?$/.test(trimmed)) return Number(trimmed);
  if (
    (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
    (trimmed.startsWith("[") && trimmed.endsWith("]"))
  ) {
    try {
      return JSON.parse(trimmed);
    } catch {
      return value;
    }
  }
  return value;
}

function collectionNamesFromDb(db) {
  return db
    .listCollections()
    .toArray()
    .then((cols) =>
      cols
        .map((c) => c.name)
        .filter(
          (name) =>
            !name.startsWith("_") && !reservedCollectionNames.includes(name),
        ),
    );
}

function ndjsonStream(cursor) {
  return Readable.from(
    (async function* () {
      for await (const doc of cursor) {
        yield EJSON.stringify(doc, { relaxed: true }) + "\n";
      }
    })(),
  );
}

function jsonArrayStream(cursor) {
  return Readable.from(
    (async function* () {
      yield "[\n";
      let first = true;
      for await (const doc of cursor) {
        if (!first) yield ",\n";
        first = false;
        yield EJSON.stringify(doc, { relaxed: true });
      }
      yield "\n]\n";
    })(),
  );
}

async function csvStream(collection, query, sort, select) {
  const sample = await collection
    .find(query, { projection: select })
    .sort(sort)
    .limit(MAX_CSV_COLUMN_SAMPLE)
    .toArray();
  const columnSet = new Set();
  for (const doc of sample) {
    for (const key of Object.keys(flattenForCsv(doc))) columnSet.add(key);
  }
  const columns = columnSet.size > 0 ? Array.from(columnSet) : ["_id"];
  const stringifier = stringify({ header: true, columns });
  const cursor = collection.find(query, { projection: select }).sort(sort);
  const input = Readable.from(
    (async function* () {
      for await (const doc of cursor) {
        yield flattenForCsv(doc);
      }
    })(),
  );
  input.on("error", (error) => stringifier.destroy(error));
  input.pipe(stringifier);
  return stringifier;
}

async function buildCollectionExport({
  userId,
  projectCode,
  collectionName,
  query = {},
  sort = {},
  select,
  format = "ndjson",
}) {
  if (!["json", "ndjson", "csv"].includes(format))
    throw new AppError("format must be json, ndjson, or csv", 400);
  const db = await getUserDB(userId, projectCode);
  const collection = db.collection(collectionName);
  const formattedQuery = formatQueryObj(query);

  if (format === "csv") {
    const stream = await csvStream(collection, formattedQuery, sort, select);
    return {
      stream,
      contentType: "text/csv; charset=utf-8",
      extension: "csv",
    };
  }

  const cursor = collection
    .find(formattedQuery, select ? { projection: select } : {})
    .sort(sort);

  if (format === "json") {
    return {
      stream: jsonArrayStream(cursor),
      contentType: "application/json; charset=utf-8",
      extension: "json",
    };
  }

  return {
    stream: ndjsonStream(cursor),
    contentType: "application/x-ndjson; charset=utf-8",
    extension: "ndjson",
  };
}

async function readCollectionImport({ filePath, format, onDoc }) {
  if (format === "csv") {
    const parser = fs.createReadStream(filePath).pipe(
      parse({
        columns: true,
        skip_empty_lines: true,
        relax_column_count: true,
        trim: false,
      }),
    );
    for await (const row of parser) {
      const doc = {};
      for (const [key, value] of Object.entries(row)) {
        if (UNSAFE_DOC_KEYS.has(key))
          throw new AppError(`Field name "${key}" is not allowed`, 400);
        doc[key] = parseCsvValue(value);
      }
      await onDoc(doc);
    }
    return;
  }

  if (format === "json") {
    const text = await fs.promises.readFile(filePath, "utf8");
    // Accept either a JSON array or a single document object.
    let parsed;
    try {
      parsed = EJSON.parse(text);
    } catch (error) {
      throw new AppError("Invalid JSON import file", 400);
    }
    const docs = Array.isArray(parsed) ? parsed : [parsed];
    for (const doc of docs) await onDoc(doc);
    return;
  }

  const rl = readline.createInterface({
    input: fs.createReadStream(filePath),
    crlfDelay: Infinity,
  });
  for await (const line of rl) {
    if (!line.trim()) continue;
    let doc;
    try {
      doc = EJSON.parse(line);
    } catch {
      throw new AppError("Invalid NDJSON line in import file", 400);
    }
    await onDoc(doc);
  }
}

function buildUpsertFilter(doc, keyFields) {
  if (doc._id !== undefined && doc._id !== null) return { _id: doc._id };
  if (Array.isArray(keyFields) && keyFields.length > 0) {
    const clauses = keyFields
      .filter((key) => doc[key] !== undefined)
      .map((key) => ({ [key]: doc[key] }));
    if (clauses.length > 0) return { $and: clauses };
  }
  return null;
}

async function importCollection({
  userId,
  projectCode,
  collectionName,
  filePath,
  format = "ndjson",
  mode = "insert",
  onConflict = "skip",
  keyFields = [],
}) {
  if (!["json", "ndjson", "csv"].includes(format))
    throw new AppError("format must be json, ndjson, or csv", 400);
  if (!["insert", "upsert"].includes(mode))
    throw new AppError("mode must be insert or upsert", 400);
  if (!["skip", "overwrite", "fail"].includes(onConflict))
    throw new AppError("onConflict must be skip, overwrite, or fail", 400);

  const db = await getUserDB(userId, projectCode);
  const collection = db.collection(collectionName);
  const summary = {
    inserted: 0,
    updated: 0,
    skipped: 0,
    failed: 0,
    errors: [],
  };

  let batch = [];
  const flush = async () => {
    if (batch.length === 0) return;
    const docs = batch;
    batch = [];

    const shouldReplace = () =>
      mode === "upsert" || onConflict === "overwrite";

    const operations = [];
    const operationDocs = [];
    for (const raw of docs) {
      for (const key of Object.keys(raw || {})) {
        if (UNSAFE_DOC_KEYS.has(key))
          throw new AppError(`Field name "${key}" is not allowed`, 400);
      }
      const doc = sanitizeWriteData(raw);
      const filter = shouldReplace(doc)
        ? buildUpsertFilter(doc, keyFields)
        : null;
      if (filter) {
        operations.push({
          replaceOne: { filter, replacement: doc, upsert: true },
        });
      } else {
        operations.push({ insertOne: { document: doc } });
      }
      operationDocs.push(doc);
    }

    try {
      const result = await collection.bulkWrite(operations, {
        ordered: onConflict === "fail",
      });
      summary.inserted +=
        (result.insertedCount || 0) + (result.upsertedCount || 0);
      summary.updated += result.modifiedCount || 0;
      summary.skipped += result.matchedCount
        ? Math.max(0, result.matchedCount - result.modifiedCount)
        : 0;
      if (result.writeErrors && result.writeErrors.length > 0) {
        for (const writeError of result.writeErrors) {
          if (writeError.code === 11000) {
            if (onConflict === "skip") summary.skipped += 1;
            else summary.failed += 1;
          } else {
            summary.failed += 1;
            if (summary.errors.length < 50)
              summary.errors.push(writeError.errmsg || "Write failed");
          }
        }
      }
    } catch (error) {
      if (onConflict === "fail") {
        throw new AppError(
          error.message || "Collection import failed",
          400,
        );
      }
      // Fall back to per-document writes so one bad document cannot lose the
      // rest of the batch.
      for (const doc of operationDocs) {
        try {
          const filter = shouldReplace(doc)
            ? buildUpsertFilter(doc, keyFields)
            : null;
          if (filter) {
            const result = await collection.replaceOne(filter, doc, {
              upsert: true,
            });
            if (result.upsertedCount) summary.inserted += 1;
            else if (result.modifiedCount) summary.updated += 1;
            else summary.skipped += 1;
          } else {
            await collection.insertOne(doc);
            summary.inserted += 1;
          }
        } catch (docError) {
          if (docError.code === 11000 && onConflict === "skip")
            summary.skipped += 1;
          else {
            summary.failed += 1;
            if (summary.errors.length < 50)
              summary.errors.push(docError.message || "Write failed");
          }
        }
      }
    }
  };

  await readCollectionImport({
    filePath,
    format,
    onDoc: async (doc) => {
      if (!doc || typeof doc !== "object" || Array.isArray(doc))
        throw new AppError("Each imported document must be an object", 400);
      batch.push(doc);
      if (batch.length >= BATCH_SIZE) await flush();
    },
  });
  await flush();

  return summary;
}

function safeArchiveName(name) {
  return String(name || "file")
    .replace(/[\\/]/g, "_")
    .replace(/\.\./g, "_")
    .slice(0, 255);
}

function fileDiskPath(file) {
  const base = path.resolve(process.cwd(), uploadsPath);
  const dir = path.resolve(process.cwd(), file.dir || "");
  if (!dir.startsWith(base + path.sep) && dir !== base) return null;
  const ext = String(file.ext || "").replace(/[^a-zA-Z0-9]/g, "").slice(0, 16);
  return path.join(dir, `org.${ext}`);
}

async function exportProjectToResponse({ project, res }) {
  const db = await getUserDB(project.userId, project.code);
  const archive = archiver("zip", { zlib: { level: 6 } });
  archive.on("error", (error) => {
    Logger.error("Project export failed", { error: error.message });
    res.destroy(error);
  });
  archive.pipe(res);

  const projectJson = {
    name: project.name,
    code: project.code,
    description: project.description ?? "",
    isPublic: project.isPublic,
    authTokenExpiry: project.authTokenExpiry,
    realtimePerDocCheck: project.realtimePerDocCheck,
    storageRealtimeCheck: project.storageRealtimeCheck,
    manualIndexes: project.manualIndexes,
    realtimeChangeStreams: project.realtimeChangeStreams,
  };
  archive.append(JSON.stringify(projectJson, null, 2), {
    name: "project.json",
  });
  archive.append(JSON.stringify(project.dbRules || {}, null, 2), {
    name: "rules/db.json",
  });
  archive.append(JSON.stringify(project.authRules || {}, null, 2), {
    name: "rules/auth.json",
  });
  archive.append(JSON.stringify(project.storageRules || {}, null, 2), {
    name: "rules/storage.json",
  });

  const collectionNames = await collectionNamesFromDb(db);
  for (const name of collectionNames) {
    const cursor = db.collection(name).find({}).batchSize(BATCH_SIZE);
    const stream = ndjsonStream(cursor);
    // Archiver does not necessarily attach an error handler to an appended
    // stream; without this, a cursor error becomes an unhandled stream error.
    stream.on("error", (error) => archive.destroy(error));
    archive.append(stream, {
      name: `collections/${name}.ndjson`,
    });
  }

  const buckets = await db
    .collection(bucketsCollectionName)
    .find({})
    .toArray();
  const files = await db.collection(filesCollectionName).find({}).toArray();
  archive.append(buckets.map((b) => EJSON.stringify(b, { relaxed: true })).join("\n"), {
    name: "storage/buckets.ndjson",
  });
  archive.append(files.map((f) => EJSON.stringify(f, { relaxed: true })).join("\n"), {
    name: "storage/files.ndjson",
  });

  for (const file of files) {
    const diskPath = fileDiskPath(file);
    if (!diskPath || !fs.existsSync(diskPath)) continue;
    const original = safeArchiveName(`${file.name || "file"}.${file.ext || ""}`);
    archive.file(diskPath, {
      name: `storage/files/${file._id}/${original}`,
    });
  }

  const manifest = {
    format: "flexdocs-project-v1",
    version: 1,
    createdAt: new Date().toISOString(),
    project: { code: project.code, name: project.name },
    include: { collections: true, files: true, rules: true },
    counts: {
      collections: collectionNames.length,
      files: files.length,
    },
  };
  archive.append(JSON.stringify(manifest, null, 2), { name: "manifest.json" });

  await archive.finalize();
}

async function upsertStorageDoc(collection, doc, onConflict) {
  if (doc._id) {
    const existing = await collection.findOne({ _id: doc._id });
    if (existing) {
      if (onConflict === "skip") return false;
      if (onConflict === "fail")
        throw new AppError("A storage record with this id already exists", 409);
    }
    await collection.replaceOne({ _id: doc._id }, doc, { upsert: true });
    return true;
  }
  await collection.insertOne(doc);
  return true;
}

async function cleanupCreatedProject(project) {
  invalidateProjectCache(project.code);
  try {
    await DatabaseClient.db(project.code).dropDatabase();
  } catch (error) {
    Logger.warn("Import cleanup: could not drop project DB", {
      error: error.message,
    });
  }
  try {
    await fs.promises.rm(
      path.resolve(process.cwd(), uploadsPath, project.code),
      { recursive: true, force: true },
    );
  } catch (error) {
    Logger.warn("Import cleanup: could not remove project storage", {
      error: error.message,
    });
  }
  try {
    await deleteDocument({
      userId: systemDatabaseName,
      projectCode: systemProjectCode,
      collectionName: systemProjectCollectionName,
      query: { code: project.code },
    });
  } catch (error) {
    Logger.warn("Import cleanup: could not remove project document", {
      error: error.message,
    });
  }
}

async function importProjectFromArchive({
  filePath,
  options = {},
  existingProject = null,
  actor,
}) {
  const onConflict = options.onConflict || "skip";
  if (!["skip", "overwrite", "fail"].includes(onConflict))
    throw new AppError("onConflict must be skip, overwrite, or fail", 400);

  let zip;
  try {
    zip = await unzipper.Open.file(filePath);
  } catch {
    throw new AppError("Invalid ZIP archive", 400);
  }
  const entries = new Map();
  const maxDecompressedBytes =
    Number(process.env.MAX_DECOMPRESSED_MB || 2000) * 1024 * 1024;
  let totalUncompressed = 0;
  for (const entry of zip.files) {
    if (entry.type !== "File") continue;
    totalUncompressed += entry.uncompressedSize || 0;
    if (totalUncompressed > maxDecompressedBytes)
      throw new AppError("Archive is too large when decompressed", 413);
    const entryPath = entry.path.replace(/\\/g, "/");
    if (
      entryPath.startsWith("/") ||
      entryPath.includes("..") ||
      path.isAbsolute(entryPath)
    )
      throw new AppError("Archive contains an unsafe path", 400);
    entries.set(entryPath, entry);
  }

  async function readJsonEntry(name, fallback = null) {
    const entry = entries.get(name);
    if (!entry) return fallback;
    const buffer = await entry.buffer();
    try {
      return JSON.parse(buffer.toString("utf8"));
    } catch {
      throw new AppError(`Invalid ${name} in archive`, 400);
    }
  }

  const projectJson = await readJsonEntry("project.json", {});
  if (
    !projectJson ||
    typeof projectJson !== "object" ||
    Array.isArray(projectJson)
  )
    throw new AppError("Invalid project.json in archive", 400);
  const dbRules = await readJsonEntry("rules/db.json", {});
  const authRules = await readJsonEntry("rules/auth.json", {});
  const storageRules = await readJsonEntry("rules/storage.json", {});

  // Never apply rules that the normal rules endpoints would reject. A malformed
  // rule can deny every request on the imported project.
  if (entries.has("rules/db.json")) {
    const { valid, errors } = validateDbRulesStructure(dbRules);
    if (!valid)
      throw new AppError(
        `Bundle contains invalid database rules: ${(errors || []).join("; ")}`,
        400,
      );
  }
  if (entries.has("rules/storage.json")) {
    const { valid, errors } = validateDbRulesStructure(storageRules);
    if (!valid)
      throw new AppError(
        `Bundle contains invalid storage rules: ${(errors || []).join("; ")}`,
        400,
      );
  }
  if (entries.has("rules/auth.json")) {
    const { valid, errors } = validateAuthRules(authRules);
    if (!valid)
      throw new AppError(
        `Bundle contains invalid auth rules: ${(errors || []).join("; ")}`,
        400,
      );
  }

  let project = existingProject;
  let createdProject = false;

  if (!project) {
    const code = String(options.code || projectJson.code || "").trim();
    const name = String(options.name || projectJson.name || code).trim();
    if (
      !/^[a-zA-Z][a-zA-Z0-9_-]*$/.test(code) ||
      code.length > 64
    )
      throw new AppError("A valid project code is required", 400);
    if (!name) throw new AppError("A project name is required", 400);
    if (name.length > 100)
      throw new AppError("Project name must be 100 characters or fewer", 400);
    const description = String(
      options.description || projectJson.description || "",
    ).slice(0, 500);

    const exists = await getDocument({
      userId: systemDatabaseName,
      projectCode: systemProjectCode,
      collectionName: systemProjectCollectionName,
      query: { code },
    });
    if (exists) throw new AppError("A project with this code already exists", 409);

    await createDocument({
      userId: systemDatabaseName,
      projectCode: systemProjectCode,
      collectionName: systemProjectCollectionName,
      data: {
        name,
        code,
        description,
        isPublic: false,
        isActive: false,
        userId: { $oid: actor.id },
        credentials: [],
        ...(projectJson.authTokenExpiry &&
        isValidAuthTokenExpiry(projectJson.authTokenExpiry)
          ? { authTokenExpiry: projectJson.authTokenExpiry }
          : {}),
        ...(typeof projectJson.realtimePerDocCheck === "boolean"
          ? { realtimePerDocCheck: projectJson.realtimePerDocCheck }
          : {}),
        ...(typeof projectJson.storageRealtimeCheck === "boolean"
          ? { storageRealtimeCheck: projectJson.storageRealtimeCheck }
          : {}),
        ...(typeof projectJson.manualIndexes === "boolean"
          ? { manualIndexes: projectJson.manualIndexes }
          : {}),
        ...(typeof projectJson.realtimeChangeStreams === "boolean"
          ? { realtimeChangeStreams: projectJson.realtimeChangeStreams }
          : {}),
        dbRules: dbRules || {},
        authRules: {
          ...(authRules || {}),
          allowEmailRegistration: false,
          allowAnonymousLogin: false,
        },
        storageRules: storageRules || {},
      },
    });
    project = {
      name,
      code,
      userId: actor.id,
      dbRules: dbRules || {},
      authRules: authRules || {},
      storageRules: storageRules || {},
    };
    createdProject = true;
  } else {
    if (project.isActive !== false)
      throw new AppError(
        "The project must be inactive before importing into it",
        409,
      );
  }

  const summary = {
    projectCode: project.code,
    createdProject,
    collections: 0,
    documents: { inserted: 0, updated: 0, skipped: 0, failed: 0 },
    files: 0,
    buckets: 0,
  };

  try {
    const collectionEntries = Array.from(entries.keys()).filter(
      (name) =>
        name.startsWith("collections/") && name.endsWith(".ndjson"),
    );
    for (const entryName of collectionEntries) {
      const collectionName = entryName
        .slice("collections/".length, -".ndjson".length);
      if (
        !collectionName ||
        collectionName.startsWith("_") ||
        reservedCollectionNames.includes(collectionName)
      )
        continue;
      if (!/^[a-zA-Z][a-zA-Z0-9_]{0,63}$/.test(collectionName))
        throw new AppError("Archive contains an invalid collection name", 400);

      const entry = entries.get(entryName);
      const tempPath = path.join(
        os.tmpdir(),
        `flexdocs-import-${crypto.randomBytes(8).toString("hex")}.ndjson`,
      );
      await new Promise((resolve, reject) => {
        entry
          .stream()
          .pipe(fs.createWriteStream(tempPath))
          .on("finish", resolve)
          .on("error", reject);
      });
      try {
        const result = await importCollection({
          userId: project.userId,
          projectCode: project.code,
          collectionName,
          filePath: tempPath,
          format: "ndjson",
          // "skip" and "fail" use insert so duplicate _ids are handled by
          // onConflict (skip or throw). "overwrite" is the only mode that
          // replaces an existing document.
          mode: onConflict === "overwrite" ? "upsert" : "insert",
          onConflict,
          keyFields: [],
        });
        summary.collections += 1;
        summary.documents.inserted += result.inserted;
        summary.documents.updated += result.updated;
        summary.documents.skipped += result.skipped;
        summary.documents.failed += result.failed;
      } finally {
        await fs.promises.rm(tempPath, { force: true });
      }
    }

    const db = await getUserDB(project.userId, project.code);

    const bucketEntry = entries.get("storage/buckets.ndjson");
    if (bucketEntry) {
      const text = (await bucketEntry.buffer()).toString("utf8");
      for (const line of text.split("\n")) {
        if (!line.trim()) continue;
        let bucket;
        try {
          bucket = EJSON.parse(line);
        } catch {
          throw new AppError("Invalid bucket metadata in archive", 400);
        }
        if (!bucket || typeof bucket !== "object" || Array.isArray(bucket))
          throw new AppError("Invalid bucket metadata in archive", 400);
        if (
          await upsertStorageDoc(
            db.collection(bucketsCollectionName),
            bucket,
            onConflict,
          )
        )
          summary.buckets += 1;
      }
    }

    const fileEntry = entries.get("storage/files.ndjson");
    if (fileEntry) {
      const text = (await fileEntry.buffer()).toString("utf8");
      for (const line of text.split("\n")) {
        if (!line.trim()) continue;
        let file;
        try {
          file = EJSON.parse(line);
        } catch {
          throw new AppError("Invalid file metadata in archive", 400);
        }
        if (!file || typeof file !== "object" || Array.isArray(file))
          throw new AppError("Invalid file metadata in archive", 400);
        const fileId = file._id ? String(file._id) : null;
        // The file id becomes a directory name; never accept a path fragment.
        if (!fileId || !/^[a-f0-9]{24}$/i.test(fileId)) continue;
        const bytesEntry = Array.from(entries.keys()).find((name) =>
          name.startsWith(`storage/files/${fileId}/`),
        );
        if (!bytesEntry) continue;

        const existingFile = await db
          .collection(filesCollectionName)
          .findOne({ _id: file._id });
        if (existingFile && onConflict === "skip") continue;
        if (existingFile && onConflict === "fail")
          throw new AppError("A file with this id already exists", 409);

        const safeExt = String(file.ext || "")
          .replace(/[^a-zA-Z0-9]/g, "")
          .slice(0, 16);
        const dir = path.join(uploadsPath, project.code, fileId);
        const diskDir = path.resolve(process.cwd(), dir);
        await fs.promises.mkdir(diskDir, { recursive: true });
        const diskPath = path.join(diskDir, `org.${safeExt}`);
        const entry = entries.get(bytesEntry);
        await new Promise((resolve, reject) => {
          entry
            .stream()
            .pipe(fs.createWriteStream(diskPath))
            .on("finish", resolve)
            .on("error", reject);
        });

        const stored = {
          ...file,
          ext: safeExt,
          projectCode: project.code,
          dir,
        };
        if (
          await upsertStorageDoc(
            db.collection(filesCollectionName),
            stored,
            onConflict,
          )
        )
          summary.files += 1;
      }
    }

    // Rules are applied only after the data import succeeds. A new project got
    // them at creation; an existing project is updated here.
    if (!createdProject) {
      const updateData = {};
      if (entries.has("rules/db.json")) updateData.dbRules = dbRules || {};
      if (entries.has("rules/auth.json"))
        updateData.authRules = authRules || {};
      if (entries.has("rules/storage.json"))
        updateData.storageRules = storageRules || {};
      if (Object.keys(updateData).length > 0)
        await updateDocument({
          userId: systemDatabaseName,
          projectCode: systemProjectCode,
          collectionName: systemProjectCollectionName,
          query: { code: project.code },
          updateData,
        });
    }

    // A new project may share a code that a stale cache entry still holds, and
    // an existing project's rules just changed. Either way the next request
    // must re-read the project document.
    invalidateProjectCache(project.code);

    return summary;
  } catch (error) {
    // A failure while importing into a brand-new project must not leave a
    // half-created project behind. Existing projects are intentionally left
    // as-is (and the caller can retry); they were already inactive.
    if (createdProject) await cleanupCreatedProject(project);
    throw error;
  }
}

module.exports = {
  buildCollectionExport,
  importCollection,
  exportProjectToResponse,
  importProjectFromArchive,
  DEFAULT_IMPORT_MAX_BYTES,
};
