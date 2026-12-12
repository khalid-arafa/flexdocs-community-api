const express = require("express");
const router = express.Router();
const multer = require("multer");
const os = require("os");
const fs = require("fs");

const { systemApiAuth, adminAuth } = require("../middleware/system_auth.middleware");
const { projectApiAuth } = require("../middleware/project_auth.middleware");
const { getDocument } = require("../core/db_service");
const {
  systemDatabaseName,
  systemProjectCode,
  systemProjectCollectionName,
} = require("../constants");
const {
  exportProjectToResponse,
  importProjectFromArchive,
  DEFAULT_IMPORT_MAX_BYTES,
} = require("../core/transfer_service");
const { AppError } = require("../utils/app_error");

const upload = multer({
  dest: os.tmpdir(),
  limits: { fileSize: DEFAULT_IMPORT_MAX_BYTES },
});

function acceptSingleUpload(req, res, next) {
  upload.single("file")(req, res, (error) => {
    if (!error) return next();
    if (req.file?.path) fs.promises.rm(req.file.path, { force: true }).catch(() => {});
    if (error instanceof multer.MulterError) {
      return res.status(413).json({
        message:
          error.code === "LIMIT_FILE_SIZE"
            ? "Import file is too large"
            : error.message,
      });
    }
    return next(error);
  });
}

function actorFrom(req) {
  return {
    id: req.sender?._id?.toString?.() || String(req.sender?._id || ""),
    email: req.sender?.email || "",
  };
}

// Create a new project from an exported bundle.
// A non-multipart POST to this path is the legacy "get project by code" call
// for a project literally named "import". Skip this route entirely for those so
// the projects router handles them exactly as before (and with its own auth).
router.post(
  "/import",
  (req, _res, next) => {
    if (!req.is("multipart/form-data")) return next("route");
    next();
  },
  systemApiAuth,
  adminAuth,
  acceptSingleUpload,
  async (req, res, next) => {
    if (!req.file)
      return res.status(400).json({ message: "file is required" });
    const cleanup = () => fs.promises.rm(req.file.path, { force: true });
    const body = req.body || {};
    try {
      const summary = await importProjectFromArchive({
        filePath: req.file.path,
        options: {
          code: body.code,
          name: body.name,
          description: body.description,
          onConflict: body.onConflict || "skip",
        },
        existingProject: null,
        actor: actorFrom(req),
      });
      await cleanup().catch(() => {});
      return res.status(201).json({ success: true, ...summary });
    } catch (error) {
      await cleanup().catch(() => {});
      return next(error);
    }
  },
);

// Export a project as a ZIP bundle.
router.get("/:projectCode/export", systemApiAuth, adminAuth, projectApiAuth, async (req, res, next) => {
  try {
    res.setHeader("Content-Type", "application/zip");
    res.setHeader(
      "Content-Disposition",
      `attachment; filename="${req.project.code}.zip"`,
    );
    await exportProjectToResponse({ project: req.project, res });
  } catch (error) {
    if (!res.headersSent) {
      // Do not let the error response inherit the download content type.
      res.removeHeader("Content-Type");
      res.removeHeader("Content-Disposition");
      return next(error);
    }
    res.destroy(error);
  }
});

// Import a bundle into an existing project. The project must be inactive.
router.post(
  "/:projectCode/import",
  systemApiAuth,
  adminAuth,
  projectApiAuth,
  acceptSingleUpload,
  async (req, res, next) => {
    if (!req.file) return res.status(400).json({ message: "file is required" });
    const cleanup = () => fs.promises.rm(req.file.path, { force: true });
    const body = req.body || {};
    try {
      const project = await getDocument({
        userId: systemDatabaseName,
        projectCode: systemProjectCode,
        collectionName: systemProjectCollectionName,
        query: { code: req.params.projectCode },
      });
      if (!project) {
        return res.status(404).json({ message: "Project was not found!" });
      }
      if (project.isActive !== false)
        return next(
          new AppError(
            "The project must be inactive before importing into it",
            409,
          ),
        );

      const summary = await importProjectFromArchive({
        filePath: req.file.path,
        options: { onConflict: body.onConflict || "skip" },
        existingProject: project,
        actor: actorFrom(req),
      });
      return res.status(200).json({ success: true, ...summary });
    } catch (error) {
      return next(error);
    } finally {
      await cleanup().catch(() => {});
    }
  },
);

module.exports = router;
