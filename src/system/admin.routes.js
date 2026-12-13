const express = require("express");
const router = express.Router();
const fs = require("fs");

const {
  getDocument,
  getManyDocuments,
  deleteDocument,
  deleteManyDocuments,
  dropDatabase,
  countDocuments,
  updateDocument,
} = require("../core/db_service");
const { registerWithEmailAndPassword } = require("../core/auth_service");
const constants = require("../constants");
const Logger = require("../utils/logger");
const { isValidObjectId } = require("../utils/validators");
const { hashPassword, verifyPassword } = require("../utils/encryptions");
const { stripProtectedAuthFields } = require("../utils/auth_field_guard");
const { auditLog } = require("../utils/audit");

const { sendAuthSocketEvent } = require("../sockets/auth.sockets");

const { systemApiAuth } = require("../middleware/system_auth.middleware");
const { zodValidate } = require("../middleware/zod_validate.middleware");
const {
  createSystemAdminSchema,
  systemAdminUpdateSchema,
} = require("../utils/schemas");

router.use(systemApiAuth);

router.use((req, res, next) => {
  if (!req.byAdmin)
    return res.status(403).json({
      message: "Access denied, You're not authorized to access this route.",
    });
  next();
});

// Never return credential material to the dashboard or realtime clients.
const SYSTEM_ACCOUNT_SELECT = {
  name: 1,
  email: 1,
  phone: 1,
  roles: 1,
  isActive: 1,
  emailVerified: 1,
  lastLoginAt: 1,
  createdAt: 1,
  avatar: 1,
};

const SYSTEM_SECRET_FIELDS = [
  "password",
  "resetPasswordToken",
  "failedLoginAttempts",
  "lockedUntil",
  "tokenVersion",
];

function withoutSystemSecrets(account) {
  if (!account) return account;
  const safe = { ...account };
  for (const field of SYSTEM_SECRET_FIELDS) delete safe[field];
  // Keep _id for backward compatibility; uid is the convenience alias the rest
  // of the dashboard uses.
  if (safe._id != null) safe.uid = safe._id.toString();
  return safe;
}

function activeAdminFilter() {
  return { roles: { $in: ["admin", "superadmin"] }, isActive: { $ne: false } };
}

function countActiveAdmins() {
  return countDocuments({
    userId: constants.systemDatabaseName,
    projectCode: constants.systemProjectCode,
    collectionName: constants.authCollectionName,
    query: activeAdminFilter(),
  });
}

router.post("/projects", async (req, res) => {
  let { page, ipp, select, query, sort } = req.body;
  if (!page) page = 1;
  if (!ipp) ipp = 20;

  try {
    const projects = await getManyDocuments({
      userId: constants.systemDatabaseName,
      projectCode: constants.systemProjectCode,
      collectionName: constants.systemProjectCollectionName,
      query,
      limit: ipp,
      skip: (page - 1) * ipp,
      select,
      sort,
    });

    const totalCount = await countDocuments({
      userId: constants.systemDatabaseName,
      projectCode: constants.systemProjectCode,
      collectionName: constants.systemProjectCollectionName,
      query,
    });

    return res.status(200).json({
      projects,
      page,
      ipp,
      totalCount,
    });
  } catch (error) {
    return res.status(400).json({ message: error.message });
  }
});

// List every system admin. New in the multi-admin feature; additive.
router.get("/accounts", async (req, res, next) => {
  const page = Math.max(1, Number(req.query.page) || 1);
  const ipp = Math.min(200, Math.max(1, Number(req.query.limit) || 20));
  try {
    const accounts = await getManyDocuments({
      userId: constants.systemDatabaseName,
      projectCode: constants.systemProjectCode,
      collectionName: constants.authCollectionName,
      query: { roles: { $in: ["admin", "superadmin"] } },
      sort: { createdAt: -1 },
      skip: (page - 1) * ipp,
      limit: ipp,
      select: SYSTEM_ACCOUNT_SELECT,
    });
    const totalCount = await countDocuments({
      userId: constants.systemDatabaseName,
      projectCode: constants.systemProjectCode,
      collectionName: constants.authCollectionName,
      query: { roles: { $in: ["admin", "superadmin"] } },
    });
    return res.status(200).json({
      accounts: accounts.map(withoutSystemSecrets),
      page,
      ipp,
      totalCount,
    });
  } catch (error) {
    return next(error);
  }
});

// Create another system admin. Only an existing admin may do this; there is
// still no public system signup route.
router.post(
  "/accounts",
  zodValidate(createSystemAdminSchema),
  async (req, res, next) => {
    const { name, email, password, phone } = req.body;
    try {
      // registerWithEmailAndPassword mints a session token; this route is an
      // administrative create, not a login, so the token is deliberately
      // discarded and never returned.
      const created = await registerWithEmailAndPassword({
        userId: constants.systemDatabaseName,
        projectCode: constants.systemProjectCode,
        name,
        email,
        password,
        roles: ["admin"],
      });

      const account = await getDocument({
        userId: constants.systemDatabaseName,
        projectCode: constants.systemProjectCode,
        collectionName: constants.authCollectionName,
        query: { _id: created.uid },
      });
      if (phone && account) {
        await updateDocument({
          userId: constants.systemDatabaseName,
          projectCode: constants.systemProjectCode,
          collectionName: constants.authCollectionName,
          query: { _id: created.uid },
          updateData: { phone },
        });
        account.phone = phone;
      }

      auditLog(req, "admin.created", {
        targetAdminId: created.uid,
        targetEmail: email,
      });
      return res.status(200).json({
        success: true,
        account: withoutSystemSecrets(account),
      });
    } catch (error) {
      return res.status(400).json({ message: error.message });
    }
  },
);

router.get("/accounts/:id", async (req, res, next) => {
  if (!isValidObjectId(req.params.id))
    return res.status(400).json({ message: "id is not valid" });
  try {
    const user = await getDocument({
      userId: constants.systemDatabaseName,
      projectCode: constants.systemProjectCode,
      collectionName: constants.authCollectionName,
      query: { _id: req.params.id },
      // Never return secrets/auth-state (matches /me and checkDbUserApiAuth).
      select: {
        password: 0,
        resetPasswordToken: 0,
        failedLoginAttempts: 0,
        lockedUntil: 0,
        tokenVersion: 0,
      },
    });
    if (!user) return res.status(404).json({ message: "couldn't find user" });
    return res.status(200).json(withoutSystemSecrets(user));
  } catch (error) {
    return next(error);
  }
});

// Update another system admin. Mirrors the project account update route:
// password changes and deactivation do not revoke sessions unless the caller
// explicitly sends revokeSessions:true.
router.put(
  "/accounts/:id",
  zodValidate(systemAdminUpdateSchema),
  async (req, res, next) => {
    if (!isValidObjectId(req.params.id))
      return res.status(400).json({ message: "id is not valid" });
    try {
      const existing = await getDocument({
        userId: constants.systemDatabaseName,
        projectCode: constants.systemProjectCode,
        collectionName: constants.authCollectionName,
        query: { _id: req.params.id },
      });
      if (!existing)
        return res.status(404).json({ message: "couldn't find user" });

      const updateData = {};
      if (req.body.name !== undefined) updateData.name = req.body.name;
      if (req.body.phone !== undefined) updateData.phone = req.body.phone;

      if (req.body.email !== undefined && req.body.email !== existing.email) {
        const emailExists = await countDocuments({
          userId: constants.systemDatabaseName,
          projectCode: constants.systemProjectCode,
          collectionName: constants.authCollectionName,
          query: { email: req.body.email },
        });
        if (emailExists)
          return res.status(400).json({ message: "Email already exists!" });
        updateData.email = req.body.email;
      }

      if (req.body.password !== undefined) {
        // Changing your own password through admin management still requires
        // the current password, matching PUT /me. Changing another admin's
        // password is an administrative reset and does not.
        const isSelf =
          req.sender &&
          String(req.sender._id) === String(existing._id);
        if (isSelf) {
          if (!req.body.oldPassword)
            return res
              .status(400)
              .json({ message: "Old password is required!" });
          const { match } = await verifyPassword(
            req.body.oldPassword,
            existing.password,
          );
          if (!match)
            return res
              .status(400)
              .json({ message: "Old password is incorrect!" });
        }
        updateData.password = await hashPassword(req.body.password);
      }

      if (req.body.isActive !== undefined) {
        // Removing the last active admin would lock the deployment out.
        if (
          req.body.isActive === false &&
          existing.isActive !== false &&
          (await countActiveAdmins()) <= 1
        ) {
          return res.status(400).json({
            message: "At least one active system admin must remain.",
          });
        }
        updateData.isActive = req.body.isActive;
      }

      const revokeRequested = req.body.revokeSessions === true;
      const cleaned = stripProtectedAuthFields(
        constants.authCollectionName,
        updateData,
      );
      if (revokeRequested) {
        cleaned.tokenVersion = (existing.tokenVersion || 0) + 1;
      }

      if (Object.keys(cleaned).length === 0) {
        return res.status(200).json({ success: 1 });
      }

      const result = await updateDocument({
        userId: constants.systemDatabaseName,
        projectCode: constants.systemProjectCode,
        collectionName: constants.authCollectionName,
        query: { _id: req.params.id },
        updateData: cleaned,
      });

      const updated = await getDocument({
        userId: constants.systemDatabaseName,
        projectCode: constants.systemProjectCode,
        collectionName: constants.authCollectionName,
        query: { _id: req.params.id },
        select: SYSTEM_ACCOUNT_SELECT,
      });

      auditLog(req, "admin.updated", { targetAdminId: req.params.id });
      return res.status(200).json({
        success: result.matchedCount > 0,
        account: withoutSystemSecrets(updated),
      });
    } catch (error) {
      return next(error);
    }
  },
);

router.delete("/accounts/:id", async (req, res, next) => {
  auditLog(req, "admin_delete_account", { targetAccountId: req.params.id });
  if (!isValidObjectId(req.params.id))
    return res.status(400).json({ message: "id is not valid" });
  try {
    const existing = await getDocument({
      userId: constants.systemDatabaseName,
      projectCode: constants.systemProjectCode,
      collectionName: constants.authCollectionName,
      query: { _id: req.params.id },
    });
    if (!existing)
      return res.status(404).json({ message: "couldn't find user" });

    // Removing the last active admin would lock the deployment out. This is the
    // one deliberate behavior change on this pre-existing route.
    if (
      existing.isActive !== false &&
      (await countActiveAdmins()) <= 1
    ) {
      return res.status(400).json({
        message: "At least one active system admin must remain.",
      });
    }

    // Tokens die with their owner, regardless of what happens to projects.
    await deleteManyDocuments({
      userId: constants.systemDatabaseName,
      projectCode: constants.systemProjectCode,
      collectionName: constants.apiTokensCollectionName,
      query: { adminId: { $oid: req.params.id } },
    });

    const userresult = await deleteDocument({
      userId: constants.systemDatabaseName,
      projectCode: constants.systemProjectCode,
      collectionName: constants.authCollectionName,
      query: { _id: req.params.id },
    });
    const projects = await getManyDocuments({
      userId: constants.systemDatabaseName,
      projectCode: constants.systemProjectCode,
      collectionName: constants.systemProjectCollectionName,
      query: { userId: { $oid: req.params.id } },
    });
    for (let i = 0; i < projects.length; i++) {
      const project = projects[i];
      const result = await deleteDocument({
        userId: constants.systemDatabaseName,
        projectCode: constants.systemProjectCode,
        collectionName: constants.systemProjectCollectionName,
        query: { code: project.code },
      });
      if (result.deletedCount) {
        await dropDatabase({
          userId: project.userId,
          projectCode: project.code,
        });
        await fs.promises.rm(`${constants.uploadsPath}/${project.code}`, {
          recursive: true,
          force: true,
        });
      }
    }
    sendAuthSocketEvent({
      projectCode: constants.systemProjectCode,
      action: "delete",
      data: [{ _id: req.params.id }],
    });
    return res.status(200).json({ success: true });
  } catch (error) {
    return next(error);
  }
});

// Per-admin API tokens. Mounted with :adminId so a full admin can manage any
// admin's tokens; the same router is mounted under /me/tokens where the owner
// is taken from the authenticated session.
router.use("/accounts/:adminId/tokens", require("./api_tokens.routes"));

module.exports = router;
