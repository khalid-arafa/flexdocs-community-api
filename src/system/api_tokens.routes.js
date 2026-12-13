const express = require("express");
const router = express.Router({ mergeParams: true });

const {
  getDocument,
  getManyDocuments,
  countDocuments,
  createDocument,
  updateDocument,
  deleteDocument,
} = require("../core/db_service");
const constants = require("../constants");
const { isValidObjectId } = require("../utils/validators");
const { generateApiToken } = require("../utils/api_tokens");
const { parseApiTokenExpiry } = require("../utils/token_expiry");
const { zodValidate } = require("../middleware/zod_validate.middleware");
const {
  createApiTokenSchema,
  updateApiTokenSchema,
} = require("../utils/schemas");
const { auditLog } = require("../utils/audit");

const SECRET_TOKEN_FIELDS = ["tokenHash"];

function targetAdminId(req) {
  const fromParams = req.params && req.params.adminId;
  if (fromParams) return fromParams;
  return req.sender && req.sender._id ? req.sender._id.toString() : null;
}

function safeToken(token) {
  if (!token) return token;
  const safe = { ...token };
  for (const field of SECRET_TOKEN_FIELDS) delete safe[field];
  if (safe._id != null) safe.uid = safe._id.toString();
  return safe;
}

async function findAdmin(adminId) {
  if (!isValidObjectId(adminId)) return null;
  return getDocument({
    userId: constants.systemDatabaseName,
    projectCode: constants.systemProjectCode,
    collectionName: constants.authCollectionName,
    query: { _id: adminId },
  });
}

// GET /me/tokens or GET /admin/accounts/:adminId/tokens
router.get("/", async (req, res, next) => {
  const adminId = targetAdminId(req);
  if (!isValidObjectId(adminId))
    return res.status(400).json({ message: "id is not valid" });
  try {
    const admin = await findAdmin(adminId);
    if (!admin) return res.status(404).json({ message: "couldn't find user" });

    const tokens = await getManyDocuments({
      userId: constants.systemDatabaseName,
      projectCode: constants.systemProjectCode,
      collectionName: constants.apiTokensCollectionName,
      query: { adminId: { $oid: adminId } },
      sort: { createdAt: -1 },
      limit: 200,
      select: { tokenHash: 0 },
    });
    return res.status(200).json({ tokens: tokens.map(safeToken) });
  } catch (error) {
    return next(error);
  }
});

// POST /me/tokens or POST /admin/accounts/:adminId/tokens
router.post(
  "/",
  zodValidate(createApiTokenSchema),
  async (req, res, next) => {
    const adminId = targetAdminId(req);
    if (!isValidObjectId(adminId))
      return res.status(400).json({ message: "id is not valid" });
    try {
      const admin = await findAdmin(adminId);
      if (!admin)
        return res.status(404).json({ message: "couldn't find user" });

      const name = req.body.name;
      const existing = await countDocuments({
        userId: constants.systemDatabaseName,
        projectCode: constants.systemProjectCode,
        collectionName: constants.apiTokensCollectionName,
        query: { adminId: { $oid: adminId }, name },
      });
      if (existing)
        return res.status(400).json({
          message: "A token with this name already exists.",
        });

      const parsed = parseApiTokenExpiry(req.body.expiresIn);
      if (!parsed.valid)
        return res.status(400).json({ message: parsed.message });

      const generated = generateApiToken();
      const createdId = await createDocument({
        userId: constants.systemDatabaseName,
        projectCode: constants.systemProjectCode,
        collectionName: constants.apiTokensCollectionName,
        data: {
          adminId: { $oid: adminId },
          name,
          tokenHash: generated.tokenHash,
          tokenHint: generated.tokenHint,
          expiresAt: parsed.expiresAt,
          enabled: true,
          lastUsedAt: null,
        },
      });

      auditLog(req, "api_token.created", {
        targetAdminId: adminId,
        tokenId: createdId.toString(),
        tokenName: name,
        expiresAt: parsed.expiresAt ? parsed.expiresAt.toISOString() : null,
      });

      return res.status(200).json({
        success: true,
        // Plaintext is returned exactly once, at creation. It is never
        // recoverable afterwards.
        token: generated.token,
        apiToken: safeToken({
          _id: createdId,
          name,
          tokenHint: generated.tokenHint,
          expiresAt: parsed.expiresAt,
          enabled: true,
          lastUsedAt: null,
          createdAt: new Date(),
        }),
      });
    } catch (error) {
      return res.status(400).json({ message: error.message });
    }
  },
);

async function findOwnedToken(req, adminId) {
  if (!isValidObjectId(req.params.tokenId)) return null;
  return getDocument({
    userId: constants.systemDatabaseName,
    projectCode: constants.systemProjectCode,
    collectionName: constants.apiTokensCollectionName,
    query: { _id: req.params.tokenId, adminId: { $oid: adminId } },
  });
}

// PUT /me/tokens/:tokenId or PUT /admin/accounts/:adminId/tokens/:tokenId
// Body: { enabled: boolean }
router.put(
  "/:tokenId",
  zodValidate(updateApiTokenSchema),
  async (req, res, next) => {
    const adminId = targetAdminId(req);
    if (!isValidObjectId(adminId))
      return res.status(400).json({ message: "id is not valid" });
    try {
      const token = await findOwnedToken(req, adminId);
      if (!token)
        return res.status(404).json({ message: "couldn't find token" });

      await updateDocument({
        userId: constants.systemDatabaseName,
        projectCode: constants.systemProjectCode,
        collectionName: constants.apiTokensCollectionName,
        query: { _id: token._id },
        updateData: { enabled: req.body.enabled },
      });

      auditLog(
        req,
        req.body.enabled ? "api_token.enabled" : "api_token.disabled",
        { targetAdminId: adminId, tokenId: req.params.tokenId },
      );
      return res.status(200).json({
        success: true,
        apiToken: safeToken({ ...token, enabled: req.body.enabled }),
      });
    } catch (error) {
      return next(error);
    }
  },
);

// DELETE /me/tokens/:tokenId or DELETE /admin/accounts/:adminId/tokens/:tokenId
router.delete("/:tokenId", async (req, res, next) => {
  const adminId = targetAdminId(req);
  if (!isValidObjectId(adminId))
    return res.status(400).json({ message: "id is not valid" });
  try {
    const token = await findOwnedToken(req, adminId);
    if (!token) return res.status(404).json({ message: "couldn't find token" });

    await deleteDocument({
      userId: constants.systemDatabaseName,
      projectCode: constants.systemProjectCode,
      collectionName: constants.apiTokensCollectionName,
      query: { _id: token._id },
    });

    auditLog(req, "api_token.deleted", {
      targetAdminId: adminId,
      tokenId: req.params.tokenId,
    });
    return res.status(200).json({ success: true });
  } catch (error) {
    return next(error);
  }
});

module.exports = router;
