const express = require("express");
const {
  loginWithEmailAndPassword,
  registerWithEmailAndPassword,
  loginWithToken,
  anonymousLogin,
  changePassword,
  sendVerifyEmail,
  sendResetPasswordEmail,
} = require("../core/auth_service");
const { authCollectionName, defaultAuthRules } = require("../constants");
const {
  getManyDocuments,
  countDocuments,
  updateDocument,
  getDocument,
  deleteDocument,
} = require("../core/db_service");

const { sendAuthSocketEvent } = require("../sockets/auth.sockets.js");
const { hashPassword, getToken } = require("../utils/encryptions.js");
const {
  isStrongPassword,
  isValidEmail,
  isValidObjectId,
} = require("../utils/validators.js");
const { checkDbUserApiAuth } = require("../middleware/user_auth.middleware.js");
const { getPublicBaseUrl } = require("../utils/helper.js");
const { authLimiter, anonLoginLimiter } = require("../middleware/rate_limit.middleware.js");
const { zodValidate } = require("../middleware/zod_validate.middleware.js");
const { stripProtectedAuthFields } = require("../utils/auth_field_guard.js");
const { authTokenExpiryFor } = require("../utils/token_expiry.js");
const { AppError } = require("../utils/app_error.js");
const {
  dbRegisterWithRolesSchema,
  dbLoginSchema,
  dbTokenLoginSchema,
  dbAnonymousLoginSchema,
  dbChangePasswordSchema,
  adminListAccountsSchema,
  adminAddAccountSchema,
} = require("../utils/schemas.js");

const router = express.Router();

function getAuthRule(project, ruleName) {
  const rules = project.authRules || defaultAuthRules;
  return rules[ruleName] !== undefined ? rules[ruleName] : defaultAuthRules[ruleName];
}

router.post(
  "/register-with-email",
  authLimiter,
  checkDbUserApiAuth,
  zodValidate(dbRegisterWithRolesSchema),
  async (req, res) => {
    // A project account with the admin role may create users even when public
    // registration is disabled. Anonymous callers remain blocked.
    const callerIsProjectAdmin =
      Array.isArray(req.sender?.roles) && req.sender.roles.includes("admin");
    if (
      !getAuthRule(req.project, "allowEmailRegistration") &&
      !callerIsProjectAdmin
    )
      return res.status(403).json({ message: "Email registration is currently disabled." });
    const { email, password, name, avatar } = req.body;
    // Only an authenticated project admin may assign roles here. Public
    // registration ignores a submitted roles array of any shape.
    let roles = [];
    if (callerIsProjectAdmin && req.body.roles !== undefined) {
      if (!Array.isArray(req.body.roles))
        return res.status(400).json({ message: "roles must be an array" });
      roles = Array.from(
        new Set(
          req.body.roles
            .map((role) => String(role).trim())
            .filter(Boolean),
        ),
      );
      if (roles.length > 20)
        return res.status(400).json({ message: "At most 20 roles are allowed" });
      if (roles.some((role) => role.length > 50))
        return res.status(400).json({
          message: "Each role must be 50 characters or fewer",
        });
    }
    if (getAuthRule(req.project, "requireStrongPassword") && !isStrongPassword(password))
      return res.status(400).json({
        message: "Password must be 8+ chars with upper, lower, number & symbol.",
      });
    try {
      // Fields are passed explicitly rather than spreading req.body, so that
      // widening the registration schema can never leak a privileged field
      // (e.g. roles) into an anonymously created account.
      const user = await registerWithEmailAndPassword({
        userId: req.project.userId,
        projectCode: req.project.code,
        email,
        password,
        name,
        avatar,
        roles,
        expiresIn: authTokenExpiryFor(req.project),
      });
    sendAuthSocketEvent({
      projectCode: req.project.code,
      action: "add",
      data: [user],
    });
    // auto-send verification email when requireEmailVerification is enabled
    if (getAuthRule(req.project, "requireEmailVerification") && email) {
      sendVerifyEmail({
        project: req.project,
        email,
        baseUrl: `${getPublicBaseUrl(req)}/verify?token=`,
      }).catch(() => {});
    }
    return res.status(200).json(user);
  } catch (error) {
    return res.status(400).json({ message: error.message });
  }
});

router.post("/login-with-email", authLimiter, zodValidate(dbLoginSchema), async (req, res) => {
  const { email, password } = req.body;
  try {
    const user = await loginWithEmailAndPassword({
      userId: req.project.userId,
      projectCode: req.project.code,
      email,
      password,
      expiresIn: authTokenExpiryFor(req.project),
    });
    if (getAuthRule(req.project, "requireEmailVerification") && !user.emailVerified)
      return res.status(403).json({
        message: "Please verify your email address before logging in.",
      });
    return res.status(200).json(user);
  } catch (error) {
    return res.status(400).json({ message: error.message });
  }
});

router.post("/login-with-token", authLimiter, zodValidate(dbTokenLoginSchema), async (req, res) => {
  try {
    const user = await loginWithToken(
      req.project.userId,
      req.project.code,
      req.body.token,
    );
    return res.status(200).json(user);
  } catch (error) {
    return res.status(400).json({ message: error.message });
  }
});

router.post("/anonymous-login", anonLoginLimiter, zodValidate(dbAnonymousLoginSchema), async (req, res) => {
  if (!getAuthRule(req.project, "allowAnonymousLogin"))
    return res.status(403).json({ message: "Anonymous login is currently disabled." });
  try {
    const user = await anonymousLogin(
      req.project.userId,
      req.project.code,
      req.body,
      { expiresIn: authTokenExpiryFor(req.project) },
    );
    sendAuthSocketEvent({
      projectCode: req.project.code,
      action: "add",
      data: [user],
    });
    return res.status(200).json(user);
  } catch (error) {
    return res.status(400).json({ message: error.message });
  }
});

router.post("/register-with-phone", async (req, res) => {
  return res.status(200).json({ message: "Not implemented yet!" });
});

// change password
router.post("/change-password", authLimiter, checkDbUserApiAuth, zodValidate(dbChangePasswordSchema), async (req, res) => {
  try {
    if (!req.sender) throw new Error("No token was provided");

    const { oldPassword, newPassword } = req.body;
    const result = await changePassword({
      projectCode: req.project.code,
      userId: req.project.userId,
      accountId: req.sender._id,
      oldPassword,
      newPassword,
    });

    res.status(200).json({ success: result.modifiedCount > 0 });
  } catch (error) {
    return res.status(400).json({ message: error.message });
  }
});

router.get("/send-email-verification", authLimiter, checkDbUserApiAuth, async (req, res) => {
  if (!getAuthRule(req.project, "allowEmailVerification"))
    return res.status(403).json({ message: "Email verification is currently disabled." });
  try {
    if (!req.sender) throw new Error("No authentication token provided");

    const account = await getDocument({
      userId: req.project.userId,
      projectCode: req.project.code,
      collectionName: authCollectionName,
      query: { _id: req.sender._id.toString() },
      select: { email: 1 },
    });

    if (!account) throw new Error("Account couldn't be found!");

    if (!isValidEmail(account.email)) throw new Error("Email is invalid");

    const success = await sendVerifyEmail({
      project: req.project,
      email: account.email,
      baseUrl: `${getPublicBaseUrl(req)}/verify?token=`,
    });
    if (!success)
      throw new Error(
        "A problem has happened while sending the verification email!",
      );
    return res
      .status(200)
      .json({ message: "A verification link was sent to your email!" });
  } catch (error) {
    res.status(400).json({ message: error.message });
  }
});

router.post("/send-reset-password-email", authLimiter, async (req, res) => {
  if (!getAuthRule(req.project, "allowPasswordReset"))
    return res.status(403).json({ message: "Password reset is currently disabled." });
  try {
    if (!req.body.email) throw new Error("Email is required");
    if (!isValidEmail(req.body.email)) throw new Error("Email is invalid");

    await sendResetPasswordEmail({
      project: req.project,
      email: req.body.email,
      baseUrl: `${getPublicBaseUrl(req)}/reset-password?token=`,
    });

    return res.status(200).json({
      message:
        "If your email is registered, a reset password email was sent to it!",
    });
  } catch (error) {
    res.status(400).json({ message: error.message });
  }
});

// current user — the SDK's getCurrentUser() and API clients use this to check
// whether a session token is still valid, so it must answer for any signed-in
// user (not just admins) and must sit above the adminAuth gate.
router.get("/current-user", authLimiter, checkDbUserApiAuth, async (req, res) => {
  if (!req.sender)
    return res.status(401).json({ message: "Invalid or expired token" });
  const account = { ...req.sender, uid: req.sender._id.toString() };
  return res.status(200).json(account);
});

// Revoke every session for the signed-in user by bumping tokenVersion. There
// is no denylist/session store backing FlexDocs JWTs (30-day expiry, pure
// sign/verify — see utils/encryptions.js), so this coarse counter is the only
// revocation mechanism: user_auth.middleware.js / socket_auth.middleware.js /
// db.sockets.js all reject a token whose `tokenVersion` claim no longer
// matches the stored value. Deliberately invalidates the very token used to
// call this endpoint too — "log out everywhere" has no carve-out for the
// caller's own session, that's the expected behaviour, not a bug.
router.post("/revoke-tokens", authLimiter, checkDbUserApiAuth, async (req, res) => {
  try {
    if (!req.sender) throw new Error("No token was provided");
    const nextVersion = (req.sender.tokenVersion || 0) + 1;
    const result = await updateDocument({
      userId: req.project.userId,
      projectCode: req.project.code,
      collectionName: authCollectionName,
      query: { _id: req.sender._id },
      updateData: { tokenVersion: nextVersion },
    });
    return res.status(200).json({ success: result.modifiedCount > 0 });
  } catch (error) {
    return res.status(400).json({ message: error.message });
  }
});

// Issue a fresh 30-day token for the caller. checkDbUserApiAuth only ever
// sets req.sender for a token that already passed full verification —
// signature, project binding, AND the tokenVersion check above — so
// req.sender being present is sufficient proof the presented token is
// currently valid; nothing further to re-check here.
router.post("/refresh-token", authLimiter, checkDbUserApiAuth, async (req, res) => {
  if (!req.sender)
    return res.status(401).json({ message: "Invalid or expired token" });
  const token = getToken(
    {
      userId: req.sender._id,
      project: req.project.code,
      tokenVersion: req.sender.tokenVersion || 0,
    },
    { expiresIn: authTokenExpiryFor(req.project) },
  );
  return res.status(200).json({ token });
});

// admin
const adminAuth = (req, res, next) => {
  // System admins keep their existing access. A normal project account with
  // the `admin` role may also manage that project's users — this is the
  // requested exception, regardless of auth/db rules and regardless of
  // allowEmailRegistration (the add route never consulted that rule).
  if (req.byAdmin) return next();
  const roles = req.sender && req.sender.roles;
  if (Array.isArray(roles) && roles.includes("admin")) return next();
  return res.status(403).json({ message: "Sorry admins only!" });
};
// Populate req.sender for project-user tokens before the admin check. System
// admin requests are already identified by req.byAdmin above.
router.use(checkDbUserApiAuth, adminAuth);

// Never hand credential material to the dashboard or to realtime listeners.
// The admin account routes are privileged, but they used to return whole user
// documents (password hash, reset token, lockout state) and broadcast them over
// the accounts socket. Exclude them on every read and every socket payload.
const SECRET_ACCOUNT_FIELDS = [
  "password",
  "resetPasswordToken",
  "failedLoginAttempts",
  "lockedUntil",
  "tokenVersion",
];

function safeAccountSelect(select) {
  const requested = select && typeof select === "object" ? { ...select } : {};
  for (const field of SECRET_ACCOUNT_FIELDS) delete requested[field];
  // Inclusion projection: omitted fields are already excluded.
  if (Object.values(requested).some((value) => value === 1)) return requested;
  // Exclusion projection (or no projection): explicitly exclude secrets.
  const safe = { ...requested };
  for (const field of SECRET_ACCOUNT_FIELDS) safe[field] = 0;
  return safe;
}

function withoutAccountSecrets(account) {
  if (!account) return account;
  const safe = { ...account };
  for (const field of SECRET_ACCOUNT_FIELDS) delete safe[field];
  return safe;
}

// The account routes below hand unexpected failures to the central error
// handler rather than echoing error.message at 500: these queries run against
// the auth collection, so a Mongo error string can name accounts, indexes and
// connection details. The 4xx paths above keep returning their own messages —
// those are deliberate answers to the caller ("Old password is incorrect!"),
// not internal detail, and the handler leaves non-500 messages intact.
router.post("/accounts", zodValidate(adminListAccountsSchema), async (req, res, next) => {
  let { query, sort, select, limit, page } = req.body;
  if (!page) page = 1;
  if (!limit) limit = 100;
  if (!sort) sort = { createdAt: -1 };
  const skip = (page - 1) * limit;
  try {
    const accounts = await getManyDocuments({
      userId: req.project.userId,
      projectCode: req.project.code,
      collectionName: authCollectionName,
      query,
      sort,
      select: safeAccountSelect(select),
      limit,
      skip,
    });
    for (let i = 0; i < accounts.length; i++) {
      const account = accounts[i];
      // `select` may legitimately omit `_id`; do not crash the list for it.
      if (account._id != null) account.uid = account._id.toString();
    }
    const totalCount = await countDocuments({
      userId: req.project.userId,
      projectCode: req.project.code,
      collectionName: authCollectionName,
      query,
    });
    return res.status(201).json({
      accounts,
      totalCount,
      page,
      ipp: limit,
    });
  } catch (error) {
    return next(error);
  }
});

router.post("/accounts/add", zodValidate(adminAddAccountSchema), async (req, res, next) => {
  try {
    const user = await registerWithEmailAndPassword({
      userId: req.project.userId,
      projectCode: req.project.code,
      ...req.body,
    });
    const account = await getDocument({
      userId: req.project.userId,
      projectCode: req.project.code,
      collectionName: authCollectionName,
      query: { _id: user.uid },
    });
    if (!account)
      throw new AppError("Account couldn't be found after creation", 404);
    sendAuthSocketEvent({
      projectCode: req.project.code,
      action: "add",
      data: [{ ...withoutAccountSecrets(account), uid: account._id.toString() }],
    });
    return res.status(200).json(user);
  } catch (error) {
    return next(error);
  }
});

router.post("/accounts/send-verification-email", async (req, res, next) => {
  if (!isValidObjectId(req.body.userId))
    return res.status(400).json({ message: "userId is not valid" });
  try {
    let { userId: accountId } = req.body;
    const account = await getDocument({
      userId: req.project.userId,
      projectCode: req.project.code,
      collectionName: authCollectionName,
      query: { _id: accountId },
      select: { email: 1 },
    });

    // AppError, not a bare Error: these three are answers to the caller, and
    // the central handler only preserves the message on non-500 statuses. They
    // also used to be reported as 500s, which they never were.
    if (!account) throw new AppError("Account couldn't be found!", 404);
    if (!isValidEmail(account.email)) throw new AppError("Email is invalid", 400);

    const success = await sendVerifyEmail({
      project: req.project,
      email: account.email,
      baseUrl: `${getPublicBaseUrl(req)}/verify?token=`,
    });
    if (!success)
      throw new AppError(
        "A problem has happened while sending the verification email!",
        400,
      );
    return res
      .status(200)
      .json({ message: "A verification link was sent to your email!" });
  } catch (error) {
    return next(error);
  }
});

router.put("/accounts/:id", async (req, res, next) => {
  if (!isValidObjectId(req.params.id))
    return res.status(400).json({ message: "id is not valid" });
  try {
    const existing = await getDocument({
      userId: req.project.userId,
      projectCode: req.project.code,
      collectionName: authCollectionName,
      query: { _id: req.params.id },
    });
    if (!existing)
      return res.status(404).json({ message: "Account couldn't be found!" });

    if (req.body.roles !== undefined) {
      if (!Array.isArray(req.body.roles))
        return res.status(400).json({ message: "roles must be an array" });
      const roles = Array.from(
        new Set(
          req.body.roles
            .map((role) => String(role).trim())
            .filter(Boolean),
        ),
      );
      if (roles.length > 20)
        return res.status(400).json({ message: "At most 20 roles are allowed" });
      if (roles.some((role) => role.length > 50))
        return res.status(400).json({
          message: "Each role must be 50 characters or fewer",
        });
      req.body.roles = roles;
    }

    const body = { ...req.body };
    // Control fields and immutable identifiers are never written.
    delete body._id;
    delete body.revokeSessions;
    delete body.reason;

    // An empty password field must not blank an existing password. Only a
    // non-empty string is a real password change.
    const passwordChanged =
      typeof req.body.password === "string" && req.body.password.length > 0;
    if (passwordChanged) body.password = await hashPassword(req.body.password);
    else delete body.password;

    // Missing isActive means active, matching the middleware default.
    const hasIsActive = Object.prototype.hasOwnProperty.call(req.body, "isActive");
    if (hasIsActive && typeof req.body.isActive !== "boolean")
      return res.status(400).json({ message: "isActive must be a boolean" });
    // Ending the account's existing sessions is an explicit choice. Password
    // changes and deactivation no longer revoke automatically; the caller sends
    // revokeSessions:true when they want the old tokens invalidated.
    const revokeRequested = req.body.revokeSessions === true;

    const updateData = stripProtectedAuthFields(authCollectionName, body);
    if (revokeRequested) {
      updateData.tokenVersion = (existing.tokenVersion || 0) + 1;
    }

    // A request carrying only control fields (or an empty body) has nothing to
    // persist. Return the existing success shape instead of sending Mongo an
    // empty $set, which would fail the request.
    if (Object.keys(updateData).length === 0) {
      return res.status(200).json({ success: 1 });
    }

    const result = await updateDocument({
      userId: req.project.userId,
      projectCode: req.project.code,
      collectionName: authCollectionName,
      query: { _id: req.params.id },
      type: "update",
      updateData,
    });
    const account = await getDocument({
      userId: req.project.userId,
      projectCode: req.project.code,
      collectionName: authCollectionName,
      query: { _id: req.params.id },
    });
    if (!account) throw new AppError("Account couldn't be found!", 404);
    sendAuthSocketEvent({
      projectCode: req.project.code,
      action: "update",
      data: [
        { ...withoutAccountSecrets(account), uid: account._id.toString() },
      ],
    });
    return res.status(200).json({ success: result.matchedCount });
  } catch (error) {
    return next(error);
  }
});

router.delete("/accounts/:id", async (req, res, next) => {
  if (!isValidObjectId(req.params.id))
    return res.status(400).json({ message: "id is not valid" });
  try {
    const query = { _id: req.params.id };
    const result = await deleteDocument({
      userId: req.project.userId,
      projectCode: req.project.code,
      collectionName: authCollectionName,
      query: query,
    });
    sendAuthSocketEvent({
      projectCode: req.project.code,
      action: "delete",
      data: [query],
    });
    return res.status(200).json({ success: result.deletedCount });
  } catch (error) {
    return next(error);
  }
});

module.exports = router;
