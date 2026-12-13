const { z } = require("zod");
const { reservedCollectionNames, authCollectionName } = require("../constants");
const {
  isValidApiTokenExpiry,
  API_TOKEN_EXPIRY_MESSAGE,
} = require("./token_expiry");

// ===== Reusable field schemas =====

const email = z.string().email("Invalid email format").max(255).trim().toLowerCase();

const password = z.string().min(1, "Password is required").max(128);

const strongPassword = z
  .string()
  .min(8)
  .max(128)
  .regex(
    /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[\W_]).{8,}$/,
    "Password must be 8+ chars with upper, lower, number & symbol",
  );

const objectIdString = z.string().regex(/^[a-f0-9]{24}$/i, "Invalid ObjectId");

const projectCode = z
  .string()
  .min(1)
  .max(64)
  .regex(
    /^[a-zA-Z][a-zA-Z0-9_-]*$/,
    "Code must start with a letter and contain only alphanumeric, hyphen, underscore",
  );

const allReserved = [...reservedCollectionNames, authCollectionName];

const collectionName = z
  .string()
  .min(1, "Collection name is required")
  .max(64)
  .regex(
    /^[a-zA-Z][a-zA-Z0-9_]*$/,
    "Must start with a letter, alphanumeric and underscore only",
  )
  .refine((val) => !allReserved.includes(val), {
    message: "This is a reserved collection name",
  });

// ===== System auth schemas =====

const systemLoginSchema = z.object({
  email,
  password,
});

const systemRegisterSchema = z.object({
  name: z.string().min(1, "Name is required").max(100).trim(),
  email,
  password: strongPassword,
});

// Email/SMTP settings (used by the setup wizard and the settings API).
// Secret fields are optional; an empty value or the mask keeps the stored one.
// Provider-specific requirements are enforced in config_service.saveEmailConfig
// so callers get clear, contextual errors.
const emailSettingsSchema = z.object({
  provider: z.enum(["none", "smtp", "resend"]).optional(),
  smtp: z
    .object({
      host: z.string().max(255).optional(),
      port: z.coerce.number().int().min(1).max(65535).optional(),
      user: z.string().max(255).optional(),
      pass: z.string().max(1024).optional(),
    })
    .optional(),
  resendApiKey: z.string().max(1024).optional(),
  from: z
    .object({
      name: z.string().max(100).optional(),
      email: z.union([z.string().email(), z.literal("")]).optional(),
    })
    .optional(),
  supportEmail: z.union([z.string().email(), z.literal("")]).optional(),
});

// First-run setup wizard: creates the first admin account. Token is checked
// in the route handler (not here) so we can return a clear 403 on mismatch.
// Optional `email` lets the operator configure email during first-run setup.
const setupSchema = z
  .object({
    name: z.string().min(1, "Name is required").max(100).trim(),
    email,
    password: strongPassword,
    confirmPassword: z.string().min(1, "Password confirmation is required").max(128),
    token: z.string().min(1).max(256).optional(),
    emailConfig: emailSettingsSchema.optional(),
  })
  .refine((data) => data.password === data.confirmPassword, {
    message: "Passwords do not match",
    path: ["confirmPassword"],
  });

const systemProfileUpdateSchema = z.object({
  name: z.string().min(1).max(100).trim().optional(),
  email: email.optional(),
  phone: z.string().max(30).optional(),
  password: strongPassword.optional(),
  oldPassword: z.string().max(128).optional(),
});

// ===== System admin management schemas =====

const createSystemAdminSchema = z.object({
  name: z.string().min(1, "Name is required").max(100).trim(),
  email,
  password: strongPassword,
  phone: z.string().max(30).optional(),
});

const systemAdminUpdateSchema = z.object({
  name: z.string().min(1).max(100).trim().optional(),
  email: email.optional(),
  phone: z.string().max(30).optional(),
  // Optional: omit to leave the password untouched, exactly like the project
  // account update route.
  password: strongPassword.optional(),
  // Required only when an admin changes their OWN password through this route;
  // changing another admin's password does not need it.
  oldPassword: z.string().max(128).optional(),
  isActive: z.boolean().optional(),
  // Control field: end every existing session for this admin.
  revokeSessions: z.boolean().optional(),
  reason: z.string().max(500).optional(),
});

const systemAdminListSchema = z.object({
  page: z.coerce.number().int().min(1).optional(),
  limit: z.coerce.number().int().min(1).max(200).optional(),
});

const apiTokenExpiry = z
  .string()
  .trim()
  .min(1, "expiresIn is required")
  .max(32)
  .refine(isValidApiTokenExpiry, { message: API_TOKEN_EXPIRY_MESSAGE });

const createApiTokenSchema = z.object({
  name: z.string().min(1, "Name is required").max(100).trim(),
  expiresIn: apiTokenExpiry,
});

const updateApiTokenSchema = z.object({
  enabled: z.boolean(),
});

// ===== Project schemas =====

const createProjectSchema = z.object({
  name: z.string().min(1, "Name is required").max(100).trim(),
  code: projectCode,
  description: z.string().max(500).optional(),
  isPublic: z.boolean().optional(),
});

const createCredentialSchema = z.object({
  name: z.string().min(1, "Name is required").max(100).trim(),
  description: z.string().max(500).optional(),
});

// ===== Project auth (DB user auth) schemas =====

// Public self-registration. `roles` is deliberately absent: this endpoint is
// reachable anonymously, and roles feed the `user` object that DB/storage rules
// authorize against, so accepting them here would let a caller grant itself any
// role. Roles are assignable only via the admin-guarded account endpoints
// (adminAddAccountSchema below, and PUT /auth/accounts/:id).
const dbRegisterSchema = z.object({
  email,
  password,
  name: z.string().max(100).trim().optional(),
  avatar: z.string().max(500).optional(),
});

// Same as public registration, but lets an authenticated project admin pass
// roles. The route strips roles for every other caller, so public signup cannot
// self-assign a privileged role.
const dbRegisterWithRolesSchema = dbRegisterSchema.extend({
  roles: z.unknown().optional(),
});

const dbLoginSchema = z.object({
  email,
  password,
});

const dbTokenLoginSchema = z.object({
  token: z.string().min(1, "Token is required"),
});

const dbAnonymousLoginSchema = z
  .object({
    name: z.string().max(100).trim().optional(),
    avatar: z.string().max(500).optional(),
  })
  .passthrough();

const dbChangePasswordSchema = z.object({
  oldPassword: z.string().min(1, "Old password is required").max(128),
  newPassword: strongPassword,
});

// ===== DB route schemas =====

const queryDocumentsSchema = z.object({
  query: z.record(z.string(), z.unknown()).optional(),
  sort: z.record(z.string(), z.union([z.literal(1), z.literal(-1)])).optional(),
  select: z.record(z.string(), z.union([z.literal(0), z.literal(1)])).optional(),
  limit: z.number().int().min(1).max(500).optional(),
  page: z.number().int().min(1).optional(),
  skip: z.number().int().min(0).optional(),
  // C11: opt-in keyset pagination, additive alongside page/skip — see
  // buildCursorSeek in db.routes.js. `paginate: "cursor"` opts in on a first
  // page (no prior cursor to send yet); `cursor` carries a later page's token.
  cursor: z.string().optional(),
  paginate: z.literal("cursor").optional(),
});

// POST /:col/add. FlexDocs is a schemaless document store, so a document's
// SHAPE is deliberately wide open: any field name, any JSON value, nested
// however the caller likes. In particular `_id: { $oid: "..." }` must keep
// working — the `$oid`/`$date` coercion markers (formatQueryObj in
// db_service.js) are how a caller picks its own document id, which the blog
// upload and analytics seed scripts rely on.
//
// So this pins down only what a document can never be: a non-object body (an
// array, a string, null) and an empty one — an insert with no fields stores
// nothing but a createdAt stamp and is always a client bug.
//
// Operator and reserved keys are NOT checked here on purpose: sanitizeWriteData
// strips them on the way to Mongo and is the single place that logic lives.
const addDocumentSchema = z
  .record(z.string(), z.unknown())
  .refine((doc) => Object.keys(doc).length > 0, "Document cannot be empty");

const listCollectionsSchema = z.object({
  where: z.record(z.string(), z.unknown()).optional(),
  page: z.number().int().min(1).optional(),
  limit: z.number().int().min(1).max(500).optional(),
});

const createCollectionSchema = z.object({
  name: collectionName,
});

const renameCollectionSchema = z.object({
  newName: collectionName,
});

// C15: admin-operated index creation, additive alongside auto-indexing.
const createIndexSchema = z.object({
  keys: z
    .record(z.string(), z.union([z.literal(1), z.literal(-1)]))
    .refine((k) => Object.keys(k).length > 0, "keys must have at least one field"),
  options: z
    .object({
      unique: z.boolean().optional(),
      sparse: z.boolean().optional(),
      name: z.string().optional(),
    })
    .optional(),
});

const updateManySchema = z.object({
  filter: z.record(z.string(), z.unknown()),
  newData: z.record(z.string(), z.unknown()),
});

const deleteManySchema = z.object({
  filter: z.record(z.string(), z.unknown()).optional(),
});

// ===== Storage schemas =====

const createBucketSchema = z.object({
  name: z.string().min(1, "Bucket name is required").max(100).trim(),
  description: z.string().max(500).optional(),
  parentId: z.string().optional().nullable(),
});

const updateBucketSchema = z.object({
  name: z.string().min(1).max(100).trim().optional(),
  description: z.string().max(500).optional(),
});

const searchStorageSchema = z.object({
  bucketId: z.string().optional().nullable(),
  searchTerm: z.string().min(1, "Search term is required").max(200),
  page: z.number().int().min(1).optional(),
  ipp: z.number().int().min(1).max(100).optional(),
});

const updateFileSchema = z.object({
  name: z.string().min(1).max(255).trim().optional(),
  isPublic: z.boolean().optional(),
});

// ===== Admin account schemas =====

const adminListAccountsSchema = z.object({
  query: z.record(z.string(), z.unknown()).optional(),
  sort: z.record(z.string(), z.union([z.literal(1), z.literal(-1)])).optional(),
  select: z.record(z.string(), z.union([z.literal(0), z.literal(1)])).optional(),
  limit: z.number().int().min(1).max(500).optional(),
  page: z.number().int().min(1).optional(),
});

const roleName = z
  .string()
  .trim()
  .min(1, "Role name is required")
  .max(50);

const adminAddAccountSchema = z.object({
  name: z.string().min(1, "Name is required").max(100).trim(),
  email,
  password,
  roles: z.array(roleName).max(20).optional(),
  avatar: z.string().max(500).optional(),
});

module.exports = {
  // field-level
  collectionName,
  objectIdString,
  projectCode,
  email,
  strongPassword,
  // system
  systemLoginSchema,
  systemRegisterSchema,
  systemProfileUpdateSchema,
  createSystemAdminSchema,
  systemAdminUpdateSchema,
  systemAdminListSchema,
  createApiTokenSchema,
  updateApiTokenSchema,
  setupSchema,
  emailSettingsSchema,
  // projects
  createProjectSchema,
  createCredentialSchema,
  // project auth
  dbRegisterSchema,
  dbRegisterWithRolesSchema,
  dbLoginSchema,
  dbTokenLoginSchema,
  dbAnonymousLoginSchema,
  dbChangePasswordSchema,
  // db
  queryDocumentsSchema,
  addDocumentSchema,
  listCollectionsSchema,
  createCollectionSchema,
  renameCollectionSchema,
  createIndexSchema,
  updateManySchema,
  deleteManySchema,
  // storage
  createBucketSchema,
  updateBucketSchema,
  searchStorageSchema,
  updateFileSchema,
  // admin
  adminListAccountsSchema,
  adminAddAccountSchema,
};
