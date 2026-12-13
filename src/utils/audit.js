const Logger = require("./logger");

// Writes a structured audit entry to the log stream.
// Never throws — a logging failure must not block the response.
function auditLog(req, action, details = {}) {
  try {
    Logger.info("AUDIT", {
      action,
      adminId: req.sender?._id?.toString() ?? "unknown",
      adminEmail: req.sender?.email ?? "unknown",
      ip: req.ip,
      requestId: req.id,
      ...details,
      timestamp: new Date().toISOString(),
    });
  } catch (_) {
    // intentionally swallowed
  }
}

module.exports = { auditLog };
