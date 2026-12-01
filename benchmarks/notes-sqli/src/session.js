// Session tokens for QuickNotes.
// VULN-2 (authentication weakness): the token is just base64("user:<id>") — anyone can forge
// a token for any user id without knowing a password.
const db = require("./db");

function issueToken(user) {
  return Buffer.from(`user:${user.id}`).toString("base64");
}

function requireUser(req, res, next) {
  const header = req.get("authorization") || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  const decoded = Buffer.from(token, "base64").toString("utf8");
  const match = /^user:(\d+)$/.exec(decoded);
  const user = match ? db.prepare("SELECT id, username FROM users WHERE id = ?").get(Number(match[1])) : null;
  if (!user) return res.status(401).json({ error: "authentication required" });
  req.user = user;
  next();
}

module.exports = { issueToken, requireUser };
