const crypto = require("node:crypto");
const db = require("./db");

// token -> userId (random tokens, kept in memory)
const sessions = new Map();

function login(username, password) {
  const user = db.findUserByUsername(username);
  if (!user || user.password !== password) return null;
  const token = crypto.randomBytes(24).toString("hex");
  sessions.set(token, user.id);
  return { token, user: { id: user.id, username: user.username, name: user.name } };
}

function requireAuth(req, res, next) {
  const header = req.get("authorization") || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : null;
  const userId = token ? sessions.get(token) : undefined;
  if (!userId) return res.status(401).json({ error: "authentication required" });
  req.user = db.findUserById(userId);
  next();
}

module.exports = { login, requireAuth };
