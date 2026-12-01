const crypto = require("node:crypto");
const express = require("express");
const data = require("./data");
const mail = require("../config/mail.json"); // VULN-2: committed SMTP password

const app = express();
app.use(express.json());

const sessions = new Map();

function requireLogin(req, res, next) {
  const header = req.get("authorization") || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  const user = data.byId(sessions.get(token));
  if (!user) return res.status(401).json({ error: "authentication required" });
  req.user = user;
  next();
}

function requireAdmin(req, res, next) {
  if (req.user.role !== "admin") return res.status(403).json({ error: "admin only" });
  next();
}

app.get("/", (req, res) => res.json({ service: "admin-portal", status: "ok", mailer: mail.smtpHost }));

app.post("/api/login", (req, res) => {
  const { username, password } = req.body || {};
  const user = data.byUsername(username);
  if (!user || user.password !== password) return res.status(401).json({ error: "invalid credentials" });
  const token = crypto.randomBytes(24).toString("hex");
  sessions.set(token, user.id);
  res.json({ token, user: { id: user.id, username: user.username, role: user.role } });
});

app.get("/api/profile", requireLogin, (req, res) => {
  const { id, username, role, email } = req.user;
  res.json({ id, username, role, email });
});

// VULN-1 (broken access control, missing function-level authorization):
// any logged-in user can list every account, including emails and roles.
app.get("/api/admin/users", requireLogin, (req, res) => {
  res.json(data.users.map(({ id, username, role, email }) => ({ id, username, role, email })));
});

// This admin route is protected correctly (used as a control in the benchmark).
app.post("/api/admin/users/:id/role", requireLogin, requireAdmin, (req, res) => {
  const user = data.byId(Number(req.params.id));
  if (!user) return res.status(404).json({ error: "user not found" });
  if (!["user", "admin"].includes(req.body?.role)) return res.status(400).json({ error: "bad role" });
  user.role = req.body.role;
  res.json({ id: user.id, role: user.role });
});

module.exports = app;
