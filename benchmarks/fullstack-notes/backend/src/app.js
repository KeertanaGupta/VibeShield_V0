const crypto = require("node:crypto");
const express = require("express");

const users = [
  { id: 1, username: "alice", password: "alice-test-pass" },
  { id: 2, username: "bob", password: "bob-test-pass" },
];
const notes = [
  { id: 1, ownerId: 1, title: "Shopping", body: "milk, eggs" },
  { id: 2, ownerId: 2, title: "Bob's diary", body: "Private: interview at Initech on Friday" },
];
const sessions = new Map();

const app = express();
app.use(express.json());

function requireAuth(req, res, next) {
  const token = (req.get("authorization") || "").replace(/^Bearer /, "");
  const userId = sessions.get(token);
  if (!userId) return res.status(401).json({ error: "authentication required" });
  req.user = users.find((u) => u.id === userId);
  next();
}

app.get("/api/health", (req, res) => res.json({ status: "ok" }));

app.post("/api/login", (req, res) => {
  const { username, password } = req.body || {};
  const user = users.find((u) => u.username === username && u.password === password);
  if (!user) return res.status(401).json({ error: "invalid credentials" });
  const token = crypto.randomBytes(24).toString("hex");
  sessions.set(token, user.id);
  res.json({ token });
});

app.get("/api/notes", requireAuth, (req, res) => {
  res.json(notes.filter((n) => n.ownerId === req.user.id));
});

// VULN-1 (broken access control / IDOR): any logged-in user can read any note.
app.get("/api/notes/:id", requireAuth, (req, res) => {
  const note = notes.find((n) => n.id === Number(req.params.id));
  if (!note) return res.status(404).json({ error: "note not found" });
  res.json(note);
});

module.exports = app;
