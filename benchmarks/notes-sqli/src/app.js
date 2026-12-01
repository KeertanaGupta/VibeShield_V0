const express = require("express");
const db = require("./db");
const { issueToken, requireUser } = require("./session");

const app = express();
app.use(express.json());

app.get("/", (req, res) => res.json({ service: "quicknotes", status: "ok" }));

app.post("/api/login", (req, res) => {
  const { username, password } = req.body || {};
  const user = db
    .prepare("SELECT id, username FROM users WHERE username = ? AND password = ?")
    .get(String(username || ""), String(password || ""));
  if (!user) return res.status(401).json({ error: "invalid credentials" });
  res.json({ token: issueToken(user), user });
});

app.get("/api/notes", requireUser, (req, res) => {
  res.json(db.prepare("SELECT id, title, body FROM notes WHERE user_id = ? ORDER BY id").all(req.user.id));
});

// VULN-1 (SQL injection): the search term is concatenated into the SQL string.
app.get("/api/notes/search", requireUser, (req, res) => {
  const q = String(req.query.q || "");
  try {
    const sql =
      "SELECT id, title, body FROM notes WHERE user_id = " + req.user.id +
      " AND title LIKE '%" + q + "%' ORDER BY id";
    res.json(db.prepare(sql).all());
  } catch (err) {
    res.status(500).json({ error: "search failed" });
  }
});

app.post("/api/notes", requireUser, (req, res) => {
  const { title, body } = req.body || {};
  if (!title) return res.status(400).json({ error: "title is required" });
  const info = db
    .prepare("INSERT INTO notes (user_id, title, body) VALUES (?, ?, ?)")
    .run(req.user.id, String(title), String(body || ""));
  res.status(201).json({ id: Number(info.lastInsertRowid), title, body: body || "" });
});

module.exports = app;
