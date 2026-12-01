// Semgrep rule tests (`semgrep --test`): "ruleid" lines must match, "ok" lines must not.
const express = require("express");
const app = express();

// ruleid: vibeshield.express.idor-missing-ownership-check
app.get("/api/invoices/:id", requireAuth, (req, res) => {
  res.json(db.findInvoice(req.params.id));
});

// ok: vibeshield.express.idor-missing-ownership-check
app.get("/api/invoices/:id", requireAuth, (req, res) => {
  const invoice = db.findInvoice(req.params.id);
  if (invoice.userId !== req.user.id) return res.status(403).end();
  res.json(invoice);
});

// ruleid: vibeshield.express.admin-route-without-role-check
app.delete("/api/admin/users/:uid", requireLogin, (req, res) => res.end());

// ok: vibeshield.express.admin-route-without-role-check
app.delete("/api/admin/users/:uid", requireLogin, requireAdmin, (req, res) => res.end());

app.get("/search", (req, res) => {
  // ruleid: vibeshield.sql.string-built-query
  db.query("SELECT * FROM t WHERE name = '" + req.query.name + "'");
  // ok: vibeshield.sql.string-built-query
  db.prepare("SELECT * FROM t WHERE name = ?").all(req.query.name);
});

app.get("/me", (req, res) => {
  const raw = req.get("authorization");
  // ruleid: vibeshield.auth.unsigned-base64-token
  const decoded = Buffer.from(raw, "base64").toString();
  res.json(decoded);
});

app.get("/ping", (req, res) => {
  const cp = require("child_process");
  // ruleid: vibeshield.node.command-injection
  cp.exec("ping -c 1 " + req.query.host);
});

app.get("/hello", (req, res) => {
  // ruleid: vibeshield.express.reflected-xss
  res.send("<h1>Hello " + req.query.name + "</h1>");
});

// ruleid: vibeshield.auth.insecure-random-token
const resetToken = Math.random().toString(36).slice(2);

const jwt = require("jsonwebtoken");
// ruleid: vibeshield.auth.jwt-decode-without-verify
const claims = jwt.decode(token);

// ruleid: vibeshield.auth.jwt-none-algorithm
jwt.verify(token, key, { algorithms: ["HS256", "none"] });

// ruleid: vibeshield.express.cors-wildcard-with-credentials
app.use(cors({ origin: "*", credentials: true }));
