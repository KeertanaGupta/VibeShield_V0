const express = require("express");
const _ = require("lodash");
const db = require("./db");
const { login, requireAuth } = require("./auth");

const app = express();
app.use(express.json());

app.get("/", (req, res) => res.json({ service: "shoplite-orders", status: "ok" }));

app.post("/api/login", (req, res) => {
  const { username, password } = req.body || {};
  const session = login(username, password);
  if (!session) return res.status(401).json({ error: "invalid credentials" });
  res.json(session);
});

app.get("/api/me", requireAuth, (req, res) => {
  res.json({ id: req.user.id, username: req.user.username, name: req.user.name });
});

app.get("/api/orders", requireAuth, (req, res) => {
  res.json(db.ordersForUser(req.user.id));
});

// VULN-1 (broken access control / IDOR): any logged-in user can read any order.
app.get("/api/orders/:id", requireAuth, (req, res) => {
  const order = db.findOrder(Number(req.params.id));
  if (!order) return res.status(404).json({ error: "order not found" });
  res.json(order);
});

app.post("/api/orders", requireAuth, (req, res) => {
  // VULN-3 (vulnerable dependency): lodash 4.17.15 merge is prototype-pollution prone.
  const input = _.merge({ item: "", total: 0, address: "" }, req.body);
  if (!input.item || typeof input.total !== "number") {
    return res.status(400).json({ error: "item and numeric total are required" });
  }
  res.status(201).json(db.createOrder(req.user.id, input.item, input.total, input.address));
});

module.exports = app;
