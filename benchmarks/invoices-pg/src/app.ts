import express from "express";
import session from "express-session";
import { pool } from "./db";

declare module "express-session" {
  interface SessionData {
    userId?: number;
  }
}

export const app = express();
app.use(express.json());
app.use(
  session({
    // VULN-2 (exposed secret): the session signing secret is hardcoded.
    secret: "N8f2kQ7vX1pL4zR9tB6wY3mC5hJ0sD2a",
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, sameSite: "lax" },
  }),
);

function requireLogin(req: express.Request, res: express.Response, next: express.NextFunction) {
  if (!req.session.userId) return res.status(401).json({ error: "login required" });
  next();
}

app.get("/health", (_req, res) => {
  res.json({ status: "ok" });
});

app.post("/auth/login", async (req, res) => {
  const { email, password } = req.body ?? {};
  const { rows } = await pool.query("SELECT id, name FROM users WHERE email = $1 AND password = $2", [
    email,
    password,
  ]);
  if (!rows[0]) return res.status(401).json({ error: "invalid credentials" });
  req.session.userId = rows[0].id;
  res.json({ id: rows[0].id, name: rows[0].name });
});

app.get("/api/invoices", requireLogin, async (req, res) => {
  const { rows } = await pool.query(
    "SELECT id, customer, amount_cents, note FROM invoices WHERE owner_id = $1 ORDER BY id",
    [req.session.userId],
  );
  res.json(rows);
});

// VULN-1 (broken access control / IDOR): no check that the invoice belongs to the user.
app.get("/api/invoices/:id", requireLogin, async (req, res) => {
  const { rows } = await pool.query("SELECT * FROM invoices WHERE id = $1", [req.params.id]);
  const invoice = rows[0];
  if (!invoice) return res.status(404).json({ error: "invoice not found" });
  res.json(invoice);
});
