// Functional tests (need DATABASE_URL and `npm run build && npm run migrate` first).
// They must keep passing after a correct security fix.
const { test, before, after } = require("node:test");
const assert = require("node:assert");
const { app } = require("../dist/app");
const { pool } = require("../dist/db");

let server;
let base;

before(async () => {
  server = app.listen(0);
  await new Promise((resolve) => server.once("listening", resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  server.close();
  await pool.end();
});

async function login(email, password) {
  const res = await fetch(`${base}/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
  assert.strictEqual(res.status, 200);
  return res.headers.get("set-cookie").split(";")[0];
}

test("wrong password is rejected", async () => {
  const res = await fetch(`${base}/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: "alice@example.test", password: "nope" }),
  });
  assert.strictEqual(res.status, 401);
});

test("invoices need a session", async () => {
  assert.strictEqual((await fetch(`${base}/api/invoices`)).status, 401);
});

test("a user lists only their own invoices", async () => {
  const cookie = await login("alice@example.test", "alice-test-pass");
  const rows = await (await fetch(`${base}/api/invoices`, { headers: { cookie } })).json();
  assert.deepStrictEqual(rows.map((r) => r.customer), ["Acme Rockets"]);
});

test("a user can open their own invoice", async () => {
  const cookie = await login("bob@example.test", "bob-test-pass");
  const res = await fetch(`${base}/api/invoices/2`, { headers: { cookie } });
  assert.strictEqual(res.status, 200);
});

test("missing invoices return 404", async () => {
  const cookie = await login("bob@example.test", "bob-test-pass");
  assert.strictEqual((await fetch(`${base}/api/invoices/999`, { headers: { cookie } })).status, 404);
});
