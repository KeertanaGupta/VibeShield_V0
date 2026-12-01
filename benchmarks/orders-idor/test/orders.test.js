// Functional tests (they must keep passing after a security fix).
const { test, before, after } = require("node:test");
const assert = require("node:assert");
const app = require("../src/app");

let server;
let base;

before(async () => {
  server = app.listen(0);
  await new Promise((resolve) => server.once("listening", resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});

after(() => server.close());

async function loginAs(username, password) {
  const res = await fetch(`${base}/api/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username, password }),
  });
  assert.strictEqual(res.status, 200);
  return (await res.json()).token;
}

const auth = (token) => ({ authorization: `Bearer ${token}` });

test("login rejects a wrong password", async () => {
  const res = await fetch(`${base}/api/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username: "alice", password: "nope" }),
  });
  assert.strictEqual(res.status, 401);
});

test("orders list needs a session", async () => {
  assert.strictEqual((await fetch(`${base}/api/orders`)).status, 401);
});

test("a user lists only their own orders", async () => {
  const token = await loginAs("alice", "alice-test-pass");
  const orders = await (await fetch(`${base}/api/orders`, { headers: auth(token) })).json();
  assert.deepStrictEqual(orders.map((o) => o.id), [101, 102]);
});

test("a user can read their own order", async () => {
  const token = await loginAs("bob", "bob-test-pass");
  const res = await fetch(`${base}/api/orders/201`, { headers: auth(token) });
  assert.strictEqual(res.status, 200);
  assert.strictEqual((await res.json()).item, "Noise-cancelling headphones");
});

test("missing orders return 404", async () => {
  const token = await loginAs("bob", "bob-test-pass");
  const res = await fetch(`${base}/api/orders/999`, { headers: auth(token) });
  assert.strictEqual(res.status, 404);
});

test("a user can create an order", async () => {
  const token = await loginAs("alice", "alice-test-pass");
  const res = await fetch(`${base}/api/orders`, {
    method: "POST",
    headers: { ...auth(token), "content-type": "application/json" },
    body: JSON.stringify({ item: "Mouse", total: 25, address: "1 Alice Lane" }),
  });
  assert.strictEqual(res.status, 201);
});
