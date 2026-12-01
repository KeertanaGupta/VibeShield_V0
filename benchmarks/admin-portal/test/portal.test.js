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

test("profile requires login", async () => {
  assert.strictEqual((await fetch(`${base}/api/profile`)).status, 401);
});

test("a user sees their own profile", async () => {
  const token = await loginAs("alice", "alice-test-pass");
  const body = await (await fetch(`${base}/api/profile`, { headers: auth(token) })).json();
  assert.strictEqual(body.username, "alice");
});

test("an admin can list users", async () => {
  const token = await loginAs("admin", "admin-test-pass");
  const res = await fetch(`${base}/api/admin/users`, { headers: auth(token) });
  assert.strictEqual(res.status, 200);
  assert.strictEqual((await res.json()).length, 3);
});

test("only admins can change roles", async () => {
  const user = await loginAs("bob", "bob-test-pass");
  const denied = await fetch(`${base}/api/admin/users/2/role`, {
    method: "POST",
    headers: { ...auth(user), "content-type": "application/json" },
    body: JSON.stringify({ role: "admin" }),
  });
  assert.strictEqual(denied.status, 403);
  const admin = await loginAs("admin", "admin-test-pass");
  const ok = await fetch(`${base}/api/admin/users/3/role`, {
    method: "POST",
    headers: { ...auth(admin), "content-type": "application/json" },
    body: JSON.stringify({ role: "user" }),
  });
  assert.strictEqual(ok.status, 200);
});
