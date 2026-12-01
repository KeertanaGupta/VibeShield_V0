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

test("wrong password is rejected", async () => {
  const res = await fetch(`${base}/api/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username: "alice", password: "x" }),
  });
  assert.strictEqual(res.status, 401);
});

test("notes need a session", async () => {
  assert.strictEqual((await fetch(`${base}/api/notes`)).status, 401);
});

test("a user sees only their notes", async () => {
  const token = await loginAs("alice", "alice-test-pass");
  const notes = await (await fetch(`${base}/api/notes`, { headers: auth(token) })).json();
  assert.deepStrictEqual(notes.map((n) => n.title), ["Groceries", "Ideas"]);
});

test("search finds a user's own notes by title", async () => {
  const token = await loginAs("alice", "alice-test-pass");
  const res = await fetch(`${base}/api/notes/search?q=Groc`, { headers: auth(token) });
  assert.strictEqual(res.status, 200);
  assert.deepStrictEqual((await res.json()).map((n) => n.title), ["Groceries"]);
});

test("search with no match returns an empty list", async () => {
  const token = await loginAs("bob", "bob-test-pass");
  const res = await fetch(`${base}/api/notes/search?q=Groceries`, { headers: auth(token) });
  assert.deepStrictEqual(await res.json(), []);
});

test("a user can create a note", async () => {
  const token = await loginAs("bob", "bob-test-pass");
  const res = await fetch(`${base}/api/notes`, {
    method: "POST",
    headers: { ...auth(token), "content-type": "application/json" },
    body: JSON.stringify({ title: "Todo", body: "write tests" }),
  });
  assert.strictEqual(res.status, 201);
});
