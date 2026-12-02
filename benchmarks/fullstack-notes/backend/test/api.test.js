const { test, before, after } = require("node:test");
const assert = require("node:assert");
const app = require("../src/app");

let server;
let base;
before(async () => {
  server = app.listen(0);
  await new Promise((r) => server.once("listening", r));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

async function token(username, password) {
  const res = await fetch(`${base}/api/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username, password }),
  });
  return (await res.json()).token;
}

test("notes need a session", async () => {
  assert.strictEqual((await fetch(`${base}/api/notes`)).status, 401);
});

test("a user lists only their notes", async () => {
  const t = await token("alice", "alice-test-pass");
  const notes = await (await fetch(`${base}/api/notes`, { headers: { authorization: `Bearer ${t}` } })).json();
  assert.deepStrictEqual(notes.map((n) => n.id), [1]);
});

test("a user can open their own note", async () => {
  const t = await token("bob", "bob-test-pass");
  const res = await fetch(`${base}/api/notes/2`, { headers: { authorization: `Bearer ${t}` } });
  assert.strictEqual(res.status, 200);
});
