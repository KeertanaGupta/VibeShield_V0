// SQLite (Node's built-in node:sqlite) in memory, seeded with two test users.
const { DatabaseSync } = require("node:sqlite");

const db = new DatabaseSync(":memory:");
db.exec(`
  CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT);
  CREATE TABLE notes (id INTEGER PRIMARY KEY, user_id INTEGER, title TEXT, body TEXT);
  INSERT INTO users (id, username, password) VALUES
    (1, 'alice', 'alice-test-pass'),
    (2, 'bob', 'bob-test-pass');
  INSERT INTO notes (user_id, title, body) VALUES
    (1, 'Groceries', 'milk, eggs, coffee'),
    (1, 'Ideas', 'a notes app that is actually secure'),
    (2, 'Private', 'bob''s bank PIN hint: the usual');
`);

module.exports = db;
