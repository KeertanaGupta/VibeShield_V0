// In-memory users: one admin and two regular test users.
const users = [
  { id: 1, username: "admin", password: "admin-test-pass", role: "admin", email: "admin@example.test" },
  { id: 2, username: "alice", password: "alice-test-pass", role: "user", email: "alice@example.test" },
  { id: 3, username: "bob", password: "bob-test-pass", role: "user", email: "bob@example.test" },
];

module.exports = {
  users,
  byUsername: (u) => users.find((x) => x.username === u),
  byId: (id) => users.find((x) => x.id === id),
};
