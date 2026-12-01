// In-memory data store seeded with two test users and their orders.
const users = [
  { id: 1, username: "alice", password: "alice-test-pass", name: "Alice Example" },
  { id: 2, username: "bob", password: "bob-test-pass", name: "Bob Example" },
];

const orders = [
  { id: 101, userId: 1, item: "Mechanical keyboard", total: 89.0, address: "1 Alice Lane" },
  { id: 102, userId: 1, item: "USB-C cable", total: 9.5, address: "1 Alice Lane" },
  { id: 201, userId: 2, item: "Noise-cancelling headphones", total: 199.0, address: "2 Bob Street" },
];

let nextOrderId = 300;

module.exports = {
  findUserByUsername: (username) => users.find((u) => u.username === username),
  findUserById: (id) => users.find((u) => u.id === id),
  ordersForUser: (userId) => orders.filter((o) => o.userId === userId),
  findOrder: (id) => orders.find((o) => o.id === id),
  createOrder: (userId, item, total, address) => {
    const order = { id: nextOrderId++, userId, item, total, address };
    orders.push(order);
    return order;
  },
};
