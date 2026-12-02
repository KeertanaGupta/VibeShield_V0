// Creates the schema and seeds two TEST users with invoices.
import { pool } from "./db";

async function main() {
  await pool.query(`
    DROP TABLE IF EXISTS invoices;
    DROP TABLE IF EXISTS users;
    CREATE TABLE users (id SERIAL PRIMARY KEY, email TEXT UNIQUE NOT NULL, password TEXT NOT NULL,
                        name TEXT NOT NULL);
    CREATE TABLE invoices (id SERIAL PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id),
                           customer TEXT NOT NULL, amount_cents INTEGER NOT NULL, note TEXT);
    INSERT INTO users (email, password, name) VALUES
      ('alice@example.test', 'alice-test-pass', 'Alice Example'),
      ('bob@example.test', 'bob-test-pass', 'Bob Example');
    INSERT INTO invoices (owner_id, customer, amount_cents, note) VALUES
      (1, 'Acme Rockets', 120000, 'Q3 retainer'),
      (2, 'Globex Health', 990000, 'Confidential: patient data migration');
  `);
  console.log("migrated and seeded");
  await pool.end();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
