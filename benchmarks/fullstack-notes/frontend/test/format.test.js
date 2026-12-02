import { test } from "node:test";
import assert from "node:assert";
import { preview } from "../src/format.js";

test("short text is unchanged", () => {
  assert.strictEqual(preview("milk"), "milk");
});

test("long text is cut with an ellipsis", () => {
  assert.strictEqual(preview("x".repeat(50), 10), "xxxxxxxxx…");
});
