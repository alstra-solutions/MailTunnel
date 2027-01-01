import { test } from "node:test";
import assert from "node:assert/strict";
import { Refusal } from "../refusal.js";
import { retryDelay, retryPolicy, submissionError } from "../retry.js";
test("default safe retry window spans four to five days, configurable within bounds", () => {
  let policy = retryPolicy({});
  let delays = Array.from({ length: policy.attempts - 1 }, (_, i) =>
    retryDelay(i + 1, policy),
  );
  assert.deepEqual(delays.slice(0, 5), [30, 60, 120, 180, 180]);
  let hours = delays.reduce((a, b) => a + b, 0) / 60;
  assert.ok(hours >= 96 && hours <= 120 + 1);
  assert.equal(retryDelay(43, policy), null);
  assert.equal(retryDelay(2, retryPolicy({ RETRY_ATTEMPTS: 2 })), null);
  assert.throws(() => retryPolicy({ RETRY_MINUTES: 5 }));
  assert.throws(() => retryPolicy({ RETRY_MAX_MINUTES: Infinity }));
});
test("temporary lookup or database trouble never becomes a permanent SMTP failure", () => {
  for (let error of [
    { status: 503 },
    { code: "08001" },
    { code: "ECONNRESET" },
    { code: "53300" },
  ])
    assert.equal(submissionError(error).responseCode, 451);
  assert.equal(submissionError({ status: 413 }).responseCode, 552);
  assert.equal(submissionError({ status: 429 }).responseCode, 452);
});
test("refusals keep their reason and unexpected faults stay temporary", () => {
  const refusal = new Refusal(550, "5.7.1 Not an identity\r\n250 ok");
  assert.deepEqual(submissionError(refusal), {
    responseCode: 550,
    message: "5.7.1 Not an identity??250 ok",
  });
  assert.equal(refusal.detail, "Not an identity??250 ok");
  assert.deepEqual(submissionError(new TypeError("private detail")), {
    responseCode: 451,
    message: "4.3.0 Temporary processing failure",
  });
  assert.equal(submissionError({ code: "23505" }).responseCode, 554);
});
