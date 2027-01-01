import { Refusal } from "./refusal.js";
export function retryPolicy(env = process.env) {
  function number(key, fallback, min, max) {
    const n = Number(env[key] || fallback);
    if (!Number.isInteger(n) || n < min || n > max)
      throw Error("Invalid retry setting " + key);
    return n;
  }
  let floor = number("RETRY_MINUTES", 30, 30, 1440);
  let ceiling = number("RETRY_MAX_MINUTES", 180, floor, 1440);
  return { floor, ceiling, attempts: number("RETRY_ATTEMPTS", 43, 1, 96) };
}
export function retryDelay(attempt, policy = retryPolicy()) {
  if (attempt >= policy.attempts) return null;
  return Math.min(policy.ceiling, policy.floor * 2 ** (attempt - 1));
}
export function temporary(error) {
  return (
    error.status === 503 ||
    /^(08|40|53|57)/.test(error.code) ||
    ["ECONNREFUSED", "ECONNRESET", "ETIMEDOUT"].includes(error.code)
  );
}
export function submissionError(error) {
  if (error instanceof Refusal)
    return { responseCode: error.responseCode, message: error.message };
  if (error.status === 429)
    return {
      responseCode: 452,
      message: "4.7.1 Hourly or monthly sending limit reached for this domain",
    };
  if (error.status === 413)
    return { responseCode: 552, message: "5.3.4 Message too large" };
  if (error.code === "23505")
    return {
      responseCode: 554,
      message: "5.6.0 Message reference ID was already used",
    };
  if (/^22/.test(error.code))
    return {
      responseCode: 554,
      message: "5.6.0 Message contains data that cannot be stored",
    };
  // Every deliberate refusal is a Refusal. Anything else is a controller fault,
  // so the client must keep the message. Log frames only, never the message.
  if (!temporary(error))
    console.error(
      "Submission fault",
      error.name,
      error.stack?.split("\n").filter((line) => /^\s+at /.test(line))[0]?.trim(),
    );
  return { responseCode: 451, message: "4.3.0 Temporary processing failure" };
}

const routingMinutes = [5, 12, 20, 45, 120, 240];

export function routingMaxAge(env = process.env) {
  const hours = Number(env.ROUTING_MAX_AGE_HOURS || 48);
  if (!Number.isInteger(hours) || hours < 1 || hours > 336)
    throw Error("Invalid ROUTING_MAX_AGE_HOURS");
  return hours * 3600000;
}

export function routingDelay(attempt, long = false) {
  return (
    60000 *
    (long
      ? 240
      : routingMinutes[
          Math.min(routingMinutes.length - 1, Math.max(0, attempt - 1))
        ])
  );
}

export function routingRetryAt(start, now, attempt, long = false) {
  if (long) return now + routingDelay(attempt, true);
  const overflow = Math.max(0, attempt - routingMinutes.length);
  return Math.max(
    start + routingDelay(attempt) + 60000 * 240 * overflow,
    now + 300000,
  );
}
