import { env, one } from "./db.js";
import { config, receivers, checkListener } from "./bounce.js";

// The deployment supplies an absolute deadline. Restarting cannot extend it.
export function deadline(value, now = Date.now()) {
  const until = Number(value);
  return Number.isSafeInteger(until) && until > now && until <= now + 600000
    ? until
    : 0;
}
const until = deadline(env.MAINTENANCE_UNTIL_MS);
export const holding = () => Date.now() < until;
let latest;
export function windowStatus() {
  return holding() ? { until, ...latest } : undefined;
}
export async function probeWindow(dispatch) {
  if (!holding()) return;
  try {
    const cfg = config();
    const nodes = cfg ? await receivers(cfg) : [];
    const results = await Promise.all(
      nodes.map((n) => checkListener(n, dispatch)),
    );
    const { idle } = await one(
      "select not exists(select from deliveries where state in ('sending','unknown','queued','deferred')) as idle",
    );
    latest = {
      idle,
      checked: Date.now(),
      enabled:
        nodes.length > 0 &&
        nodes.every(
          (n) => n.detail.authorized === true && n.detail.paused === false,
        ),
      signed:
        nodes.length > 0 &&
        results.every((r) => r.signed && r.starttls === "verified"),
      abuse: nodes.length > 0 && results.every((r) => r.abuse === true),
    };
  } catch {
    latest = { idle: false, checked: Date.now() };
  }
  if (holding()) setTimeout(() => probeWindow(dispatch), 10000).unref();
}
