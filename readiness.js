import { env, find, get, hash, pool } from "./db.js";
import { pairingLink } from "./pairing.js";
try {
  const response = await fetch(
    "http://127.0.0.1:" + (env.PORT || 3000) + "/health",
  );
  if (!response.ok || !(await response.json()).ok) throw Error();
  if (env.PROVISION_PAUSED_EXIT) {
    const [id, pair] = env.PROVISION_PAUSED_EXIT.split("/");
    const { name, ip } = pairingLink("#pair=" + pair);
    const audit = await get("provision-" + hash(id));
    const detail = await find("Exit Nodes", name);
    if (
      audit?.name !== name ||
      audit.ip !== ip ||
      detail?.ip !== ip ||
      detail.verified !== true ||
      detail.authorized !== false ||
      detail.paused !== true
    )
      throw Error();
  }
} catch {
  process.exitCode = 1;
} finally {
  await pool.end();
}
