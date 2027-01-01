import { find, hash, pool } from "./db.js";
import { pairingLink } from "./pairing.js";
import { routingTransaction } from "./routing-store.js";

// Operator command for a deployed controller, run from its container:
//   node pause.js OPERATION_ID/HOSTNAME,IPV4
// Stops outgoing delivery through one exit, like Pause in the console. SPF
// authorization, SMTP submission, bounce intake and other exits stay as they
// are. Each operation ID works once and leaves a private audit entry in config.
export async function pause(value) {
  const [id, pair, ...rest] = value.split("/");
  const { name, ip } = pairingLink("#pair=" + pair) || {};
  if (rest.length || !/^[a-f0-9]{32}$/.test(id) || !name)
    throw Error("Use OPERATION_ID/HOSTNAME,IPV4");
  // Claims take the same lock and check the pause flag, so none starts on this
  // exit afterwards. A delivery already in progress finishes normally.
  const audit = await routingTransaction(async (db) => {
    const {
      rows: [row],
    } = await db.query(
      "select detail from resources where kind='Exit Nodes' and name=$1 for update",
      [name],
    );
    if (row?.detail.ip !== ip) throw Error("No such exit at this address");
    const entry = {
      name,
      ip,
      source: "operator",
      action: "pause exit",
      before: { paused: row.detail.paused },
      after: { paused: true },
      result: row.detail.paused === true ? "already paused" : "paused",
      at: new Date(),
    };
    await db.query("insert into config(k,v) values($1,$2)", [
      "pause-" + hash(id),
      entry,
    ]);
    await db.query(
      "update resources set detail=jsonb_set(detail,'{paused}','true') where kind='Exit Nodes' and name=$1",
      [name],
    );
    return entry;
  });
  if ((await find("Exit Nodes", name))?.paused !== true)
    throw Error("Pause was not stored");
  return audit;
}

if (import.meta.main)
  try {
    console.log(JSON.stringify(await pause(process.argv[2] || "")));
  } catch (error) {
    console.error(
      error.code === "23505" ? "Operation ID already used" : error.message,
    );
    process.exitCode = 1;
  } finally {
    await pool.end();
  }
