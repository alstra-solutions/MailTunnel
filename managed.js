import { host, env, list } from "./db.js";
import { sharedValue } from "./spf.js";
export const shared = "_spf." + host;
export const authorized = async () => [
  ...new Set(
    (await list("Exit Nodes"))
      .filter((n) => n.detail.verified && n.detail.authorized)
      .map((n) => n.detail.ip),
  ),
];
export const configured = () =>
  !!(env.CF_SPF_ZONE_ID && env.CF_SPF_TOKEN && env.CF_SPF_WRITE === "true");
const marker = "MailTunnel managed exit SPF";
let busy = false;
export async function publish(
  value,
  config = env,
  request = fetch,
  verifyOnly = false,
) {
  let { CF_SPF_ZONE_ID: zone, CF_SPF_TOKEN: token, CF_SPF_WRITE: opt } = config;
  if (
    !value ||
    !/^v=spf1 (?:ip4:[0-9.]+ )+-all$/.test(value) ||
    opt !== "true" ||
    !token ||
    !/^\w{32}$/.test(zone) ||
    token.startsWith("cfk_") ||
    busy
  )
    throw Error();
  busy = true;
  try {
    let url =
      "https://api.cloudflare.com/client/v4/zones/" + zone + "/dns_records";
    async function cf(path, method = "GET", data) {
      let r = await request(url + path, {
        method,
        headers: {
          authorization: "Bearer " + token,
          "content-type": "application/json",
        },
        body: data && JSON.stringify(data),
        redirect: "error",
        signal: AbortSignal.timeout(12000),
      });
      if (!r.ok) throw Error();
      let result = await r.json();
      if (!result.success || result.result_info?.total_pages > 1) throw Error();
      return result.result;
    }
    let records = await cf(
      "?name=" + encodeURIComponent(shared) + "&per_page=100",
    );
    if (
      records.some((r) => r.type === "CNAME" || r.name.toLowerCase() !== shared)
    )
      throw Error();
    let rows = records.filter(
      (r) =>
        r.type === "TXT" &&
        (/^"?v=spf1(?: |"|$)/i.test(r.content) || r.comment === marker),
    );
    if (rows.length > 1 || rows.some((r) => r.comment !== marker))
      throw Error();
    let row = rows[0];
    if (row && row.content.replace(/"/g, "") === value) return;
    if (verifyOnly) throw Error("Managed policy mismatch");
    if (value.length > 255) throw Error();
    await cf(row ? "/" + row.id : "", row ? "PATCH" : "POST", {
      type: "TXT",
      name: shared,
      ttl: 300,
      content: JSON.stringify(value),
      comment: marker,
    });
  } finally {
    busy = false;
  }
}
export async function sync() {
  if (!configured()) return;
  const value = sharedValue(await authorized());
  if (value) await publish(value);
}
