import { q, one, hash, random } from "./db.js";
import { domain } from "./dns.js";
import ip from "ipaddr.js";
// Returns why a credential may not send this message, or undefined.
export function denial(credential, address, sender, recipients) {
  if (credential.domain && credential.domain !== sender.split("@")[1])
    return "This credential can only send from " + credential.domain;
  if (!credential.application) return;
  let [local, host] = sender.split("@");
  let { domains, local_part_list, allowed_recipient_domains, ip_allowlist } =
    credential;
  if (!domains.includes(host))
    return "This application is not authorized for sender domain " + host;
  if (local_part_list.length && !local_part_list.includes(local))
    return "This application is not authorized to send as " + sender;
  const outside =
    allowed_recipient_domains.length &&
    recipients.find((r) => !allowed_recipient_domains.includes(r.split("@")[1]));
  if (outside)
    return "This application is not authorized to send to " + outside;
  if (
    ip_allowlist.length &&
    !ip_allowlist.some((cidr) => {
      let [network, bits] = ip.parseCIDR(cidr),
        peer = ip.process(address);
      return network.kind() === peer.kind() && peer.match(network, bits);
    })
  )
    return "This application does not allow connections from " + address;
}
function visible({ id, name, detail }) {
  let { hash: _, smtpHash, domains, ...metadata } = detail;
  return {
    id,
    name,
    ...metadata,
    authorized_domains: detail.authorized_domains.map((domain_id, i) => ({
      domain_id,
      domain_name: domains[i],
    })),
  };
}
export function applications(app) {
  let base = "/v1/applications";
  app.get(base, async (req, res) => {
    let rows = await q(
      "select * from resources where kind='Applications' order by id",
    );
    res.json({ data: { applications: rows.map(visible), total: rows.length } });
  });
  app.param("appId", async (req, res, next, id) => {
    req.application = await one(
      "select * from resources where kind='Applications' and id=$1",
      [id],
    );
    if (!req.application) return res.sendStatus(404);
    next();
  });
  async function save(req, res) {
    let current = req.application;
    let body = { ...current?.detail, ...req.body };
    let {
      name = current?.name,
      authorized_domains = [],
      local_part_list = [],
      allowed_recipient_domains = [],
      ip_allowlist = [],
      outbound_ips = [],
      notes = "",
    } = body;
    if (
      typeof name !== "string" ||
      !name.trim() ||
      name.length > 191 ||
      outbound_ips.length ||
      ![
        authorized_domains,
        local_part_list,
        allowed_recipient_domains,
        ip_allowlist,
      ].every((v) => Array.isArray(v) && v.length <= 64)
    )
      throw Error();
    if (
      !authorized_domains.every(Number.isInteger) ||
      !local_part_list.every(
        (v) => typeof v === "string" && /^[a-z0-9._-]{1,64}$/i.test(v),
      )
    )
      throw Error();
    let domains = await Promise.all(
      authorized_domains.map(async (id) => {
        let row = await one(
          "select name from resources where kind='Domains' and id=$1",
          [id],
        );
        if (!row) throw Error();
        return row.name;
      }),
    );
    let detail = {
      ...current?.detail,
      application: true,
      authorized_domains,
      domains,
      local_part_list: local_part_list.map((v) => v.toLowerCase()),
      allowed_recipient_domains: allowed_recipient_domains.map(domain),
      ip_allowlist: ip_allowlist.map((v) => {
        if (!v.includes("/"))
          v += ip.parse(v).kind() === "ipv4" ? "/32" : "/128";
        ip.parseCIDR(v);
        return v;
      }),
      notes: String(notes).slice(0, 512),
    };
    let credentials = {};
    if (!current || req.path.endsWith("/rotate-secrets")) {
      let sending_key = random(),
        smtp_password = random();
      credentials = { sending_key, smtp_password };
      detail.hash = hash(sending_key);
      detail.smtpHash = hash(smtp_password);
      detail.smtp_username = detail.smtp_username || "app-" + random(12);
    }
    let row = current
      ? await one(
          "update resources set name=$2,detail=$3 where id=$1 and kind='Applications' returning *",
          [current.id, name, detail],
        )
      : await one(
          "insert into resources(kind,name,detail) values('Applications',$1,$2) returning *",
          [name, detail],
        );
    if (!row) return res.sendStatus(404);
    res
      .status(current ? 200 : 201)
      .json({ data: { ...visible(row), ...credentials } });
  }
  app.post(base, save);
  app.patch(base + "/:appId", save);
  app.post(base + "/:appId/rotate-secrets", save);
  app.get(base + "/:appId", (req, res) =>
    res.json({ data: visible(req.application) }),
  );
  app.get(base + "/:appId/statistics", async (req, res) =>
    res.json({
      data: await q(
        "select state,count(*)::int total from messages join deliveries using(ref) where owner=$1 group by state",
        ["app:" + req.application.id],
      ),
    }),
  );
  app.delete(base + "/:appId", async (req, res) => {
    await q("delete from resources where id=$1 and kind='Applications'", [
      req.application.id,
    ]);
    res.sendStatus(204);
  });
}
