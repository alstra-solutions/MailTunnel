import ip from "ipaddr.js";
import { lookup } from "./dns.js";
import { one, q } from "./db.js";

export async function exitNetwork(node, get = lookup) {
  if (node.detail.routingNetwork) return node.detail.routingNetwork;
  const address = ip.parse(node.detail.ip);
  const ipv4 = address.kind() === "ipv4";
  const octets = address.toByteArray();
  const key = ipv4
    ? octets.reverse().join(".") + ".origin.asn.cymru.com"
    : octets
        .map((byte) => byte.toString(16).padStart(2, "0"))
        .join("")
        .split("")
        .reverse()
        .join(".") + ".origin6.asn.cymru.com";
  const asn = (await get(key, "TXT", true).catch(() => []))
    .flatMap((record) => record.split("|")[0].trim().split(/\s+/))
    .filter((part) => /^\d+$/.test(part))
    .sort((a, b) => Number(a) - Number(b))[0];
  if (asn) return "AS" + asn;
  const prefix = address
    .toByteArray()
    .map((byte, index) => (index < (ipv4 ? 3 : 6) ? byte : 0));
  return ip.fromByteArray(prefix).toString() + (ipv4 ? "/24" : "/48");
}

export async function detectedNetwork(node) {
  if (node.detail.routingNetwork) return node.detail.routingNetwork;
  const hit = await one(
    "select network from routing_networks where exit=$1 and ip=$2 and checked>now()-interval '24 hours'",
    [node.name, node.detail.ip],
  );
  if (hit) return hit.network;
  const network = await exitNetwork(node);
  await q(
    `insert into routing_networks(exit,ip,network) values($1,$2,$3)
    on conflict(exit) do update set ip=excluded.ip,network=excluded.network,checked=now()`,
    [node.name, node.detail.ip, network],
  );
  return network;
}

export function normalizeNetwork(input) {
  if (/^AS[1-9]\d{0,9}$/i.test(input)) return input.toUpperCase();
  const [address, length] = ip.parseCIDR(input);
  const network =
    address.kind() === "ipv4"
      ? ip.IPv4.networkAddressFromCIDR(input)
      : ip.IPv6.networkAddressFromCIDR(input);
  return network.toString() + "/" + length;
}

export async function setExitNetwork(exit, value) {
  const network = value ? normalizeNetwork(value) : null;
  return q(
    `update resources set detail=case when $2::text is null then detail-'routingNetwork'
    else jsonb_set(detail,'{routingNetwork}',to_jsonb($2::text)) end
    where kind='Exit Nodes' and name=$1 returning name`,
    [exit, network],
  );
}
