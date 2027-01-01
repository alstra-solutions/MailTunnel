import ipaddr from "ipaddr.js";

// Shared by the browser's review screen and authenticated creation endpoint.
export function pairFields(name, ip) {
  if (
    typeof name !== "string" ||
    typeof ip !== "string" ||
    name.length > 253 ||
    !/^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(name) ||
    !/^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(ip) ||
    !ipaddr.IPv4.isValid(ip) ||
    ipaddr.parse(ip).range() !== "unicast"
  )
    return null;
  return { name: name.toLowerCase(), ip };
}
export function pairingLink(hash) {
  const fields = /^#pair=([a-zA-Z0-9.-]{1,253}),([0-9.]{7,15})$/.exec(hash);
  return fields ? pairFields(fields[1], fields[2]) : null;
}
