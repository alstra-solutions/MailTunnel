import { Refusal } from "./refusal.js";
import { render } from "./templates.js";

const malformed = (reason) => new Refusal(554, "5.6.0 " + reason);
const maxBlock = 256 * 1024;
const maxLine = 998;

// Fields MailTunnel writes itself, or that describe the original MIME structure
// or an earlier hop and stop being true once the message is rebuilt and signed.
// They are dropped, never refused. Everything else reaches the recipient.
const controlled =
  /^(from|subject|message-id|bcc|resent-bcc|return-path|received|mime-version|content-(type|transfer-encoding|disposition|id|description|length)|dkim-signature|domainkey-signature|authentication-results|received-spf|arc-.*|cfbl-.*|x-maileroo-.*)$/i;
// RFC 5322 allows these once. Receivers reject duplicates, so the first wins.
const single =
  /^(to|cc|reply-to|sender|date|references|in-reply-to|list-unsubscribe|list-unsubscribe-post|list-id)$/;
const uriList =
  /^list-(unsubscribe|help|subscribe|post|owner|archive)$/i;

// Parse the original header bytes. Values keep their folding.
export function parseHeaders(source) {
  const ends = ["\r\n\r\n", "\n\n"]
    .map((mark) => source.indexOf(mark))
    .filter((index) => index >= 0);
  const end = ends.length ? Math.min(...ends) : source.length;
  if (end > maxBlock) throw malformed("Message headers exceed 256 KB");
  const fields = [];
  for (const line of source.toString("latin1", 0, end).split(/\r?\n/)) {
    if (/[\x00-\x08\x0b-\x1f\x7f]/.test(line))
      throw malformed("Message headers contain a control character");
    if (/^[ \t]/.test(line)) {
      if (!fields.length) throw malformed("Message starts with a folded line");
      if (line.trim()) fields.at(-1).value += "\r\n" + line;
      continue;
    }
    if (!line) continue;
    const field = line.match(/^([\x21-\x39\x3b-\x7e]+)[ \t]*:[ \t]*(.*)$/);
    if (!field)
      throw malformed("Invalid header line: " + line.split(":")[0].slice(0, 80));
    fields.push({ name: field[1], value: field[2] });
  }
  return fields;
}

function decode(value) {
  const bytes = Buffer.from(value, "latin1");
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return value;
  }
}

// Returns [name, value, verbatim]. ASCII fields are sent exactly as received.
// Raw UTF-8 needs encoding because recipients may not support SMTPUTF8.
export function passthrough(fields) {
  if (fields.filter(({ name }) => /^from$/i.test(name)).length > 1)
    throw malformed("Message has more than one From header");
  const seen = new Set();
  const result = [];
  for (const { name, value } of fields) {
    const key = name.toLowerCase();
    if (controlled.test(key) || !value.trim()) continue;
    if (single.test(key) && seen.has(key)) continue;
    if (key === "date" && isNaN(Date.parse(value.replace(/\r\n/g, ""))))
      continue;
    seen.add(key);
    let text = decode(value);
    if (uriList.test(key))
      text = text.replace(/[^\x00-\x7f]+/g, (part) =>
        encodeURIComponent(part.toWellFormed()),
      );
    const fits = (name + ": " + text)
      .split("\r\n")
      .every((line) => line.length <= maxLine);
    if (/^[\x00-\x7f]*$/.test(text) && fits) {
      result.push([name, text, true]);
      continue;
    }
    text = text.replace(/\r\n/g, "");
    if (/^[\x00-\x7f]*$/.test(text) && text.split(/[ \t]+/).some((w) => w.length > 900))
      throw malformed("Header line is longer than 998 characters: " + name);
    result.push([name, text, false]);
  }
  return result;
}

// Maileroo documents headers as a map with any key, 128-character names and
// 768-character values, rendered with the template data.
export function customHeaders(headers, data) {
  const result = {};
  for (const [name, input] of Object.entries(headers || {})) {
    if (!/^[\x21-\x39\x3b-\x7e]{1,128}$/.test(name))
      throw malformed("Invalid header name: " + name.slice(0, 128));
    if (!["string", "number", "boolean"].includes(typeof input))
      throw malformed("Header value must be text: " + name);
    const value = render(String(input), data);
    if (value.length > 768)
      throw malformed("Header value is longer than 768 characters: " + name);
    if (/[\x00-\x08\x0a-\x1f\x7f]/.test(value))
      throw malformed("Header value contains a line break or control character: " + name);
    if (!controlled.test(name)) result[name] = value;
  }
  return result;
}

// Combine stored headers into the form nodemailer emits. It rewrites address
// fields and References even when they are marked as prepared, so those follow
// MIME-Version as one verbatim block. Date is only accepted as plain text. parseHeaders has already rejected stray line breaks.
const rewritten = /^(sender|to|cc|reply-to|references)$/i;
export function outgoingHeaders({ rawHeaders, headers }) {
  const fields = rawHeaders || [];
  const block = fields.filter(([key, , verbatim]) => verbatim && rewritten.test(key));
  return [
    ...fields
      .filter((field) => !block.includes(field))
      .map(([key, value, verbatim]) => ({
        key,
        value: /^date$/i.test(key)
          ? value.replace(/\r\n/g, "")
          : verbatim
            ? { prepared: true, value }
            : value,
      })),
    ...Object.entries(headers || {}).map(([key, value]) => ({ key, value })),
    ...(block.length
      ? [
          {
            key: "MIME-Version",
            value: {
              prepared: true,
              value: ["1.0", ...block.map(([key, value]) => key + ": " + value)].join(
                "\r\n",
              ),
            },
          },
        ]
      : []),
  ];
}

export const hasHeader = ({ rawHeaders, headers }, name) =>
  [...(rawHeaders || []).map(([key]) => key), ...Object.keys(headers || {})].some(
    (key) => key.toLowerCase() === name.toLowerCase(),
  );
