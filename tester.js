import { randomInt } from "node:crypto";
import { random, list } from "./db.js";
import { lookup } from "./dns.js";
export async function verified(resolve = lookup) {
  const domains = await list("Domains");
  const ready = new Set();
  await Promise.all(
    domains.map(async ({ name, detail }) => {
      const keys = await resolve("mt._domainkey." + name, "TXT").catch(
        () => [],
      );
      if (detail.public && keys.includes("v=DKIM1; k=rsa; p=" + detail.public))
        ready.add(name);
    }),
  );
  return (await list("Identities"))
    .map((i) => i.name)
    .filter((i) => ready.has(i.split("@")[1]));
}
export function sample(sender) {
  const id = random(6);
  const pick = (xs) => xs.splice(randomInt(xs.length), 1)[0];
  const places = [
    "the market square",
    "the river path",
    "a community garden",
    "the hill above the station",
    "the old library",
    "a wooden footbridge",
    "the bakery",
    "the park gate",
  ];
  const sights = [
    "a line of bicycles",
    "a pair of swallows",
    "a group of musicians",
    "a family out walking",
    "a row of flowering trees",
    "a small fountain",
    "a bright green bench",
    "a painter with a sketchbook",
  ];
  const lines = [
    "Here are some notes from my walk around town. I took a different route this time and stopped along the way to fill a few pages of my notebook.",
  ];
  for (let i = 0; i < 6; i++)
    lines.push(
      "Near " +
        pick(places) +
        " I noticed " +
        pick(sights) +
        ". " +
        pick([
          "I paused to sketch the scene before continuing down the street.",
          "The light changed just as I pulled out my camera.",
          "I made a note to return in the spring.",
          "It reminded me of the last afternoon we spent here.",
          "I could hear the distant sound of a train.",
          "The morning was still cool enough to enjoy a long walk.",
        ]),
    );
  return {
    id,
    message: {
      from: { address: sender },
      to: [{ address: id + "@maileroo-tester.com" }],
      subject: "Walking notes · " + id,
      plain: lines.join("\n\n"),
      tracking: false,
    },
  };
}
