// Preload with --import for a local test controller. Answers the sender DKIM
// lookup for every registered fixture domain and leaves other queries alone.
import { EventEmitter } from "node:events";
import { syncBuiltinESMExports } from "node:module";
import tls from "node:tls";
import dns from "dns-packet";
import pg from "pg";

if (new URL(process.env.DATABASE_URL).hostname !== "127.0.0.1")
  throw Error("Fixture DNS needs a loopback database");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const connect = tls.connect;
tls.connect = (options, ready) => {
  if (options?.port !== 853) return connect(options, ready);
  const socket = new EventEmitter();
  let real;
  socket.setTimeout = () => socket;
  socket.destroy = () => real?.destroy();
  socket.write = async (packet) => {
    const { id, questions } = dns.decode(packet.subarray(2));
    const [{ name, type }] = questions;
    const sender = name.match(/^mt\._domainkey\.(.+)$/)?.[1];
    if (!sender) {
      real = connect(options, () => real.write(packet));
      for (const event of ["data", "error", "close"])
        real.on(event, (value) => socket.emit(event, value));
      return;
    }
    const { rows } = await pool.query(
      "select detail->>'public' key from resources where kind='Domains' and name=$1",
      [sender],
    );
    const body = dns.encode({
      type: "response",
      id,
      questions,
      answers: rows.map(({ key }) => ({
        name,
        type,
        ttl: 0,
        data: ("v=DKIM1; k=rsa; p=" + (key ?? undefined)).match(/.{1,250}/g),
      })),
    });
    const length = Buffer.alloc(2);
    length.writeUInt16BE(body.length);
    socket.emit("data", Buffer.concat([length, body]));
  };
  queueMicrotask(ready);
  return socket;
};
syncBuiltinESMExports();
