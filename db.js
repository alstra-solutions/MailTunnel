import pg from "pg";
import crypto from "node:crypto";
export const env = process.env,
  origin = new URL(env.ORIGIN).origin,
  host = new URL(origin).hostname,
  smtpHost = env.SMTP_HOST || "smtp." + host;
export const pool = new pg.Pool({ connectionString: env.DATABASE_URL });
export const q = async (sql, args = []) => (await pool.query(sql, args)).rows;
export const one = async (...args) => (await q(...args))[0];
export const random = (size = 32) => crypto.randomBytes(size).toString("hex"),
  hash = (s) => crypto.createHash("sha256").update(s).digest("hex");
export const get = async (k) =>
  (await one("select v from config where k=$1", [k]))?.v;
export const put = (k, v) =>
  q(
    "insert into config values($1,$2) on conflict(k) do update set v=excluded.v",
    [k, JSON.stringify(v)],
  );
export async function init() {
  await q(`
create table if not exists config(k text primary key,v jsonb);
create table if not exists resources(kind text,name text,detail jsonb default '{}',primary key(kind,name));
alter table resources add column if not exists id serial;
create unique index if not exists resource_ids on resources(id);
create sequence if not exists template_ids start 100000;
create table if not exists messages(ref text primary key,owner text,sender text,subject text,body jsonb,created timestamptz default now());
create table if not exists deliveries(id text primary key,ref text references messages,recipient text,state text default 'queued',due timestamptz default now(),attempts int default 0,opened timestamptz,clicked timestamptz,links jsonb default '[]',events jsonb default '[]',unique(ref,recipient));
alter table deliveries add column if not exists country text;
alter table deliveries add column if not exists next_check timestamptz;
alter table deliveries add column if not exists waiting_for text;
create index if not exists ready on deliveries(state,due);
create table if not exists suppressed(email text primary key,reason text,created timestamptz default now());
`);
  if (!(await get("pair"))) {
    let { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
    await q("insert into config values('pair',$1) on conflict do nothing", [
      {
        private: privateKey.export({ format: "pem", type: "pkcs8" }),
        public: publicKey
          .export({ format: "der", type: "spki" })
          .toString("base64"),
      },
    ]);
  }
}
export const list = (kind) =>
  q("select name,detail from resources where kind=$1 order by name", [kind]);
export const find = async (kind, name) =>
  (
    await one("select detail from resources where kind=$1 and name=$2", [
      kind,
      name,
    ])
  )?.detail;
export const add = (kind, name, detail) =>
  q("insert into resources values($1,$2,$3)", [kind, name, detail]);
export const suppress = (email, reason) =>
  q("insert into suppressed values($1,$2) on conflict do nothing", [
    email,
    reason,
  ]);
