import {
  generateRegistrationOptions,
  generateAuthenticationOptions,
  verifyRegistrationResponse,
  verifyAuthenticationResponse,
} from "@simplewebauthn/server";
import { get, put, one, q, random, hash, origin, host, env } from "./db.js";
import { rateLimit } from "express-rate-limit";
export function auth(app) {
  let challenges = new Map(),
    sessions = new Map();
  function token(req) {
    return req.headers.cookie?.match(
      /(?:^|; )__Host-mt=([a-f0-9]{64})(?:;|$)/,
    )?.[1];
  }
  setInterval(() => {
    for (let map of [sessions, challenges])
      for (let [id, v] of map) if (v.until < Date.now()) map.delete(id);
  }, 60000).unref();
  app.get("/status", async (req, res) =>
    res.json({
      registered: !!(await get("admin")),
      loggedIn: sessions.get(token(req))?.until > Date.now(),
    }),
  );
  app.use(["/auth", "/admin"], (req, res, next) =>
    req.method === "GET" || req.headers.origin === origin
      ? next()
      : res.sendStatus(403),
  );
  app.use("/auth", rateLimit({ windowMs: 60000, limit: 40 }));
  app.post("/auth/options", async (req, res) => {
    let admin = await get("admin");
    if (
      !admin &&
      (!env.ENROLL_HASH || hash(req.body.code || "") !== env.ENROLL_HASH)
    )
      return res.sendStatus(403);
    let options = admin
      ? await generateAuthenticationOptions({
          rpID: host,
          userVerification: "required",
          allowCredentials: [{ id: admin.id }],
        })
      : await generateRegistrationOptions({
          rpName: "MailTunnel",
          rpID: host,
          userName: "Administrator",
          authenticatorSelection: {
            userVerification: "required",
            residentKey: "required",
          },
        });
    let id = random();
    challenges.set(id, {
      challenge: options.challenge,
      register: !admin,
      until: Date.now() + 180000,
    });
    res.json({ id, options, register: !admin });
  });
  app.post("/auth/finish", async (req, res) => {
    let { id, response } = req.body,
      c = challenges.get(id);
    challenges.delete(id);
    if (!c || c.until < Date.now()) throw Error();
    let common = {
      response,
      expectedOrigin: origin,
      expectedRPID: host,
      expectedChallenge: c.challenge,
      requireUserVerification: true,
    };
    if (c.register) {
      let r = await verifyRegistrationResponse(common);
      if (!r.verified) throw Error();
      let { id, publicKey, counter } = r.registrationInfo.credential;
      await q("insert into config values('admin',$1)", [
        { id, publicKey: Buffer.from(publicKey).toString("base64"), counter },
      ]);
    } else {
      let admin = await get("admin");
      if (admin.id !== response.id) throw Error();
      let r = await verifyAuthenticationResponse({
        ...common,
        credential: {
          ...admin,
          publicKey: Buffer.from(admin.publicKey, "base64"),
        },
      });
      if (!r.verified) throw Error();
      await put("admin", {
        ...admin,
        counter: r.authenticationInfo.newCounter,
      });
    }
    let session = random();
    sessions.set(session, { until: Date.now() + 8 * 3600000 });
    res
      .cookie("__Host-mt", session, {
        sameSite: "strict",
        secure: true,
        httpOnly: true,
        path: "/",
      })
      .json({});
  });
  app.use("/admin", (req, res, next) =>
    sessions.get(token(req))?.until > Date.now() ? next() : res.sendStatus(401),
  );
  app.post("/admin/logout", (req, res) => {
    sessions.delete(token(req));
    res.json({});
  });
}
