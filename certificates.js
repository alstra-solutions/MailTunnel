import tls from "node:tls";
import { X509Certificate } from "node:crypto";
import acme from "acme-client";
import { get, put, env, smtpHost } from "./db.js";
import { submission } from "./mail.js";

export function listeners(pem) {
  let proof;
  const smtp = submission(pem),
    starttls = submission(pem, false);
  const implicit = tls.createServer(
    {
      key: pem,
      cert: pem,
      minVersion: "TLSv1.2",
      handshakeTimeout: 15000,
      ALPNCallback({ protocols, servername }) {
        if (
          proof &&
          servername === smtpHost &&
          protocols.length === 1 &&
          protocols[0] === "acme-tls/1"
        ) {
          this.setKeyCert(proof);
          return "acme-tls/1";
        }
        return protocols.includes("smtp") ? "smtp" : undefined;
      },
    },
    (socket) => {
      if (socket.alpnProtocol === "acme-tls/1") return socket.end();
      smtp.connect(socket, {});
    },
  );
  implicit.maxConnections = 200;
  let current = new X509Certificate(pem);
  return {
    implicit,
    starttls,
    expires: () => current.validTo,
    async challenge(authz, challenge, value) {
      if (
        challenge.type !== "tls-alpn-01" ||
        authz.identifier.value !== smtpHost
      )
        throw Error();
      let [key, cert] = await acme.crypto.createAlpnCertificate(authz, value);
      proof = { key, cert };
    },
    clear: async () => {
      proof = undefined;
    },
    replace(bundle) {
      let cert = new X509Certificate(bundle);
      if (
        !cert.checkHost(smtpHost) ||
        Date.parse(cert.validTo) <= Date.now() + 86400000
      )
        throw Error();
      let options = { key: bundle, cert: bundle, minVersion: "TLSv1.2" };
      tls.createSecureContext(options);
      implicit.setSecureContext(options);
      starttls.updateSecureContext(options);
      current = cert;
    },
  };
}
export async function startMail() {
  let stored = await get("smtpCertificate");
  if (stored?.host !== smtpHost) stored = null;
  let service = listeners(stored?.pem || Buffer.from(env.SMTP_PEM, "base64"));
  service.implicit.listen(Number(env.SMTP_PORT || 2465));
  service.starttls.listen(Number(env.STARTTLS_PORT || 2587));
  if (env.SMTP_ACME === "true") {
    async function renew() {
      try {
        if (
          stored &&
          Date.parse(service.expires()) - Date.now() > 30 * 86400000
        )
          return;
        let accountKey = await get("acmeAccount");
        if (!accountKey) {
          accountKey = (await acme.crypto.createPrivateKey()).toString();
          await put("acmeAccount", accountKey);
        }
        let client = new acme.Client({
          directoryUrl: acme.directory.letsencrypt.production,
          accountKey,
        });
        let [key, csr] = await acme.crypto.createCsr({ commonName: smtpHost });
        let cert = await client.auto({
          csr,
          termsOfServiceAgreed: true,
          challengePriority: ["tls-alpn-01"],
          challengeCreateFn: service.challenge,
          challengeRemoveFn: service.clear,
        });
        let pem = key.toString() + cert;
        service.replace(pem);
        await put("smtpCertificate", { host: smtpHost, pem });
        stored = { host: smtpHost, pem };
      } catch {
        console.warn("Certificate renewal failed");
      } finally {
        await service.clear();
        setTimeout(renew, 12 * 3600000).unref();
      }
    }
    setTimeout(renew, 12000).unref();
  }
  return service;
}
