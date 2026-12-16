import {request} from "node:https";

const limit = 16 << 20;
const id = /^[a-z0-9][a-z0-9-]{0,62}$/;
const validId = (value) => typeof value === "string" && id.test(value);
const scanId = /^[a-f0-9]{64}$/;

/** Mutual-TLS client for Sentra project APIs. TLS values are PEM strings or buffers. */
export class SentraClient {
  #origin;
  #token;
  #tls;

  constructor(origin, token, {ca, cert, key}) {
    const url = new URL(origin);
    if (url.protocol !== "https:" || url.username || url.password || url.pathname !== "/" ||
        url.search || url.hash || !ca || !cert || !key || !/^\S{32,256}$/.test(token)) {
      throw new TypeError("Sentra requires an HTTPS origin, token, and mutual TLS credentials");
    }
    this.#origin = url.origin;
    this.#token = token;
    this.#tls = {ca, cert, key, minVersion: "TLSv1.3", rejectUnauthorized: true};
  }

  #base(team, project, asset, scan) {
    if (!validId(team) || !validId(project) || (asset !== undefined && !validId(asset)) ||
        (scan !== undefined && !scanId.test(scan))) throw new TypeError("Invalid Sentra project resource");
    return `/v1/teams/${team}/projects/${project}/assets` +
      (asset === undefined ? "" : `/${asset}/scans`) + (scan === undefined ? "" : `/${scan}`);
  }

  #send(path, method = "GET", body, proof) {
    if (body !== undefined && !Buffer.isBuffer(body)) throw new TypeError("Report must be a Buffer");
    if ((body?.length ?? 0) > limit || (proof && (!Buffer.isBuffer(proof) || proof.length > 9000))) {
      throw new TypeError("Invalid or oversized Sentra upload");
    }
    return new Promise((resolve, reject) => {
      const headers = {Authorization: `Bearer ${this.#token}`, Accept: "application/json"};
      if (body) headers["Content-Type"] = "application/json";
      if (proof) headers["Sentra-Attestation"] = proof.toString("base64");
      const req = request(this.#origin + path, {...this.#tls, method, headers}, (res) => {
        if (res.statusCode !== 200 && res.statusCode !== 201) {
          res.destroy();
          reject(new Error(`Sentra returned HTTP ${res.statusCode}`));
          return;
        }
        const chunks = [];
        let size = 0;
        res.on("data", (chunk) => {
          size += chunk.length;
          if (size > limit) {
            res.destroy(new Error("Sentra response exceeds size limit"));
            return;
          }
          chunks.push(chunk);
        });
        res.on("error", reject);
        res.on("end", () => {
          try { resolve(JSON.parse(Buffer.concat(chunks, size).toString("utf8"))); }
          catch (error) { reject(error); }
        });
      });
      const deadline = setTimeout(() => req.destroy(new Error("Sentra request timed out")), 30000);
      req.on("close", () => clearTimeout(deadline));
      req.on("error", reject);
      req.end(body);
    });
  }

  organization() { return this.#send("/v1/organization"); }
  assets(team, project, after = "") {
    return this.#send(this.#base(team, project) + "?" + new URLSearchParams({after}));
  }
  scans(team, project, asset, after = "") {
    return this.#send(this.#base(team, project, asset) + "?" + new URLSearchParams({after}));
  }
  upload(team, project, asset, report, attestation) {
    return this.#send(this.#base(team, project, asset), "POST", report, attestation);
  }
  findings(team, project, asset, scan, kind = "", after = 0) {
    return this.#send(this.#base(team, project, asset, scan) + "/findings?" + new URLSearchParams({kind, after}));
  }
}
