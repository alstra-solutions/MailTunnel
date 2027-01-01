// A refusal whose reason is safe to show to the authenticated sender. The
// message starts with an RFC 3463 status code.
export class Refusal extends Error {
  constructor(responseCode, message, fields) {
    super(message.replace(/[^\x20-\x7e]/g, "?").slice(0, 400));
    Object.assign(this, { responseCode }, fields);
  }
  get detail() {
    return this.message.replace(/^[245]\.\d+\.\d+ /, "");
  }
}
