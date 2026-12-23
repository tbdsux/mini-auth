import assert from "node:assert/strict";
import type { IncomingMessage } from "node:http";
import { test } from "node:test";
import { verifyOrigin } from "./index.ts";

// Compile-time only: Node's own request type is accepted without a cast.
verifyOrigin satisfies (request: IncomingMessage) => boolean;

const url = "https://bank.example/transfer";

function post(headers: Record<string, string>, method = "POST"): Request {
  return new Request(url, { method, headers });
}

/** Shaped like Node's (and Express's) request: a relative `url` and a plain header object. */
function nodePost(headers: Record<string, string | string[]>) {
  return { method: "POST", url: "/transfer", headers };
}

test("safe methods pass from any origin", () => {
  for (const method of ["GET", "HEAD", "OPTIONS"]) {
    assert.ok(verifyOrigin(post({ "sec-fetch-site": "cross-site", origin: "https://evil.example" }, method)));
  }
});

test("Sec-Fetch-Site: same-origin and user navigations pass, same-site and cross-site fail", () => {
  assert.ok(verifyOrigin(post({ "sec-fetch-site": "same-origin" })));
  assert.ok(verifyOrigin(post({ "sec-fetch-site": "none" })));
  // A sibling subdomain is same-site, and SameSite cookies would still be sent from it.
  assert.equal(verifyOrigin(post({ "sec-fetch-site": "same-site", origin: "https://blog.bank.example" })), false);
  assert.equal(verifyOrigin(post({ "sec-fetch-site": "cross-site", origin: "https://evil.example" })), false);

  for (const method of ["PUT", "PATCH", "DELETE", "patch"]) {
    assert.equal(verifyOrigin(post({ "sec-fetch-site": "cross-site" }, method)), false, method);
  }

  // Sec-Fetch-Site decides even when Origin claims to match.
  assert.equal(verifyOrigin(post({ "sec-fetch-site": "cross-site", origin: "https://bank.example" })), false);
});

test("without Sec-Fetch-Site, Origin must match the request's host", () => {
  assert.ok(verifyOrigin(post({ origin: "https://bank.example" })));
  // Behind a proxy that terminates TLS the app sees http; the host still matches.
  assert.ok(
    verifyOrigin(
      new Request("http://bank.example/transfer", { method: "POST", headers: { origin: "https://bank.example" } }),
    ),
  );
  assert.equal(verifyOrigin(post({ origin: "https://evil.example" })), false);
  assert.equal(verifyOrigin(post({ origin: "https://bank.example:8443" })), false);
  // Sandboxed iframes and some redirects send "null".
  assert.equal(verifyOrigin(post({ origin: "null" })), false);
});

test("requests with neither header are not from a browser and pass", () => {
  assert.ok(verifyOrigin(post({})));
});

test("trusted origins pass, compared by exact origin", () => {
  const options = { trustedOrigins: ["https://app.bank.example/"] };

  assert.ok(verifyOrigin(post({ "sec-fetch-site": "same-site", origin: "https://app.bank.example" }), options));
  assert.ok(verifyOrigin(post({ origin: "https://app.bank.example" }), options));
  assert.equal(
    verifyOrigin(post({ "sec-fetch-site": "same-site", origin: "http://app.bank.example" }), options),
    false,
  );
  assert.equal(verifyOrigin(post({ "sec-fetch-site": "cross-site" }), options), false);
  assert.throws(() => verifyOrigin(post({}), { trustedOrigins: ["app.bank.example"] }), TypeError);

  // Their origin is "null", so trusting them would trust every sandboxed iframe.
  for (const entry of ["file:///x", "chrome-extension://abc", "data:,x"]) {
    assert.throws(() => verifyOrigin(post({ origin: "null" }), { trustedOrigins: [entry] }), TypeError, entry);
  }
});

test("Node and Express requests: plain header objects, host from the Host header", () => {
  assert.ok(verifyOrigin(nodePost({ host: "bank.example", "sec-fetch-site": "same-origin" })));
  assert.ok(verifyOrigin(nodePost({ host: "bank.example", origin: "https://bank.example" })));
  assert.equal(verifyOrigin(nodePost({ host: "bank.example", origin: "https://evil.example" })), false);
  assert.equal(verifyOrigin(nodePost({ origin: "https://bank.example" })), false);
  assert.equal(verifyOrigin(nodePost({ host: "bank.example", "sec-fetch-site": ["cross-site"] })), false);
  // A client-sent header named "get" must not be mistaken for Headers.get.
  assert.equal(verifyOrigin(nodePost({ host: "bank.example", get: "x", "sec-fetch-site": "cross-site" })), false);
});

test("without Sec-Fetch-Site, the host matches with its default port or in another letter case", () => {
  // nginx's `proxy_set_header Host $host:$server_port` sends the port along.
  for (const host of ["bank.example:443", "Bank.Example"]) {
    assert.ok(verifyOrigin(nodePost({ host, origin: "https://bank.example" })), host);
    assert.ok(
      verifyOrigin(
        new Request(`http://${host}/transfer`, { method: "POST", headers: { origin: "https://bank.example" } }),
      ),
      host,
    );
  }

  assert.ok(verifyOrigin(nodePost({ host: "localhost:3000", origin: "http://localhost:3000" })));
  // Port 80 is not https's default, so it is another origin.
  assert.equal(verifyOrigin(nodePost({ host: "bank.example:80", origin: "https://bank.example" })), false);
  assert.equal(verifyOrigin(nodePost({ host: "bank.example:8443", origin: "https://bank.example" })), false);
});

test("without Sec-Fetch-Site, only http and https origins can match", () => {
  assert.equal(verifyOrigin(nodePost({ host: "", origin: "file:///x" })), false);
  assert.equal(verifyOrigin(nodePost({ host: "localhost", origin: "capacitor://localhost" })), false);
  assert.equal(verifyOrigin(nodePost({ host: "", origin: "https://bank.example" })), false);
});
