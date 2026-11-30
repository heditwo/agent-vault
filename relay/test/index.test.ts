import { afterEach, beforeAll, describe, expect, mock, test } from "bun:test";

import worker, { apnsRequest, check, type Env, providerToken, resetTokenCache } from "../src/index";

const TOKEN = "a".repeat(64);
let env: Env;
let publicKey: CryptoKey;

beforeAll(async () => {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  publicKey = pair.publicKey;
  const der = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
  const pem = `-----BEGIN PRIVATE KEY-----\n${btoa(String.fromCharCode(...der))}\n-----END PRIVATE KEY-----`;
  env = {
    APNS_KEY: pem,
    APNS_KEY_ID: "KEY1234567",
    TEAM_ID: "TEAM123456",
    BUNDLE_ID_SANDBOX: "XTL-1.dev.example.vault",
    BUNDLE_ID_PRODUCTION: "dev.example.vault",
  };
});

afterEach(() => {
  resetTokenCache();
  mock.restore();
});

const push = (body: unknown) =>
  worker.fetch(new Request("https://relay.test/v1/push", { method: "POST", body: JSON.stringify(body) }), env);

describe("check", () => {
  test("accepts an alert and a live activity", () => {
    expect(check({ token: TOKEN, environment: "sandbox", type: "alert", data: "YWJj" })).toBeObject();
    expect(check({ token: TOKEN, environment: "sandbox", type: "notice", data: "YWJj" })).toBeObject();
    expect(check({ token: TOKEN, environment: "production", type: "liveactivity", event: "start", data: "YWJj", stale: 5 }))
      .toBeObject();
  });

  test("refuses what it cannot send safely", () => {
    for (const bad of [
      null,
      { token: "nothex", environment: "sandbox", type: "alert", data: "YWJj" },
      { token: TOKEN, environment: "test", type: "alert", data: "YWJj" },
      { token: TOKEN, environment: "sandbox", type: "background", data: "YWJj" },
      { token: TOKEN, environment: "sandbox", type: "alert", data: "<b>hi</b>" },
      { token: TOKEN, environment: "sandbox", type: "alert", data: "a".repeat(3001) },
      { token: TOKEN, environment: "sandbox", type: "liveactivity", data: "YWJj" },
      { token: TOKEN, environment: "sandbox", type: "liveactivity", event: "start", data: "YWJj", stale: "soon" },
    ]) {
      expect(typeof check(bad)).toBe("string");
    }
  });
});

describe("apnsRequest", () => {
  test("an alert has fixed words and only the blob from the caller", () => {
    const r = apnsRequest({ token: TOKEN, environment: "sandbox", type: "alert", data: "YWJj" }, "dev.example.vault", 100);
    expect(r.headers["apns-topic"]).toBe("dev.example.vault");
    expect(r.payload).toEqual({
      aps: {
        alert: { title: "Vault request", body: "Open to review the request." },
        sound: "default",
        category: "REQUEST",
        "mutable-content": 1,
        "interruption-level": "time-sensitive",
      },
      e: "YWJj",
    });
  });

  test("a notice has its own fixed words and no request actions", () => {
    const r = apnsRequest({ token: TOKEN, environment: "sandbox", type: "notice", data: "YWJj" }, "x", 100);
    expect(r.payload).toEqual({ aps: { alert: { title: "Agent Vault", body: "Open the app." }, "mutable-content": 1 }, e: "YWJj" });
  });

  test("a live activity starts, updates and ends on its own topic", () => {
    const base = { token: TOKEN, environment: "sandbox", type: "liveactivity", data: "YWJj" } as const;
    const start = apnsRequest({ ...base, event: "start", stale: 280 }, "dev.example.vault", 100);
    expect(start.headers["apns-topic"]).toBe("dev.example.vault.push-type.liveactivity");
    expect(start.payload.aps).toMatchObject({
      event: "start",
      timestamp: 100,
      "stale-date": 280,
      "attributes-type": "RequestAttributes",
      "content-state": { e: "YWJj" },
    });
    expect(apnsRequest({ ...base, event: "update" }, "x", 100).headers["apns-priority"]).toBe("5");
    expect(apnsRequest({ ...base, event: "end" }, "x", 100).payload.aps["dismissal-date"]).toBe(104);
  });
});

test("the provider token is an ES256 JWT that Apple can check, and it is reused", async () => {
  const jwt = await providerToken(env, 1000);
  const [head, claims, signature] = jwt.split(".");
  const decode = (part: string) => JSON.parse(atob(part.replace(/-/g, "+").replace(/_/g, "/")));
  expect(decode(head)).toEqual({ alg: "ES256", kid: "KEY1234567" });
  expect(decode(claims)).toEqual({ iss: "TEAM123456", iat: 1000 });
  const raw = Uint8Array.from(atob(signature.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
  const valid = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    publicKey,
    raw,
    new TextEncoder().encode(`${head}.${claims}`),
  );
  expect(valid).toBeTrue();
  expect(await providerToken(env, 1000 + 49 * 60)).toBe(jwt);
  expect(await providerToken(env, 1000 + 51 * 60)).not.toBe(jwt);
});

describe("fetch", () => {
  test("forwards to the right APNs host with the key", async () => {
    const sent: Request[] = [];
    globalThis.fetch = mock(async (input: RequestInfo | URL, init?: RequestInit) => {
      sent.push(new Request(input, init));
      return new Response(null, { status: 200 });
    }) as typeof fetch;
    const answer = await push({ token: TOKEN, environment: "production", type: "alert", data: "YWJj" });
    expect(answer.status).toBe(200);
    expect(sent[0].url).toBe(`https://api.push.apple.com/3/device/${TOKEN}`);
    expect(sent[0].headers.get("apns-topic")).toBe("dev.example.vault");
    expect(sent[0].headers.get("authorization")).toStartWith("bearer ");
  });

  test("tells the broker when a token is gone", async () => {
    globalThis.fetch = mock(async () => Response.json({ reason: "Unregistered" }, { status: 410 })) as typeof fetch;
    const answer = await push({ token: TOKEN, environment: "sandbox", type: "alert", data: "YWJj" });
    expect(answer.status).toBe(410);
    expect(await answer.json()).toMatchObject({ gone: true, reason: "Unregistered" });
  });

  test("refuses bad requests, other paths, and phones over the limit", async () => {
    expect((await push({ token: "x" })).status).toBe(400);
    expect((await worker.fetch(new Request("https://relay.test/other"), env)).status).toBe(404);
    expect((await worker.fetch(new Request("https://relay.test/v1/push"), env)).status).toBe(405);
    env.LIMITER = { limit: async () => ({ success: false }) };
    expect((await push({ token: TOKEN, environment: "sandbox", type: "alert", data: "YWJj" })).status).toBe(429);
    env.LIMITER = undefined;
  });
});
