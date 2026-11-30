// The push relay: the only place that holds the app's APNs key. A broker sends a phone's push
// token and a blob that only that phone can decrypt. The relay writes the notification itself,
// so a caller cannot show its own text, and it stores nothing.

export interface Env {
  APNS_KEY: string;
  APNS_KEY_ID: string;
  TEAM_ID: string;
  /** The app of each environment: a development build from xtool, and the TestFlight build. */
  BUNDLE_ID_SANDBOX: string;
  BUNDLE_ID_PRODUCTION: string;
  LIMITER?: { limit(options: { key: string }): Promise<{ success: boolean }> };
}

export type PushRequest = {
  token: string;
  environment: "sandbox" | "production";
  /** `notice`: a message from the broker, not a request. */
  type: "alert" | "notice" | "liveactivity";
  event?: "start" | "update" | "end";
  /** The encrypted request, base64. Only the phone has the key. */
  data: string;
  /** Unix seconds. Live Activity: when the request expires. */
  stale?: number;
  /** Unix seconds. Live Activity end: when the card leaves the lock screen. */
  dismiss?: number;
};

const MAX_DATA = 3000;
const TOKEN = /^[0-9a-f]{64,200}$/;
const BASE64 = /^[A-Za-z0-9+/=_-]+$/;
const HOSTS = { sandbox: "api.sandbox.push.apple.com", production: "api.push.apple.com" };

export function check(body: unknown): PushRequest | string {
  if (typeof body !== "object" || body === null) return "Send a JSON object.";
  const r = body as Record<string, unknown>;
  if (typeof r.token !== "string" || !TOKEN.test(r.token)) return "'token' is not an APNs token.";
  if (r.environment !== "sandbox" && r.environment !== "production") return "'environment' is sandbox or production.";
  if (r.type !== "alert" && r.type !== "notice" && r.type !== "liveactivity") {
    return "'type' is alert, notice or liveactivity.";
  }
  if (typeof r.data !== "string" || !BASE64.test(r.data) || r.data.length > MAX_DATA) {
    return `'data' is base64 of at most ${MAX_DATA} characters.`;
  }
  if (r.type === "liveactivity" && !["start", "update", "end"].includes(r.event as string)) {
    return "'event' is start, update or end.";
  }
  for (const field of ["stale", "dismiss"] as const) {
    if (r[field] !== undefined && !Number.isInteger(r[field])) return `'${field}' is unix seconds.`;
  }
  return r as PushRequest;
}

/** The APNs request. Only `data` comes from the caller, and only the phone can read it. */
export function apnsRequest(push: PushRequest, bundleId: string, now: number) {
  if (push.type === "alert") {
    return {
      headers: { "apns-push-type": "alert", "apns-topic": bundleId, "apns-priority": "10" },
      payload: {
        aps: {
          alert: { title: "Vault request", body: "Open to review the request." },
          sound: "default",
          category: "REQUEST",
          "mutable-content": 1,
          "interruption-level": "time-sensitive",
        },
        e: push.data,
      },
    };
  }
  if (push.type === "notice") {
    return {
      headers: { "apns-push-type": "alert", "apns-topic": bundleId, "apns-priority": "5" },
      payload: { aps: { alert: { title: "Agent Vault", body: "Open the app." }, "mutable-content": 1 }, e: push.data },
    };
  }
  const aps: Record<string, unknown> = {
    timestamp: now,
    event: push.event,
    "content-state": { e: push.data },
  };
  if (push.stale) aps["stale-date"] = push.stale;
  if (push.event === "start") {
    aps["attributes-type"] = "RequestAttributes";
    aps.attributes = {};
    aps.alert = { title: "Vault request", body: "An agent asks for access." };
    aps.sound = "default";
  }
  if (push.event === "end") aps["dismissal-date"] = push.dismiss ?? now + 4;
  return {
    headers: {
      "apns-push-type": "liveactivity",
      "apns-topic": `${bundleId}.push-type.liveactivity`,
      "apns-priority": push.event === "update" ? "5" : "10",
    },
    payload: { aps },
  };
}

const b64url = (bytes: ArrayBuffer | Uint8Array) =>
  btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

let cached: { jwt: string; made: number } | undefined;

/** APNs accepts a token for an hour and refuses one that changes more often than every 20 minutes. */
export async function providerToken(env: Env, now: number): Promise<string> {
  if (cached && now - cached.made < 50 * 60) return cached.jwt;
  const pem = env.APNS_KEY.replace(/-----[A-Z ]+-----/g, "").replace(/\s+/g, "");
  const der = Uint8Array.from(atob(pem), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey("pkcs8", der, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const head = b64url(new TextEncoder().encode(JSON.stringify({ alg: "ES256", kid: env.APNS_KEY_ID })));
  const claims = b64url(new TextEncoder().encode(JSON.stringify({ iss: env.TEAM_ID, iat: now })));
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, new TextEncoder().encode(`${head}.${claims}`));
  cached = { jwt: `${head}.${claims}.${b64url(signature)}`, made: now };
  return cached.jwt;
}

export function resetTokenCache() {
  cached = undefined;
}

const json = (status: number, body: unknown) => Response.json(body, { status, headers: { "cache-control": "no-store" } });

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/health") return json(200, { ok: true });
    if (url.pathname !== "/v1/push") return json(404, { error: "Not found." });
    if (request.method !== "POST") return json(405, { error: "Use POST." });
    const text = await request.text();
    if (text.length > 4096) return json(413, { error: "The body is larger than 4 KiB." });
    let body: unknown;
    try {
      body = JSON.parse(text);
    } catch {
      return json(400, { error: "Send a JSON object." });
    }
    const push = check(body);
    if (typeof push === "string") return json(400, { error: push });
    if (env.LIMITER && !(await env.LIMITER.limit({ key: push.token })).success) {
      return json(429, { error: "Too many pushes for this phone." });
    }

    const now = Math.floor(Date.now() / 1000);
    const bundleId = push.environment === "production" ? env.BUNDLE_ID_PRODUCTION : env.BUNDLE_ID_SANDBOX;
    const { headers, payload } = apnsRequest(push, bundleId, now);
    const answer = await fetch(`https://${HOSTS[push.environment]}/3/device/${push.token}`, {
      method: "POST",
      headers: { ...headers, authorization: `bearer ${await providerToken(env, now)}`, "content-type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (answer.ok) return json(200, { ok: true });
    const reason = ((await answer.json().catch(() => ({}))) as { reason?: string }).reason ?? "Unknown";
    // A token that Apple no longer knows: the broker should stop using it.
    const gone = answer.status === 410 || reason === "BadDeviceToken" || reason === "Unregistered";
    return json(gone ? 410 : 502, { error: `APNs refused the push: ${reason}.`, reason, gone });
  },
};
