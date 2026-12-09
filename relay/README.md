# Push relay

A Cloudflare Worker that sends push notifications and Live Activity updates to the iPhone app. It is the only place that holds the app's APNs key, so many people can run their own broker with one app build.

```mermaid
sequenceDiagram
    participant B as Broker
    participant R as Relay
    participant A as APNs
    participant P as iPhone
    P->>B: Push tokens and a public key (over iroh, at pairing)
    B->>R: POST /v1/push {token, data}
    R->>A: Push, with the APNs key
    A->>P: Notification or Live Activity
    Note over P: Only the phone can decrypt data
```

What the relay sees: the phone's push token, the broker's IP address, the time, and an encrypted blob. It does not see the site, the item, the reason or the answer, and it stores nothing.

- The relay writes all the text that iOS shows before the phone decrypts the push. A caller sends only `data`, so it cannot show its own words on a phone.
- The broker signs each push with its key, and the phone accepts only pushes from the broker that it is paired with. The relay does not check the signature.
- Answers do not go through the relay. The phone sends them to the broker over iroh.

## Unknown senders

The relay does not know who sends a push. Anyone who knows its address can call it. So:

- Each sender address (`cf-connecting-ip`) gets about 120 pushes a minute, whatever tokens it sends.
- Each phone token gets about 30 pushes a minute.
- The rate limits are approximate, and Cloudflare counts them separately in each of its locations. A sender that sends from many locations can go above 120 pushes a minute.
- If a rate limit binding is missing, the relay refuses every push with 503. `/health` answers 503 when a rate limit or the APNs key is missing.
- A body larger than 4 KiB is refused with 413. The relay stops reading it at that size.
- A push to a token that is not real costs Apple one refusal, and the sender gets 410 or 502.
- A sender that knows a phone's token can send pushes to it, but the phone shows only the relay's fixed text for a push that its broker did not sign.

Each request starts the Worker, also when the relay refuses it. The limits in the Worker do not stop these starts. Only a rule at the edge of Cloudflare can: a custom domain in a zone, with a WAF rate limiting rule.

## API

`POST /v1/push`

The request needs `Content-Type: application/json`. The relay refuses a request from a web page: a request with an `Origin` header or a `Sec-Fetch-Mode` header gets 403. A request with another content type gets 415.

| Field | Use |
| --- | --- |
| `token` | The phone's APNs token, or a Live Activity token, in hexadecimal. |
| `environment` | `sandbox` for a development build, `production` for TestFlight and the App Store. |
| `type` | `alert` (a request), `notice` (a message from the broker) or `liveactivity`. |
| `event` | Live Activity: `start` (with the push-to-start token), `update` or `end`. |
| `data` | The encrypted message, base64, at most 3000 characters. |
| `stale` | Live Activity: Unix seconds when the request expires. |
| `dismiss` | Live Activity end: Unix seconds when the card goes away. Default: 4 seconds. |
| `expires` | Optional, all types: Unix seconds after which Apple does not deliver the push (`apns-expiration`). |

`stale`, `dismiss` and `expires` take Unix seconds from 0 to 7 days after now. The relay refuses other values with 400. `expires` also refuses a time in the past.

| Push | What iOS shows before the phone decrypts | Payload |
| --- | --- | --- |
| `alert` | "Vault request", "Open to review the request." | `e`: `data`, `k`: `alert` |
| `notice` | "Agent Vault", "Open the app." | `e`: `data`, `k`: `notice` |
| `liveactivity` `start` | "Vault request", "An agent asks for access." | `content-state.e`: `data` |
| `liveactivity` `update`, `end` | Nothing | `content-state.e`: `data` |

`k` tells the phone which kind the broker signed. A wrong `k` makes the phone refuse the push. The app adds the Approve and Deny buttons after it verified the push. A push that the broker did not sign has no buttons.

| Status | Meaning |
| --- | --- |
| 200 | Apple accepted the push. |
| 400 | The request is not valid. |
| 403 | A web page sent the request: it has an `Origin` or a `Sec-Fetch-Mode` header. |
| 410 | Apple does not know the token any more. Stop using it. |
| 413 | The body is larger than 4 KiB. |
| 415 | The request is not `application/json`. |
| 429 | Too many pushes for this phone, or from this address. |
| 502 | Apple refused the push. `reason` says why. |
| 503 | The relay has no rate limit binding. It sends no pushes. |

`GET /health` answers 200 with `{ok: true}` when the relay can send a push. It answers 503 with `{ok: false}` when a rate limit or the APNs key is missing.

## Deploy

SST deploys the relay. `sst.config.ts` has all of the Worker: the team ID, the key ID, the bundle ID of each environment (`sandbox` for a development build, `production` for TestFlight and the App Store), the two rate limits (`LIMITER` for each token, `SENDER_LIMITER` for each sender address) and the APNs key secret. Change the IDs for another Apple developer account. SST keeps its state in your Cloudflare account.

The `relay` workflow (`.github/workflows/relay.yml`) deploys the `production` stage at each push to main that changes `relay/`. Its Cloudflare token is in the `relay` GitHub environment, and only the deploy step gets it. On GitHub Free, a private repository does not enforce the environment's rule that only main can deploy, so a person who can push to this repository can get the token. The token can edit Workers Scripts and R2 in this account, and nothing more.

To deploy from your computer, set `CLOUDFLARE_API_TOKEN` (with the same permissions) and `CLOUDFLARE_DEFAULT_ACCOUNT_ID`.

```sh
bun install --frozen-lockfile
bunx tsc --noEmit
bunx sst secret set ApnsKey --stage production < AuthKey_XXXXXXXXXX.p8
bun run diff
bun run deploy
```

The `production` stage deploys the Worker `agent-vault-relay`, which is the default relay of the broker. Other stages deploy a Worker with a generated name. All stages that are not `production` use the same two rate limit namespaces, so their limits count together. Use `bunx sst remove --stage <stage>` to remove a stage. The `production` stage is protected.
