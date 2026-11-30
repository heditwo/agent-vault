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

- The relay writes the notification text itself. A caller sends only `data`, so it cannot show its own words on a phone.
- Each phone gets at most 30 pushes a minute.
- Answers do not go through the relay. The phone sends them to the broker over iroh.

## API

`POST /v1/push`

| Field | Use |
| --- | --- |
| `token` | The phone's APNs token, or a Live Activity token, in hexadecimal. |
| `environment` | `sandbox` for a development build, `production` for TestFlight and the App Store. |
| `type` | `alert` or `liveactivity`. |
| `event` | Live Activity: `start` (with the push-to-start token), `update` or `end`. |
| `data` | The encrypted request, base64, at most 3000 characters. |
| `stale` | Live Activity: unix seconds when the request expires. |
| `dismiss` | Live Activity end: unix seconds when the card goes away. Default: 4 seconds. |

| Status | Meaning |
| --- | --- |
| 200 | Apple accepted the push. |
| 400 | The request is not valid. |
| 410 | Apple does not know the token any more. Stop using it. |
| 429 | Too many pushes for this phone. |
| 502 | Apple refused the push. `reason` says why. |

## Deploy

```sh
bun install
bun test
npx wrangler deploy
npx wrangler secret put APNS_KEY < AuthKey_XXXXXXXXXX.p8
```

`wrangler.jsonc` has the team ID, the key ID, and the bundle ID of each environment: `sandbox` for a development build, `production` for TestFlight and the App Store. Change them for another Apple developer account.
