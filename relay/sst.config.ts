/// <reference path="./.sst/platform/config.d.ts" />

export default $config({
  app(input) {
    return {
      name: "agent-vault-relay",
      home: "cloudflare",
      removal: input?.stage === "production" ? "retain" : "remove",
      protect: input?.stage === "production",
    };
  },
  async run() {
    const production = $app.stage === "production";

    // The APNs key is a secret: see README.md.
    const apnsKey = new sst.Secret("ApnsKey");
    const apnsKeyBinding = new sst.Linkable("APNS_KEY", {
      properties: {},
      include: [sst.cloudflare.binding({ type: "secretTextBindings", properties: { text: apnsKey.value } })],
    });

    // 30 pushes a minute for each phone: a burst of requests, never a stream. 120 pushes a minute
    // from each sender address, whatever tokens it sends. Without both limits the relay sends nothing.
    const limiter = new sst.cloudflare.RateLimit("LIMITER", {
      namespaceId: production ? 1001 : 2001,
      limit: 30,
      period: "1 minute",
    });
    const senderLimiter = new sst.cloudflare.RateLimit("SENDER_LIMITER", {
      namespaceId: production ? 1002 : 2002,
      limit: 120,
      period: "1 minute",
    });

    const relay = new sst.cloudflare.Worker("Relay", {
      handler: "src/index.ts",
      url: true,
      compatibility: { date: "2026-11-01", flags: [] },
      environment: {
        TEAM_ID: "7Z5R3BPD67",
        APNS_KEY_ID: "XPXS84U8WU",
        // A development build from xtool: xtool adds a prefix to the bundle ID that it registers.
        BUNDLE_ID_SANDBOX: "XTL-A6AFE655.dev.heditwo.agentvault",
        // The TestFlight and App Store build.
        BUNDLE_ID_PRODUCTION: "dev.heditwo.agentvault",
      },
      link: [apnsKeyBinding, limiter, senderLimiter],
      transform: {
        worker: (args) => {
          // The brokers use https://agent-vault-relay.<subdomain>.workers.dev by default.
          if (production) args.scriptName = "agent-vault-relay";
          args.observability = { enabled: false };
        },
      },
    });

    return { url: relay.url };
  },
});
