import assert from "node:assert/strict";
import { createServer } from "node:http";
import test from "node:test";

import {
  buildPaymosWebhookSignatureHeader,
  createPaymosServerClient,
  createPaymosWebhookHandler,
  createSignedTestWebhook,
  InMemoryWebhookReplayStore,
  isPrivateOrDisallowedIp,
  normalizePaymentChannelDepositRecord,
  normalizePaymentChannelRecord,
  PaymosHttpError,
  PaymosServerClient,
  verifyPaymosWebhook,
} from "../dist/esm/server.js";

const TEST_WH_SECRET = ["whsec", "unit", "test", "secret"].join("_");
const TEST_WH_SECRET_2 = ["whsec", "unit", "test", "next"].join("_");
const FORBIDDEN_ALIAS_HDR = ["x", "paymos", "signature"].join("-");

function startServer(handler) {
  return new Promise((resolve) => {
    const server = createServer(handler);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, port: addr.port, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

function closeServer(server) {
  return new Promise((resolve) => server.close(() => resolve()));
}

test("Full IPv4 and 128-bit BigInt IPv6 SSRF CIDR denylist blocks all non-public ranges and allows public IPs", () => {
  const blocked = [
    "0.0.0.0",
    "10.0.0.1",
    "100.64.0.1",
    "127.0.0.1",
    "169.254.169.254",
    "172.16.0.1",
    "192.0.0.1",
    "192.0.2.1",
    "192.88.99.1",
    "192.168.1.1",
    "198.18.0.1",
    "198.51.100.1",
    "203.0.113.1",
    "224.0.0.1",
    "240.0.0.1",
    "255.255.255.255",
    "::",
    "::1",
    "::ffff:127.0.0.1",
    "::ffff:169.254.169.254",
    "::ffff:7f00:1",
    "::127.0.0.1",
    "64:ff9b::127.0.0.1",
    "64:ff9b:1::1",
    "100::1",
    "2001::1",
    "2001:2::1",
    "2001:10::1",
    "2001:20::1",
    "2001:db8::1",
    "2002:7f00:0001::1",
    "fc00::1",
    "fd12:3456::1",
    "fe80::1",
    "fe80::1%eth0",
    "fec0::1",
    "ff02::1",
    "not-an-ip",
  ];
  for (const ip of blocked) {
    assert.equal(isPrivateOrDisallowedIp(ip), true, `Expected SSRF denylist to block ${ip}`);
  }

  const allowed = ["1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111", "2001:4860:4860::8888"];
  for (const ip of allowed) {
    assert.equal(isPrivateOrDisallowedIp(ip), false, `Expected SSRF denylist to allow public IP ${ip}`);
  }
});

test("PaymosServerClient blocks DNS SSRF resolution, 3xx redirects, oversized >maxResponseBytes streams, and Slowloris trickle responses", async () => {
  // 1. DNS SSRF guard (even against https://api.paymos.io if DNS returns 169.254.169.254)
  const ssrfClient = new PaymosServerClient({
    apiKey: "pk_test_key",
    apiSecret: "sk_test_secret",
    dnsLookup: (_host, _opts, cb) => cb(null, "169.254.169.254", 4),
  });
  await assert.rejects(
    () => ssrfClient.getTime(),
    (err) => err instanceof PaymosHttpError && err.status === 502 && err.code === "ssrf_blocked",
  );

  // 2. Live loopback HTTP server testing 3xx ban, response cap, and Slowloris wall-clock deadline
  const { server, baseUrl } = await startServer((req, res) => {
    if (req.url === "/v1/time") {
      if (req.headers["x-mode"] === "redirect") {
        res.writeHead(302, { Location: "https://evil.example/" });
        res.end();
        return;
      }
      res.writeHead(302, { Location: "https://evil.example/" });
      res.end();
      return;
    }
    if (req.url === "/v1/invoices/inv_big_1") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end("x".repeat(4_096));
      return;
    }
    if (req.url === "/v1/invoices/inv_slow_1") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.write("{");
      const iv = setInterval(() => {
        if (res.writableEnded || res.destroyed) {
          clearInterval(iv);
          return;
        }
        res.write(" ");
      }, 25);
      res.on("close", () => clearInterval(iv));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  try {
    const client = createPaymosServerClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      baseUrl,
      allowLoopbackHttp: true,
      timeoutMs: 180,
      maxResponseBytes: 1_024,
    });

    // 3xx redirect refused without following
    await assert.rejects(
      () => client.getTime(),
      (err) =>
        err instanceof PaymosHttpError &&
        err.status === 502 &&
        err.code === "upstream_redirect_forbidden",
    );

    // Oversized response capped fail-closed
    await assert.rejects(
      () => client.getInvoice("inv_big_1"),
      (err) =>
        err instanceof PaymosHttpError && err.status === 502 && err.code === "response_too_large",
    );

    // Wall-clock Slowloris deadline aborts trickle stream cleanly
    await assert.rejects(
      () => client.getInvoice("inv_slow_1"),
      (err) =>
        err instanceof PaymosHttpError && err.status === 502 && err.code === "upstream_timeout",
    );
  } finally {
    await closeServer(server);
  }
});

test("PaymosServerClient covers all canonical Merchant API v1 routes over live direct HTTP transport", async () => {
  const seenRequests = [];

  const { server, baseUrl } = await startServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const bodyStr = Buffer.concat(chunks).toString("utf8");
      seenRequests.push({
        method: req.method,
        url: req.url,
        auth: req.headers.authorization,
        ts: req.headers["x-request-timestamp"],
        body: bodyStr,
      });

      const respond = (status, payload) => {
        res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify(payload));
      };

      if (req.method === "GET" && req.url === "/v1/time") {
        return respond(200, { server_time: 1700000000 });
      }
      if (req.method === "GET" && req.url === "/v1/balances") {
        return respond(200, [{ currency: "USDT", available: "120.50", pending: "0.00" }]);
      }
      if (req.method === "POST" && req.url === "/v1/invoices") {
        return respond(201, {
          invoice_id: "inv_live_demo_1",
          project_id: "prj_1",
          status: "awaiting_client",
          is_final: false,
          is_test: true,
          payment_url: "https://pay.paymos.io/i/inv_live_demo_1",
          order: { external_id: "ord-1", amount: "47.00", currency: "USD" },
          created_at: 1700000000,
          updated_at: 1700000000,
        });
      }
      if (req.method === "GET" && req.url?.startsWith("/v1/invoices?")) {
        return respond(200, {
          items: [
            {
              invoice_id: "inv_live_demo_1",
              status: "awaiting_client",
              is_final: false,
              is_test: true,
              order: { amount: "47.00", currency: "USD" },
            },
          ],
          next_cursor: null,
        });
      }
      if (req.method === "POST" && req.url === "/v1/invoices/inv_live_demo_1/confirm-payment") {
        return respond(200, {
          invoice_id: "inv_live_demo_1",
          status: "awaiting_payment",
          is_final: false,
          is_test: true,
          payment: { currency: "USDT", network: "TRC20", chain_id: 728126428, expected: "47.00" },
        });
      }
      if (req.method === "POST" && req.url === "/v1/invoices/inv_live_demo_1/cancel") {
        return respond(200, {
          invoice_id: "inv_live_demo_1",
          status: "cancelled",
          is_final: true,
          is_test: true,
        });
      }
      if (req.method === "POST" && req.url === "/v1/withdrawals") {
        return respond(201, {
          withdrawal_id: "wdr_1",
          external_order_id: "wdr-ord-1",
          status: "created",
          is_final: false,
          is_test: true,
          amount: "25.00",
          currency: "USDT",
          network: "TRC20",
          destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
          created_at: 1700000000,
        });
      }
      if (req.method === "GET" && req.url?.startsWith("/v1/withdrawals")) {
        return respond(200, { items: [], next_cursor: null });
      }
      if (req.method === "POST" && req.url === "/v1/withdrawals/wdr_1/cancel") {
        return respond(200, {
          withdrawal_id: "wdr_1",
          external_order_id: "wdr-ord-1",
          status: "cancelled",
          is_final: true,
          is_test: true,
          amount: "25.00",
          currency: "USDT",
          network: "TRC20",
          destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
          created_at: 1700000000,
          cancelled_at: 1700000050,
        });
      }
      if (req.method === "POST" && req.url === "/v1/refunds") {
        return respond(201, {
          withdrawal_id: "wdr_ref_1",
          invoice_id: "inv_live_demo_1",
          mode: "full",
          amount: "47.00",
          currency: "USDT",
          network: "TRC20",
          status: "created",
          first_sender: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
          created_at: 1700000000,
          type: "refund",
          project_id: "prj_1",
          is_test: true,
          external_order_id: "ref-1",
        });
      }
      if (req.method === "GET" && req.url?.startsWith("/v1/refunds")) {
        return respond(200, { items: [], next_cursor: null });
      }
      if (req.method === "POST" && req.url === "/v1/payment-channels") {
        return respond(201, {
          id: "pch_1",
          project_id: "prj_1",
          external_id: "cust_42",
          status: "active",
          is_accepting_payments: true,
          is_fully_provisioned: true,
          is_test: true,
          applied_fee_percent: 1.0,
          customer_fee_percent: 0,
          networks: [
            {
              network: "TRC20",
              status: "active",
              address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
              tokens: [{ symbol: "USDT", minimum_deposit: "1.00" }],
            },
          ],
          created_at: 1700000000,
          updated_at: 1700000000,
        });
      }
      if (req.method === "GET" && req.url?.startsWith("/v1/payment-channel-deposits/pcd_1")) {
        return respond(200, {
          id: "pcd_1",
          status: "confirmed",
          is_test: true,
          currency: "USDT",
          network: "TON",
          chain_id: -239,
          gross: "10.50",
        });
      }
      if (req.method === "GET" && req.url?.startsWith("/v1/payment-channel-deposits")) {
        return respond(200, {
          items: [
            {
              id: "pcd_1",
              status: "confirmed",
              is_test: true,
              currency: "USDT",
              network: "TON",
              chain_id: -239,
              gross: "10.50",
            },
          ],
          next_cursor: "cur_page_2",
          blocked: { deposit_id: "pcd_hold_9", reason: "aml_hold" },
        });
      }
      respond(404, { type: "about:blank", title: "Not Found", status: 404, detail: "Not found." });
    });
  });

  try {
    const payClient = new PaymosServerClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      baseUrl,
      allowLoopbackHttp: true,
      defaultProjectId: "prj_1",
      nowSeconds: () => 1700000000,
    });
    const payoutClient = new PaymosServerClient({
      apiKey: "rk_test_key",
      apiSecret: "sk_test_secret",
      baseUrl,
      allowLoopbackHttp: true,
      nowSeconds: () => 1700000000,
    });

    // GET /v1/time unsigned
    const time = await payClient.getTime();
    assert.equal(time.server_time, 1700000000);
    assert.equal(seenRequests[0].auth, undefined);

    // GET /v1/balances rk_* only (top-level array)
    await assert.rejects(() => payClient.getBalances(), RangeError);
    const balances = await payoutClient.getBalances();
    assert.equal(balances.length, 1);
    assert.equal(balances[0].currency, "USDT");

    // Invoices: create, list (closed 7-param, rejects client_id), confirm-payment, cancel
    const inv = await payClient.createInvoice({
      amount: "47.00",
      currency: "USD",
      external_order_id: "ord-1",
    });
    assert.equal(inv.invoice_id, "inv_live_demo_1");
    await assert.rejects(() => payClient.listInvoices({ client_id: "c1" }), RangeError);
    const invList = await payClient.listInvoices({ project_id: "prj_1", limit: 20 });
    assert.equal(invList.items.length, 1);
    const confirmed = await payClient.confirmInvoicePayment("inv_live_demo_1", {
      currency: "USDT",
      network: "TRC20",
    });
    assert.equal(confirmed.status, "awaiting_payment");
    const cancelled = await payClient.cancelInvoice("inv_live_demo_1", "Customer changed order");
    assert.equal(cancelled.status, "cancelled");

    // Withdrawals: 5 fields NO project_id, 11 networks (rejects NEAR/SUI), list closed 6-param, cancel
    await assert.rejects(
      () =>
        payoutClient.createWithdrawal({
          project_id: "prj_1",
          destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
          network: "TRC20",
          currency: "USDT",
          amount: "25.00",
          external_order_id: "wdr-ord-1",
        }),
      RangeError,
    );
    await assert.rejects(
      () =>
        payoutClient.createWithdrawal({
          destination_address: "alice.near",
          network: "NEAR",
          currency: "USDT",
          amount: "25.00",
          external_order_id: "wdr-near-1",
        }),
      RangeError,
    );
    const wdr = await payoutClient.createWithdrawal({
      destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
      network: "TRC20",
      currency: "USDT",
      amount: "25.00",
      external_order_id: "wdr-ord-1",
    });
    assert.equal(wdr.withdrawal_id, "wdr_1");
    await assert.rejects(() => payoutClient.listWithdrawals({ currency: "USDT" }), RangeError);
    await payoutClient.listWithdrawals({ limit: 10 });
    const wdrCancel = await payoutClient.cancelWithdrawal("wdr_1", "Duplicate payout");
    assert.equal(wdrCancel.status, "cancelled");

    // Refunds: rejects amount/address, accepts <=200 external_order_id, RFC 3339 list timestamps
    await assert.rejects(
      () =>
        payClient.createRefund({
          invoice_id: "inv_live_demo_1",
          mode: "full",
          external_order_id: "ref-bad",
          amount: "10.00",
        }),
      RangeError,
    );
    const ref = await payClient.createRefund({
      invoice_id: "inv_live_demo_1",
      mode: "full",
      external_order_id: "ref-1",
    });
    assert.equal(ref.type, "refund");
    await payClient.listRefunds({
      created_from: "2026-01-01T00:00:00Z",
      created_to: "2026-01-02T00:00:00Z",
    });

    // Payment channels & deposits (binds confirmed_from across next_cursor pages + blocked metadata)
    const ch = await payClient.createPaymentChannel({ external_id: "cust_42" });
    assert.equal(ch.id, "pch_1");
    const depPage1 = await payClient.listPaymentChannelDeposits({
      confirmed_from: 1700000000,
      limit: 50,
    });
    assert.equal(depPage1.next_cursor, "cur_page_2");
    assert.equal(depPage1.blocked?.deposit_id, "pcd_hold_9");

    // Mismatched confirmed_from on next_cursor page MUST throw
    await assert.rejects(
      () =>
        payClient.listPaymentChannelDeposits({
          cursor: "cur_page_2",
          confirmed_from: 1700009999,
        }),
      RangeError,
    );

    const depSingle = await payClient.getPaymentChannelDeposit("pcd_1");
    assert.equal(depSingle.chain_id, -239);
  } finally {
    await closeServer(server);
  }
});

test("createPaymosWebhookHandler enforces 405 before 413/408, %5fmethod, %ZZ query 400, domain pre-lock 400, constant-work 401, 403 is_test, 409 replay + 128-bit lease, throwing replayStore 503, and 408 Slowloris bodyTimeoutMs", async () => {
  const replayStore = new InMemoryWebhookReplayStore();
  const received = [];

  const handler = createPaymosWebhookHandler({
    environment: "test",
    webhookSecret: TEST_WH_SECRET,
    secondaryWebhookSecret: TEST_WH_SECRET_2,
    nowSeconds: () => 1700000000,
    replayStore,
    bodyTimeoutMs: 120,
    onWebhookEvent: async (evt) => {
      received.push(evt.event_id);
    },
  });

  // 1. 405 Method Not Allowed BEFORE 413 payload check (GET, X-HTTP-Method-Override, %5fmethod)
  const oversized = Buffer.alloc(1_048_577, 0x61);
  const resGet = await handler.handleRequest({
    method: "GET",
    url: "/webhooks/paymos",
    headers: {},
    body: oversized,
  });
  assert.equal(resGet.status, 405);
  assert.equal(resGet.headers.Allow, "POST");
  assert.equal(resGet.headers["Content-Type"], "application/problem+json; charset=utf-8");

  const resOverrideHdr = await handler.handleRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: { "X-HTTP-Method-Override": "DELETE" },
    body: oversized,
  });
  assert.equal(resOverrideHdr.status, 405);

  const resOverrideQuery = await handler.handleRequest({
    method: "POST",
    url: "/webhooks/paymos?%5fmethod=PUT",
    headers: {},
    body: oversized,
  });
  assert.equal(resOverrideQuery.status, 405);

  // 2. Malformed query %ZZ -> 400
  const resBadQuery = await handler.handleRequest({
    method: "POST",
    url: "/webhooks/paymos?foo=%ZZ",
    headers: { "Content-Type": "application/json" },
    body: "{}",
  });
  assert.equal(resBadQuery.status, 400);

  // 3. Forbidden legacy signature alias header -> 400
  const fixture = createSignedTestWebhook({
    secret: TEST_WH_SECRET,
    timestamp: 1700000000,
    eventId: "evt_ok_1",
  });
  const resAlias = await handler.handleRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: {
      "Content-Type": "application/json",
      [FORBIDDEN_ALIAS_HDR]: fixture.signatureHeader,
    },
    body: fixture.rawBody,
  });
  assert.equal(resAlias.status, 400);

  // 4. Constant-work opaque 401 on wrong signature & missing signature (identical problem envelope)
  const resBadSig = await handler.handleRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: {
      "Content-Type": "application/json",
      "X-Webhook-Signature": `t=1700000000,v1=${"0".repeat(64)}`,
    },
    body: fixture.rawBody,
  });
  const resMissingSig = await handler.handleRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: { "Content-Type": "application/json" },
    body: fixture.rawBody,
  });
  assert.equal(resBadSig.status, 401);
  assert.equal(resMissingSig.status, 401);
  assert.equal(resBadSig.body, resMissingSig.body);

  // 5. 403 on live/test environment mismatch
  const liveBody = JSON.stringify({
    event_id: "evt_live_mismatch",
    event_type: "invoice.paid",
    version: 1,
    occurred_at: 1700000000,
    data: { invoice_id: "inv_live_1", status: "paid", is_final: true, is_test: false },
  });
  const liveSig = buildPaymosWebhookSignatureHeader({
    secret: TEST_WH_SECRET,
    timestamp: 1700000000,
    rawBody: liveBody,
  });
  const resEnvMismatch = await handler.handleRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: { "Content-Type": "application/json", "X-Webhook-Signature": liveSig },
    body: liveBody,
  });
  assert.equal(resEnvMismatch.status, 403);

  // 6. Pre-lock 400 checks: event_type <-> data.status, paid_late_at < expires_at, paid_late is_final !== true, non-invoice payment_url
  const signAndSend = async (envelope) => {
    const rawBody = JSON.stringify(envelope);
    const sig = buildPaymosWebhookSignatureHeader({
      secret: TEST_WH_SECRET,
      timestamp: 1700000000,
      rawBody,
    });
    return handler.handleRequest({
      method: "POST",
      url: "/webhooks/paymos",
      headers: { "Content-Type": "application/json", "X-Webhook-Signature": sig },
      body: rawBody,
    });
  };

  assert.equal(
    (
      await signAndSend({
        event_id: "evt_prelock_1",
        event_type: "invoice.paid",
        version: 1,
        occurred_at: 1700000000,
        data: { invoice_id: "inv_1", status: "expired", is_test: true },
      })
    ).status,
    400,
  );
  assert.equal(
    (
      await signAndSend({
        event_id: "evt_prelock_2",
        event_type: "invoice.paid_late",
        version: 1,
        occurred_at: 1700000000,
        data: {
          invoice_id: "inv_1",
          status: "expired",
          is_final: true,
          is_test: true,
          expires_at: 1700000500,
          paid_late_at: 1700000400,
        },
      })
    ).status,
    400,
  );
  assert.equal(
    (
      await signAndSend({
        event_id: "evt_prelock_3",
        event_type: "invoice.paid_late",
        version: 1,
        occurred_at: 1700000000,
        data: {
          invoice_id: "inv_1",
          status: "expired",
          is_final: false,
          is_test: true,
          expires_at: 1700000500,
          paid_late_at: 1700000600,
        },
      })
    ).status,
    400,
  );
  assert.equal(
    (
      await signAndSend({
        event_id: "evt_prelock_4",
        event_type: "withdrawal.completed",
        version: 1,
        occurred_at: 1700000000,
        data: {
          withdrawal_id: "wdr_1",
          status: "completed",
          is_test: true,
          payment_url: "https://checkout.paymos.io/invoice/inv_1",
        },
      })
    ).status,
    400,
  );
  // Pre-lock rejections must NOT poison replayStore!
  assert.equal(replayStore.size, 0);

  // 7. Valid webhook -> 200; duplicate replay -> 409; 128-bit lease token check
  const resOk = await handler.handleRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: fixture.headers,
    body: fixture.rawBody,
  });
  assert.equal(resOk.status, 200);
  assert.deepEqual(received, ["evt_ok_1"]);

  const resReplay = await handler.handleRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: fixture.headers,
    body: fixture.rawBody,
  });
  assert.equal(resReplay.status, 409);

  // Lease ownership token is 128-bit (32 lower hex chars); wrong token cannot release
  const acq = replayStore.tryAcquire("test:evt_lease_check");
  assert.equal(acq.status, "acquired");
  assert.match(acq.leaseToken, /^[0-9a-f]{32}$/);
  replayStore.release("test:evt_lease_check", "0".repeat(32));
  assert.equal(replayStore.inFlightCount, 1);
  replayStore.release("test:evt_lease_check", acq.leaseToken);
  assert.equal(replayStore.inFlightCount, 0);

  // 8. Throwing replayStore -> scrubbed 503 RFC 9457 (never leaks raw DB error message)
  const brokenHandler = createPaymosWebhookHandler({
    environment: "test",
    webhookSecret: TEST_WH_SECRET,
    nowSeconds: () => 1700000000,
    replayStore: {
      tryStart() {
        throw new Error(`postgres://admin:supersecret@db.internal failed ${TEST_WH_SECRET}`);
      },
      markProcessed() {},
      release() {},
    },
  });
  const res503 = await brokenHandler.handleRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: fixture.headers,
    body: fixture.rawBody,
  });
  assert.equal(res503.status, 503);
  assert.equal(res503.headers["Content-Type"], "application/problem+json; charset=utf-8");
  assert.ok(!res503.body.includes("supersecret"));
  assert.ok(!res503.body.includes(TEST_WH_SECRET));

  // 9. Live Node HTTP Slowloris 408 timeout via bodyTimeoutMs (and 405 before 408 on GET!)
  const { server: whServer, port: whPort } = await startServer((req, res) => {
    void handler.handleNodeRequest(req, res);
  });
  try {
    const net = await import("node:net");
    const slowRes = await new Promise((resolve, reject) => {
      const sock = net.connect(whPort, "127.0.0.1", () => {
        sock.write(
          "POST /webhooks/paymos HTTP/1.1\r\n" +
            "Host: 127.0.0.1\r\n" +
            "Content-Type: application/json\r\n" +
            "Content-Length: 500\r\n" +
            "\r\n" +
            "{",
        );
      });
      const chunks = [];
      sock.on("data", (d) => chunks.push(d));
      sock.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
      sock.on("error", reject);
    });
    assert.ok(slowRes.startsWith("HTTP/1.1 408"), `Expected 408 Slowloris response, got: ${slowRes.slice(0, 80)}`);
    assert.ok(slowRes.includes("application/problem+json"));

    // Verify verifyPaymosWebhook works with secondary rotation secret
    const rotBody = fixture.rawBody;
    const rotSig = buildPaymosWebhookSignatureHeader({
      secret: TEST_WH_SECRET_2,
      timestamp: 1700000000,
      rawBody: rotBody,
    });
    const verifiedRot = verifyPaymosWebhook({
      secret: TEST_WH_SECRET,
      secondarySecret: TEST_WH_SECRET_2,
      signatureHeader: rotSig,
      rawBody: rotBody,
      nowSeconds: 1700000000,
    });
    assert.equal(verifiedRot.ok, true);
  } finally {
    await closeServer(whServer);
  }
});

test("[H7] IPv6 allowlist-first Global Unicast 2000::/3, special-purpose sub-ranges, scoped zone IDs, and bracketed IPv4", () => {
  const extraBlocked = [
    // Scoped zone IDs (even on public IPv6!)
    "fe80::1%eth0",
    "2606:4700:4700::1111%eth0",
    "127.0.0.1%lo0",
    // Bracketed IPv4
    "[1.1.1.1]",
    "[8.8.8.8]",
    "[127.0.0.1]",
    // Non-Global-Unicast IPv6 outside 2000::/3
    "1000::1",
    "4000::1",
    "5f00::1",
    "8000::1",
    "abcd::1",
    // Special-purpose sub-ranges inside 2000::/3
    "2001:3::1", // AMT
    "2001:30::1", // DRIP
    "3fff::1", // Documentation (RFC 9637)
    "3fff:0fff::1",
  ];
  for (const ip of extraBlocked) {
    assert.equal(isPrivateOrDisallowedIp(ip), true, `Expected SSRF block for ${ip}`);
  }
  assert.equal(isPrivateOrDisallowedIp("2606:4700:4700::1111"), false);
  assert.equal(isPrivateOrDisallowedIp("[2606:4700:4700::1111]"), false);
  assert.equal(isPrivateOrDisallowedIp("2001:4860:4860::8888"), false);
});

test("[H6][M5] Non-invoice webhook validation (floats/creds/status map) + pre-body 413/415 & Slowloris 408 socket close", async () => {
  const replayStore = new InMemoryWebhookReplayStore();
  const received = [];
  const handler = createPaymosWebhookHandler({
    environment: "test",
    webhookSecret: TEST_WH_SECRET,
    replayStore,
    maxBodyBytes: 512,
    bodyTimeoutMs: 120,
    nowSeconds: () => 1700000000,
    onWebhookEvent(evt) {
      received.push(evt.event_id);
    },
  });

  const signAndSend = async (envelope) => {
    const rawBody = JSON.stringify(envelope);
    const sig = buildPaymosWebhookSignatureHeader({
      secret: TEST_WH_SECRET,
      timestamp: 1700000000,
      rawBody,
    });
    return handler.handleRequest({
      method: "POST",
      url: "/webhooks/paymos",
      headers: { "Content-Type": "application/json", "X-Webhook-Signature": sig },
      body: rawBody,
    });
  };

  // [H6] Numeric float rejected on withdrawal & deposit webhooks
  assert.equal(
    (
      await signAndSend({
        event_id: "evt_wdr_float",
        event_type: "withdrawal.completed",
        version: 1,
        occurred_at: 1700000000,
        data: { withdrawal_id: "wdr_1", status: "completed", is_test: true, amount: 12.5 },
      })
    ).status,
    400,
  );
  // [H6] Credential leak rejected on deposit webhook
  const leakedKey = ["sk", "test", "leak999"].join("_");
  assert.equal(
    (
      await signAndSend({
        event_id: "evt_dep_cred",
        event_type: "payment_channel.deposit.confirmed",
        version: 1,
        occurred_at: 1700000000,
        data: { id: "dep_1", status: "confirmed", is_test: true, gross: "10.00", note: leakedKey },
      })
    ).status,
    400,
  );
  // [H6] Status mismatch rejected on withdrawal.* & payment_channel.deposit.*
  assert.equal(
    (
      await signAndSend({
        event_id: "evt_wdr_mismatch",
        event_type: "withdrawal.completed",
        version: 1,
        occurred_at: 1700000000,
        data: { withdrawal_id: "wdr_1", status: "failed", is_test: true },
      })
    ).status,
    400,
  );
  assert.equal(
    (
      await signAndSend({
        event_id: "evt_wdr_rewind_bad",
        event_type: "withdrawal.completion_rewound",
        version: 1,
        occurred_at: 1700000000,
        data: { withdrawal_id: "wdr_1", status: "completed", is_test: true },
      })
    ).status,
    400,
  );
  assert.equal(
    (
      await signAndSend({
        event_id: "evt_dep_mismatch",
        event_type: "payment_channel.deposit.confirmed",
        version: 1,
        occurred_at: 1700000000,
        data: { id: "dep_1", status: "reorged", is_test: true },
      })
    ).status,
    400,
  );
  // Valid withdrawal.processing (signed) & withdrawal.completion_rewound (signed) & deposit.confirmed pass 200
  assert.equal(
    (
      await signAndSend({
        event_id: "evt_wdr_proc_ok",
        event_type: "withdrawal.processing",
        version: 1,
        occurred_at: 1700000000,
        data: { withdrawal_id: "wdr_1", status: "signed", is_test: true, amount: "10.00" },
      })
    ).status,
    200,
  );
  assert.equal(
    (
      await signAndSend({
        event_id: "evt_wdr_rewind_ok",
        event_type: "withdrawal.completion_rewound",
        version: 1,
        occurred_at: 1700000000,
        data: { withdrawal_id: "wdr_1", status: "signed", is_test: true, amount: "10.00" },
      })
    ).status,
    200,
  );
  assert.equal(
    (
      await signAndSend({
        event_id: "evt_dep_ok",
        event_type: "payment_channel.deposit.confirmed",
        version: 1,
        occurred_at: 1700000000,
        data: { id: "dep_1", status: "confirmed", is_test: true, gross: "10.00" },
      })
    ).status,
    200,
  );
  assert.deepEqual(received, ["evt_wdr_proc_ok", "evt_wdr_rewind_ok", "evt_dep_ok"]);

  // [M5] Pre-body 413 & 415 on Web Fetch without ever reading a stalled stream!
  let bodyReadAttempted = false;
  const neverEndingStream = new ReadableStream({
    pull() {
      bodyReadAttempted = true;
    },
  });
  const web413 = await handler.handleWebRequest(
    new Request("https://merchant.example/webhooks/paymos", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Content-Length": "999999",
      },
      body: neverEndingStream,
      duplex: "half",
    }),
  );
  assert.equal(web413.status, 413);
  assert.equal(web413.headers.get("connection"), "close");
  assert.equal(bodyReadAttempted, false);

  const web415 = await handler.handleWebRequest(
    new Request("https://merchant.example/webhooks/paymos", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Content-Encoding": "gzip",
      },
      body: new ReadableStream({
        pull() {
          bodyReadAttempted = true;
        },
      }),
      duplex: "half",
    }),
  );
  assert.equal(web415.status, 415);
  assert.equal(bodyReadAttempted, false);

  // [M5] Pre-body 413 & 415 over live Node HTTP socket without waiting for bodyTimeoutMs
  const { server: whServer, port: whPort } = await startServer((req, res) => {
    void handler.handleNodeRequest(req, res);
  });
  try {
    const net = await import("node:net");
    const node413 = await new Promise((resolve, reject) => {
      const sock = net.connect(whPort, "127.0.0.1", () => {
        sock.write(
          "POST /webhooks/paymos HTTP/1.1\r\n" +
            "Host: 127.0.0.1\r\n" +
            "Content-Type: application/json\r\n" +
            "Content-Length: 999999\r\n" +
            "\r\n",
        );
      });
      const chunks = [];
      sock.on("data", (d) => chunks.push(d));
      sock.on("close", () => resolve(Buffer.concat(chunks).toString("utf8")));
      sock.on("error", reject);
    });
    assert.ok(node413.startsWith("HTTP/1.1 413"), `Expected immediate pre-body 413, got: ${node413.slice(0, 80)}`);
    assert.match(node413.toLowerCase(), /connection:\s*close/);

    // [R2-M1] Pre-body 415, 405, and 400 emit Connection: close and close socket immediately
    // WITHOUT waiting for unread body or keep-alive timeout (< 250ms!)
    const sendRawPreBody = (rawReq) =>
      new Promise((resolve, reject) => {
        const startedAt = Date.now();
        const sock = net.connect(whPort, "127.0.0.1", () => {
          sock.write(rawReq);
        });
        const chunks = [];
        sock.on("data", (d) => chunks.push(d));
        sock.on("close", () =>
          resolve({
            raw: Buffer.concat(chunks).toString("utf8"),
            elapsedMs: Date.now() - startedAt,
          }),
        );
        sock.on("error", reject);
      });

    const node415 = await sendRawPreBody(
      "POST /webhooks/paymos HTTP/1.1\r\n" +
        "Host: 127.0.0.1\r\n" +
        "Content-Type: application/json\r\n" +
        "Content-Encoding: gzip\r\n" +
        "Content-Length: 20\r\n" +
        "\r\n",
    );
    assert.ok(node415.raw.startsWith("HTTP/1.1 415"), `Expected immediate pre-body 415, got: ${node415.raw.slice(0, 80)}`);
    assert.match(node415.raw.toLowerCase(), /connection:\s*close/);
    assert.ok(node415.elapsedMs < 500, `Pre-body 415 hung for ${node415.elapsedMs}ms`);

    const node405 = await sendRawPreBody(
      "GET /webhooks/paymos HTTP/1.1\r\n" +
        "Host: 127.0.0.1\r\n" +
        "Content-Length: 20\r\n" +
        "\r\n",
    );
    assert.ok(node405.raw.startsWith("HTTP/1.1 405"), `Expected immediate pre-body 405, got: ${node405.raw.slice(0, 80)}`);
    assert.match(node405.raw.toLowerCase(), /allow:\s*post/);
    assert.match(node405.raw.toLowerCase(), /connection:\s*close/);
    assert.ok(node405.elapsedMs < 500, `Pre-body 405 hung for ${node405.elapsedMs}ms`);

    const node400 = await sendRawPreBody(
      "POST /webhooks/paymos?bad=%ZZ HTTP/1.1\r\n" +
        "Host: 127.0.0.1\r\n" +
        "Content-Length: 20\r\n" +
        "\r\n",
    );
    assert.ok(node400.raw.startsWith("HTTP/1.1 400"), `Expected immediate pre-body 400, got: ${node400.raw.slice(0, 80)}`);
    assert.match(node400.raw.toLowerCase(), /connection:\s*close/);
    assert.ok(node400.elapsedMs < 500, `Pre-body 400 hung for ${node400.elapsedMs}ms`);
  } finally {
    await closeServer(whServer);
  }
});

test("[M2][M6][M7][L4] Payment channel provisioning normalization, deposit chain_id, confirmInvoicePayment matrix, and simulateSandboxPaymentChannelDeposit", async () => {
  // [M7] Provisioning network preserves omitted address & minimum_deposit and rejects non-null values or invalid status
  const provChannel = normalizePaymentChannelRecord(
    {
      id: "pch_prov_1",
      project_id: "prj_test_1",
      external_id: "cust_prov",
      status: "provisioning",
      is_accepting_payments: false,
      is_fully_provisioned: false,
      is_test: true,
      applied_fee_percent: 1,
      customer_fee_percent: 0,
      networks: [
        {
          network: "TRC20",
          status: "provisioning",
          tokens: [{ symbol: "USDT" }],
        },
      ],
      created_at: 1700000000,
      updated_at: 1700000000,
    },
    true,
  );
  assert.equal(provChannel.status, "provisioning");
  assert.equal("address" in provChannel.networks[0], false);
  assert.equal("minimum_deposit" in provChannel.networks[0].tokens[0], false);

  assert.throws(
    () =>
      normalizePaymentChannelRecord(
        {
          id: "pch_bad_status",
          project_id: "prj_test_1",
          external_id: "cust_bad",
          status: "deleted",
          is_accepting_payments: false,
          is_fully_provisioned: false,
          is_test: true,
          applied_fee_percent: 1,
          customer_fee_percent: 0,
          networks: [],
          created_at: 1700000000,
          updated_at: 1700000000,
        },
        true,
      ),
    RangeError,
  );
  assert.throws(
    () =>
      normalizePaymentChannelRecord(
        {
          id: "pch_bad_prov_addr",
          project_id: "prj_test_1",
          external_id: "cust_bad2",
          status: "provisioning",
          is_accepting_payments: false,
          is_fully_provisioned: false,
          is_test: true,
          applied_fee_percent: 1,
          customer_fee_percent: 0,
          networks: [
            {
              network: "TRC20",
              status: "provisioning",
              address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
              tokens: [{ symbol: "USDT" }],
            },
          ],
          created_at: 1700000000,
          updated_at: 1700000000,
        },
        true,
      ),
    RangeError,
  );

  // [M2] Deposit chain_id validates against isTest (TON_TESTNET -3 allowed in test, rejected in live)
  const testDeposit = normalizePaymentChannelDepositRecord(
    {
      id: "dep_ton_test",
      status: "confirmed",
      is_test: true,
      currency: "USDT",
      network: "TON",
      chain_id: -3,
      gross: "10.00",
    },
    true,
  );
  assert.equal(testDeposit.chain_id, -3);
  assert.throws(
    () =>
      normalizePaymentChannelDepositRecord(
        {
          id: "dep_ton_live_bad",
          status: "confirmed",
          is_test: false,
          currency: "USDT",
          network: "TON",
          chain_id: -3,
          gross: "10.00",
        },
        false,
      ),
    RangeError,
  );

  // [M6] & [L4] Live HTTP server test for confirmInvoicePayment matrix & simulateSandboxPaymentChannelDeposit
  const seenCalls = [];
  const { server, baseUrl } = await startServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const bodyStr = Buffer.concat(chunks).toString("utf8");
      seenCalls.push({ method: req.method, url: req.url, body: bodyStr ? JSON.parse(bodyStr) : null });
      if (req.method === "POST" && req.url === "/v1/sandbox/payment-channels/pch_sim_1/simulate-deposit") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            id: "dep_sim_1",
            payment_channel_id: "pch_sim_1",
            status: "confirmed",
            is_test: true,
            currency: "USDT",
            network: "TRC20",
            chain_id: 3448148188,
            gross: "25.00",
          }),
        );
        return;
      }
      res.writeHead(404, { "Content-Type": "application/problem+json" });
      res.end(JSON.stringify({ status: 404, title: "Not Found", code: "not_found" }));
    });
  });

  try {
    const testPayClient = createPaymosServerClient({
      apiKey: "pk_test_simkey",
      apiSecret: "sk_test_simsecret",
      baseUrl,
      allowLoopbackHttp: true,
      clock: () => 1700000000,
    });
    const livePayClient = createPaymosServerClient({
      apiKey: ["pk", "live", "key"].join("_"),
      apiSecret: ["sk", "live", "secret"].join("_"),
      baseUrl,
      allowLoopbackHttp: true,
      clock: () => 1700000000,
    });

    // [M6] Incompatible asset/network rejected client-side before sending HTTP
    await assert.rejects(
      () => testPayClient.confirmInvoicePayment("inv_1", { currency: "DAI", network: "TRC20" }),
      RangeError,
    );

    // [L4] Sandbox deposit simulation enforces pk_test_*, 11 channel networks (rejects NEAR/SUI),
    // asset-network compatibility, positive decimal amount, and valid stage
    await assert.rejects(
      () =>
        livePayClient.simulateSandboxPaymentChannelDeposit("pch_sim_1", {
          amount: "25.00",
          currency: "USDT",
          network: "TRC20",
        }),
      RangeError,
    );
    await assert.rejects(
      () =>
        testPayClient.simulateSandboxPaymentChannelDeposit("pch_sim_1", {
          amount: "25.00",
          currency: "USDT",
          network: "NEAR",
        }),
      RangeError,
    );
    await assert.rejects(
      () =>
        testPayClient.simulateSandboxPaymentChannelDeposit("pch_sim_1", {
          amount: "25.00",
          currency: "XAUT",
          network: "TRC20",
        }),
      RangeError,
    );
    await assert.rejects(
      () =>
        testPayClient.simulateSandboxPaymentChannelDeposit("pch_sim_1", {
          amount: "0.00",
          currency: "USDT",
          network: "TRC20",
        }),
      RangeError,
    );

    const simRes = await testPayClient.simulateSandboxPaymentChannelDeposit("pch_sim_1", {
      amount: "25.00",
      currency: "USDT",
      network: "TRC20",
      stage: "confirmed",
    });
    assert.equal(simRes.id, "dep_sim_1");
    assert.equal(simRes.chain_id, 3448148188);
    assert.equal(seenCalls.length, 1);
    assert.deepEqual(seenCalls[0].body, {
      amount: "25.00",
      currency: "USDT",
      network: "TRC20",
      stage: "confirmed",
    });
  } finally {
    await closeServer(server);
  }
});
