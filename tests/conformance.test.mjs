import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  assertValidExternalOrderId,
  canTransitionInvoiceStatus,
  formatMinorAmount,
  getPaymosAssetClass,
  getPaymosCurrencyDecimals,
  isAssetCompatibleWithNetwork,
  isPaymosDepositOnlyNetwork,
  isPaymosGoldBackedAsset,
  isPaymosStablecoin,
  isValidPaymosChainId,
  isValidTronAddress,
  normalizeInvoiceProducts,
  parseDecimalAmount,
  parseProblemDetails,
  PAYMOS_API_BASE_URL,
  PAYMOS_ASSET_DECIMALS,
  PAYMOS_CRYPTO_ASSETS,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_INVOICE_STATUSES,
  PAYMOS_NETWORK_CHAIN_IDS,
  PAYMOS_NON_EVM_CHAIN_IDS,
  PAYMOS_STABLECOINS,
  PAYMOS_TESTNET_CHAIN_IDS,
  PAYMOS_WITHDRAWAL_NETWORKS,
  PaymosStateError,
  reconcilePaymosInvoiceWebhook,
  sanitizePaymosInvoiceState,
  sha256Bytes,
  toPaymosProblemSummary,
  validateCreateInvoiceInput,
  validateCreateWithdrawalInput,
} from "../dist/esm/index.js";

import {
  buildCanonicalQuery,
  canonicalizeQuery,
  computeBodyHash,
  PaymosMerchantSigner,
  signPaymosRequest,
  validateApiPath,
  verifyPaymosWebhook,
  verifyPaymosWebhookSignature,
} from "../dist/esm/server.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const CONTRACT_PATH = resolve(__dirname, "fixtures", "contract.json");
const EXPECTED_CONTRACT_SHA256 =
  "d1f162106fe7583f1843b197f37bc652bc36513d619b1eafef6dc38f5a7bf975";

const contractText = readFileSync(CONTRACT_PATH, "utf8");
const contractNormalizedBytes = Buffer.from(contractText.replace(/\r\n/g, "\n"), "utf8");
const contract = JSON.parse(contractText);

function readPath(obj, pathSegments) {
  let cur = obj;
  for (const seg of pathSegments) {
    assert.ok(cur !== null && typeof cur === "object", `Expected object at segment "${seg}"`);
    cur = cur[seg];
  }
  return cur;
}

test("contract.json fixture matches pinned canonical SHA-256 byte-for-byte", () => {
  const actualSha = createHash("sha256").update(contractNormalizedBytes).digest("hex");
  assert.equal(actualSha, EXPECTED_CONTRACT_SHA256);
  assert.equal(contract.base_url, PAYMOS_API_BASE_URL);
});

test("Contract Vector 1/20: post_signing matches exact signature & Authorization header", () => {
  const v = contract.vectors.post_signing;
  assert.equal(computeBodyHash(v.body), v.body_sha256);

  const signer = new PaymosMerchantSigner({
    apiKey: v.api_key,
    apiSecret: v.api_secret,
  });
  const signed = signer.sign({
    timestamp: v.timestamp,
    method: v.method,
    path: v.path,
    query: v.query,
    body: v.body,
  });

  assert.equal(signed.bodyHash, v.body_sha256);
  assert.equal(signed.signature, v.signature);
  assert.equal(signed.authorization, v.authorization);
  assert.equal(signed.headers["X-Request-Timestamp"], v.timestamp);
  assert.equal(signed.headers.Authorization, v.authorization);
});

test("Contract Vector 2/20: post_empty_body_signing hashes empty body as empty string (never sha256(''))", () => {
  const v = contract.vectors.post_empty_body_signing;
  assert.equal(computeBodyHash(""), "");
  assert.equal(computeBodyHash(undefined), "");
  assert.equal(computeBodyHash(new Uint8Array(0)), "");

  const signed = signPaymosRequest({
    apiKey: v.api_key,
    apiSecret: v.api_secret,
    timestamp: v.timestamp,
    method: v.method,
    path: v.path,
    query: v.query,
    body: v.body,
  });

  assert.equal(signed.bodyHash, "");
  assert.equal(signed.signature, v.signature);
  assert.equal(signed.authorization, v.authorization);
});

test("Contract Vector 3/20: get_query_signing matches exact RFC 3986 sorted query signature", () => {
  const v = contract.vectors.get_query_signing;
  const canonicalFromObj = buildCanonicalQuery({
    status: ["paid_over", "paid"],
    project_id: "prj/a",
    limit: 50,
  });
  assert.equal(canonicalFromObj, v.query);
  assert.equal(canonicalizeQuery("?status=paid_over&project_id=prj%2Fa&limit=50&status=paid"), v.query);

  const signed = signPaymosRequest({
    apiKey: v.api_key,
    apiSecret: v.api_secret,
    timestamp: v.timestamp,
    method: v.method,
    path: v.path,
    query: { status: ["paid_over", "paid"], project_id: "prj/a", limit: 50 },
    body: v.body,
  });

  assert.equal(signed.query, v.query);
  assert.equal(signed.signature, v.signature);
});

test("Contract Vector 4/20: standard dual-v1 webhook signature verification passes", () => {
  const w = contract.vectors.webhook;
  const sigRes = verifyPaymosWebhookSignature({
    secret: w.secret,
    signatureHeader: w.header,
    rawBody: w.raw_body,
    nowSeconds: w.now,
    toleranceSeconds: w.tolerance_seconds,
  });
  assert.equal(sigRes.valid, true);
  if (sigRes.valid) {
    assert.equal(sigRes.timestamp, w.timestamp);
    assert.equal(sigRes.matchedIndex, 1);
    assert.equal(sigRes.signatureCount, 2);
  }

  const fullRes = verifyPaymosWebhook({
    secret: w.secret,
    signatureHeader: w.header,
    rawBody: w.raw_body,
    nowSeconds: w.now,
    toleranceSeconds: w.tolerance_seconds,
  });
  assert.equal(fullRes.ok, true);
  if (fullRes.ok) {
    assert.equal(fullRes.event.event_id, "evt_123");
    assert.equal(fullRes.event.event_type, "invoice.paid");
  }
});

test("Contract Vectors 5..20/20: all 16 TON webhook vectors (raw, friendly, v1, v2) verify and preserve addresses", () => {
  const ton = contract.vectors.ton_webhooks;
  assert.equal(ton.vectors.length, 16);

  for (const vec of ton.vectors) {
    const res = verifyPaymosWebhook({
      secret: ton.secret,
      signatureHeader: vec.header,
      rawBody: vec.raw_body,
      nowSeconds: ton.now,
      toleranceSeconds: 300,
      strictEventType: true,
    });
    assert.equal(res.ok, true, `TON vector ${vec.name} failed verification`);
    if (res.ok) {
      assert.equal(res.event.event_id, vec.event_id);
      assert.equal(res.event.event_type, vec.event_type);
      assert.equal(res.event.version, vec.version);
      for (const exp of vec.expect) {
        assert.deepEqual(
          readPath(res.event.data, exp.path),
          exp.value,
          `TON vector ${vec.name} path ${exp.path.join(".")}`,
        );
      }
    }
  }
});

test("Contract RFC 9457 ProblemDetails fixtures (flat & multi) parse cleanly", () => {
  const flat = parseProblemDetails(JSON.stringify(contract.vectors.problem_details.flat));
  assert.ok(flat);
  assert.equal(flat.status, 409);
  assert.equal(flat.code, "conflict");
  assert.equal(flat.field, "client_request_id");

  const multi = parseProblemDetails(JSON.stringify(contract.vectors.problem_details.multi));
  assert.ok(multi);
  assert.equal(multi.status, 400);
  assert.equal(multi.code, "validation_failed");
  assert.equal(multi.errors?.length, 1);
  const firstErr = multi.errors?.at(0);
  assert.equal(firstErr?.code, "field_required");
  assert.equal(firstErr?.field, "address");
});

test("Signer validateApiPath & key scope guard enforce matrix params, C0/DEL, and /v1/balances rk_*", () => {
  assert.equal(validateApiPath("/v1/invoices"), "/v1/invoices");
  assert.throws(() => validateApiPath("/v1/invoices;foo=1"), RangeError);
  assert.throws(() => validateApiPath("/v1/invoices%3Bfoo=1"), RangeError);
  assert.throws(() => validateApiPath("/v1/invoices%253Bfoo=1"), RangeError);
  assert.throws(() => validateApiPath("/v1/invoices%0d%0aX-Injected:1"), RangeError);
  assert.throws(() => validateApiPath("/v1/invoices/%7fbad"), RangeError);
  assert.throws(() => validateApiPath("/v1/../v1/balances"), RangeError);

  // /v1/balances strictly requires Payout rk_* key (rejected for pk_*)
  assert.throws(
    () =>
      signPaymosRequest({
        apiKey: "pk_test_key",
        apiSecret: "sk_test_secret",
        timestamp: 1700000000,
        method: "GET",
        path: "/v1/balances",
      }),
    RangeError,
  );

  // Allowed with rk_test_* + sk_test_*
  const payoutSigned = signPaymosRequest({
    apiKey: "rk_test_key",
    apiSecret: "sk_test_secret",
    timestamp: 1700000000,
    method: "GET",
    path: "/v1/balances",
  });
  assert.equal(payoutSigned.scope, "payout");
  assert.equal(payoutSigned.environment, "test");

  // /v1/time is unsigned and refused by signer
  assert.throws(
    () =>
      signPaymosRequest({
        apiKey: "pk_test_key",
        apiSecret: "sk_test_secret",
        timestamp: 1700000000,
        method: "GET",
        path: "/v1/time",
      }),
    RangeError,
  );
});

test("Canonical catalog enforces 4 stablecoins vs gold-backed XAUT, 13 deposit vs 11 withdrawal networks, chain IDs, and 45 fiats", () => {
  assert.deepEqual([...PAYMOS_STABLECOINS], ["USDT", "USDC", "USD1", "DAI"]);
  assert.deepEqual([...PAYMOS_GOLD_BACKED_ASSETS], ["XAUT"]);
  assert.equal(PAYMOS_CRYPTO_ASSETS.length, 5);
  const goldSymbol = "XAUT";
  assert.equal(isPaymosStablecoin(goldSymbol), false);
  assert.equal(isPaymosGoldBackedAsset(goldSymbol), true);
  assert.equal(getPaymosAssetClass("USDT"), "stablecoin");
  assert.equal(getPaymosAssetClass("XAUT"), "gold_backed");
  assert.equal(getPaymosAssetClass("JPY"), "fiat");

  assert.equal(PAYMOS_ASSET_DECIMALS.USDT, 2);
  assert.equal(PAYMOS_ASSET_DECIMALS.XAUT, 6);

  assert.equal(PAYMOS_DEPOSIT_NETWORKS.length, 13);
  assert.equal(PAYMOS_WITHDRAWAL_NETWORKS.length, 11);
  assert.equal(isPaymosDepositOnlyNetwork("NEAR"), true);
  assert.equal(isPaymosDepositOnlyNetwork("SUI"), true);
  assert.equal(isAssetCompatibleWithNetwork("USDT", "NEAR", "deposit"), true);
  assert.equal(isAssetCompatibleWithNetwork("USDT", "NEAR", "withdrawal"), false);
  assert.equal(isAssetCompatibleWithNetwork("USDC", "SUI", "deposit"), true);
  assert.equal(isAssetCompatibleWithNetwork("USDC", "SUI", "withdrawal"), false);

  assert.equal(PAYMOS_NETWORK_CHAIN_IDS.TRC20, 728126428);
  assert.deepEqual(PAYMOS_NON_EVM_CHAIN_IDS, {
    TON: -239,
    SOL: -2,
    NEAR: -15,
    SUI: -21,
  });
  assert.equal(isValidPaymosChainId(728126428), true);
  assert.equal(isValidPaymosChainId(-239), true);
  assert.equal(isValidPaymosChainId(-2), true);
  assert.equal(isValidPaymosChainId(-15), true);
  assert.equal(isValidPaymosChainId(-21), true);
  assert.equal(isValidPaymosChainId(-999), false);

  assert.equal(PAYMOS_FIAT_CURRENCIES.length, 45);
  for (const zero of ["JPY", "KRW", "VND", "CLP"]) {
    assert.equal(getPaymosCurrencyDecimals(zero), 0);
    assert.equal(parseDecimalAmount("1000", zero).valid, true);
    assert.equal(parseDecimalAmount("1000.5", zero).valid, false);
  }
  for (const three of ["BHD", "KWD"]) {
    assert.equal(getPaymosCurrencyDecimals(three), 3);
    assert.equal(parseDecimalAmount("10.125", three).valid, true);
    assert.equal(parseDecimalAmount("10.1255", three).valid, false);
  }
  assert.equal(getPaymosCurrencyDecimals("USD"), 2);
  assert.equal(parseDecimalAmount("0.000125", "XAUT").valid, true);
  assert.equal(parseDecimalAmount("0.0001259", "XAUT").valid, false);
  assert.equal(formatMinorAmount(1050n, "USD"), "10.50");
  assert.equal(formatMinorAmount(125000n, "XAUT"), "0.125000");
  assert.equal(formatMinorAmount(1500, "JPY"), "1500");
  assert.equal(formatMinorAmount("1250", "BHD"), "1.250");

  assert.equal(PAYMOS_INVOICE_STATUSES.length, 9);
});

test("[H8][M1][M2][M3][M4][M6][H5][L1][L2] Domain catalog, Tron Base58Check, chain_id partitions, paid_late, and ProblemDetails regressions", () => {
  // [H8] cancelled is reachable ONLY from awaiting_client
  assert.equal(canTransitionInvoiceStatus("awaiting_client", "cancelled"), true);
  assert.equal(canTransitionInvoiceStatus("awaiting_payment", "cancelled"), false);
  assert.equal(canTransitionInvoiceStatus("confirming", "cancelled"), false);
  assert.equal(canTransitionInvoiceStatus("underpaid_waiting", "cancelled"), false);
  assert.equal(canTransitionInvoiceStatus("awaiting_payment", "paid"), true);
  assert.equal(canTransitionInvoiceStatus("confirming", "awaiting_payment"), true);

  // [M1] Pure-JS browser-safe SHA-256 matches Node crypto + Base58Check Tron validation
  for (const sample of ["", "abc", "Paymos TRC20 Base58Check test payload 1234567890"]) {
    const expected = createHash("sha256").update(sample, "utf8").digest("hex");
    const actual = Buffer.from(sha256Bytes(new TextEncoder().encode(sample))).toString("hex");
    assert.equal(actual, expected);
  }
  assert.equal(isValidTronAddress("T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb"), true);
  // Corrupted checksum (last char flipped)
  assert.equal(isValidTronAddress("T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwc"), false);
  // Wrong length / invalid prefix / Bitcoin address
  assert.equal(isValidTronAddress("T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWw"), false);
  assert.equal(isValidTronAddress("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"), false);
  assert.equal(isValidTronAddress("0x742d35Cc6634C0532925a3b844Bc454e4438f44e"), false);
  assert.throws(
    () =>
      validateCreateWithdrawalInput({
        destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwc",
        network: "TRC20",
        currency: "USDT",
        amount: "10.00",
        external_order_id: "wdr_bad_tron_1",
      }),
    RangeError,
  );

  // [M2] Mainnet vs Testnet chain_id validation
  assert.equal(PAYMOS_TESTNET_CHAIN_IDS.TON_TESTNET, -3);
  assert.equal(isValidPaymosChainId(728126428, false), true);
  assert.equal(isValidPaymosChainId(-239, false), true);
  assert.equal(isValidPaymosChainId(-3, false), false);
  assert.equal(isValidPaymosChainId(11155111, false), false);
  assert.equal(isValidPaymosChainId(999999, false), false);
  assert.equal(isValidPaymosChainId(-3, true), true);
  assert.equal(isValidPaymosChainId(11155111, true), true);
  assert.equal(isValidPaymosChainId(3448148188, true), true);
  assert.equal(isValidPaymosChainId(999999, true), false);
  assert.throws(
    () =>
      sanitizePaymosInvoiceState({
        invoice_id: "inv_chain_live",
        status: "awaiting_payment",
        is_test: false,
        payment: { currency: "USDT", network: "TON", chain_id: -3, expected: "10.00" },
      }),
    PaymosStateError,
  );
  const testTonState = sanitizePaymosInvoiceState({
    invoice_id: "inv_chain_test",
    status: "awaiting_payment",
    is_test: true,
    payment: { currency: "USDT", network: "TON", chain_id: -3, expected: "10.00" },
  });
  assert.equal(testTonState.payment?.chain_id, -3);

  // [M3] products[].quantity allows Int32 max (2_147_483_647) and rejects Int32 max + 1
  const maxItems = normalizeInvoiceProducts([
    { title: "Bulk SKU", quantity: 2_147_483_647, unit_amount: "0.01" },
  ]);
  assert.equal(maxItems[0].quantity, 2_147_483_647);
  assert.throws(
    () =>
      normalizeInvoiceProducts([
        { title: "Overflow SKU", quantity: 2_147_483_648, unit_amount: "0.01" },
      ]),
    RangeError,
  );

  // [M4] toPaymosProblemSummary NEVER leaks raw err.message for TypeError/RangeError/unexpected Error
  const rangeSummary = toPaymosProblemSummary(new RangeError("SENSITIVE_INTERNAL_DETAIL_123"));
  assert.equal(rangeSummary.status, 400);
  assert.equal(rangeSummary.detail, "Request validation failed.");
  assert.ok(!rangeSummary.detail.includes("SENSITIVE_INTERNAL_DETAIL_123"));
  const typeSummary = toPaymosProblemSummary(new TypeError("RAW_TYPE_LEAK_456"));
  assert.equal(typeSummary.detail, "Request validation failed.");
  assert.ok(!typeSummary.detail.includes("RAW_TYPE_LEAK_456"));
  const stateSummary = toPaymosProblemSummary(new PaymosStateError("RAW_STATE_LEAK_789"));
  assert.equal(stateSummary.detail, "Invalid Paymos state.");
  assert.ok(!stateSummary.detail.includes("RAW_STATE_LEAK_789"));

  // [M6] Asset-network compatibility enforced on createInvoice & createWithdrawal
  assert.throws(
    () =>
      validateCreateInvoiceInput({
        amount: "10.00",
        currency: "DAI",
        network: "TRC20",
        external_order_id: "ord_bad_combo_1",
      }),
    RangeError,
  );
  assert.throws(
    () =>
      validateCreateWithdrawalInput({
        destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
        network: "TRC20",
        currency: "USDC",
        amount: "10.00",
        external_order_id: "wdr_bad_combo_1",
      }),
    RangeError,
  );

  // [L1] external_order_id allows WGT_.abc123 (case-sensitive lowercase wgt_ ban only)
  assert.equal(assertValidExternalOrderId("WGT_.abc123", 128, true), "WGT_.abc123");
  assert.throws(() => assertValidExternalOrderId("wgt_.abc123", 128, true), RangeError);

  // [L2] Top-level client_id and network preserved on PaymosInvoiceState
  const listItemState = sanitizePaymosInvoiceState({
    invoice_id: "inv_list_meta_1",
    status: "awaiting_client",
    is_test: true,
    amount: "25.00",
    currency: "USDT",
    client_id: "customer_42",
    network: "TRC20",
  });
  assert.equal(listItemState.client_id, "customer_42");
  assert.equal(listItemState.network, "TRC20");

  // [H5] invoice.paid_late full validation + unconditional is_test + stale occurred_at guard
  const existingExpired = sanitizePaymosInvoiceState({
    invoice_id: "inv_late_sec_1",
    status: "expired",
    is_final: true,
    is_test: true,
    amount: "10.00",
    currency: "USD",
    expires_at: 1700000500,
    updated_at: 1700000900,
    last_occurred_at: 1700000900,
  });
  // Missing boolean is_test must throw even when existing exists
  assert.throws(
    () =>
      reconcilePaymosInvoiceWebhook(existingExpired, {
        event_id: "evt_late_no_istest",
        event_type: "invoice.paid_late",
        occurred_at: 1700001000,
        data: { invoice_id: "inv_late_sec_1", status: "expired", is_final: true },
      }),
    RangeError,
  );
  // Numeric float amount rejected on paid_late
  assert.throws(
    () =>
      reconcilePaymosInvoiceWebhook(existingExpired, {
        event_id: "evt_late_float",
        event_type: "invoice.paid_late",
        occurred_at: 1700001000,
        data: { invoice_id: "inv_late_sec_1", status: "expired", is_final: true, is_test: true, amount: 10.5 },
      }),
    PaymosStateError,
  );
  // Untrusted payment_url rejected on paid_late
  assert.throws(
    () =>
      reconcilePaymosInvoiceWebhook(existingExpired, {
        event_id: "evt_late_badurl",
        event_type: "invoice.paid_late",
        occurred_at: 1700001000,
        data: {
          invoice_id: "inv_late_sec_1",
          status: "expired",
          is_final: true,
          is_test: true,
          payment_url: "https://evil.example/invoice/inv_late_sec_1",
        },
      }),
    RangeError,
  );
  // is_final !== true rejected on paid_late
  assert.throws(
    () =>
      reconcilePaymosInvoiceWebhook(existingExpired, {
        event_id: "evt_late_notfinal",
        event_type: "invoice.paid_late",
        occurred_at: 1700001000,
        data: { invoice_id: "inv_late_sec_1", status: "expired", is_final: false, is_test: true },
      }),
    RangeError,
  );
  // Stale occurred_at < existingHighWater ignored with stale_event_ignored
  const staleLate = reconcilePaymosInvoiceWebhook(existingExpired, {
    event_id: "evt_late_stale",
    event_type: "invoice.paid_late",
    occurred_at: 1700000700,
    data: {
      invoice_id: "inv_late_sec_1",
      status: "expired",
      is_final: true,
      is_test: true,
      paid_late_at: 1700000700,
    },
  });
  assert.equal(staleLate.applied, false);
  assert.equal(staleLate.reason, "stale_event_ignored");
});
