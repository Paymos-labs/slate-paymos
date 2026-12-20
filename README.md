# slate-paymos

Zero-runtime-dependency TypeScript [Slate](https://docs.slatejs.org/) editor plugin (`withPaymos`), custom Paymos checkout/status/asset/problem void elements, XSS-safe HTML/Markdown serializers, strictly `O(N)` secret redactor, and Node.js BFF HMAC-SHA256 & webhook server suite for [Paymos](https://paymos.io) custodial crypto payment processing.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Zero Runtime Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](./package.json)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.7-blue.svg)](./tsconfig.json)

---

## Why `slate-paymos`?

Embedding live payment links, invoice statuses, asset badges, and API error callouts inside rich-text editors (client portals, proposals, CMS docs, knowledge bases, and merchant support workflows) carries sharp security risks: `javascript:` URL injection, stale or regressed invoice states, prototype pollution in saved Slate JSON, and accidental pasting of API keys or signing secrets into shared documents.

`slate-paymos` enforces a clean browser/server boundary:

- **`slate-paymos` (default entrypoint — 100% browser-safe):** Zero Node built-ins, zero runtime dependencies, optional `slate` peer dependency with structural TypeScript compatibility under `--strict --exactOptionalPropertyTypes`. Provides `withPaymos`, 4 custom void Slate elements, helper commands, safe untrusted JSON deserialization (`sanitizeSlatePaymosValue`), XSS-safe HTML/Markdown serializers, and the `O(N)` `PaymosRedactor`.
- **`slate-paymos/server` (Node.js `>= 20` server-only entrypoint):** Houses `PaymosMerchantSigner` (passing all 20/20 `contract.json` conformance vectors), `PaymosServerClient` (direct `node:http`/`node:https` transport with `agent: false`, full IPv4/IPv6 BigInt SSRF CIDR denylist, wall-clock Slowloris deadline, `<= 1 MiB` response cap, and 3xx redirect ban), and `verifyPaymosWebhook` / `createPaymosWebhookHandler` (constant-work opaque `401`, RFC 9457 `application/problem+json`, bounded `O(1)` TTL replay store with 128-bit lease tokens).

---

## Paymos Product & Protocol Fidelity

- **Custodial model:** Unified double-entry merchant balances per asset kept separately in the Paymos ledger — no forced conversion, no cards, no fiat/bank off-ramps, no reserves or rolling reserves.
- **5 Supported Crypto Assets (strict separation):**
  - **4 stablecoins:** `USDT`, `USDC`, `USD1`, `DAI` (2 invoice decimal places).
  - **1 gold-backed asset:** `XAUT` (6 invoice decimal places).
- **45 ISO 4217 Fiat Pricing Currencies:** `JPY`, `KRW`, `VND`, `CLP` (`0` decimals); `BHD`, `KWD` (`3` decimals); 39 additional fiats (`2` decimals).
- **13 Mainnet Deposit Networks vs 11 Withdrawal / Payment Channel Networks:** `TRC20` (`728126428`), `ERC20` (`1`), `BEP20` (`56`), `POLYGON` (`137`), `ARBITRUM` (`42161`), `OPTIMISM` (`10`), `BASE` (`8453`), `TON` (`-239`), `AVAX` (`43114`), `SOL` (`-2`), `PLASMA` (`9745`), plus deposit-only `NEAR` (`-15`) and `SUI` (`-21`).
- **Pricing:** Standard **1.0%** incoming processing fee (floored/rounded down; configurable 0–100% payer pass-through; reduced down to **0.3%** on request for high-volume merchants) and **0% Paymos withdrawal commission** (disclosed subsidised network fee only). See [Paymos Pricing](https://paymos.io/pricing).
- **Onboarding:** Self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up.
- **Single Shared API Host:** Both Production and Sandbox run on `https://api.paymos.io` (selected strictly by key prefix: `pk_live_*`/`rk_live_*` vs `pk_test_*`/`rk_test_*`).

---

## Installation

```bash
npm install slate-paymos slate
```

`slate` is an optional peer dependency — `slate-paymos` has zero runtime dependencies (`dependencies: {}`) and works seamlessly with `slate`, `slate-react`, or headless Node.js pipelines.

---

## Quick Start: Slate Editor (`slate-paymos`)

```ts
import { createEditor, Editor } from "slate";
import {
  withPaymos,
  insertPaymosCheckout,
  insertPaymosInvoiceStatus,
  updatePaymosInvoiceStatus,
  insertPaymosAssetBadge,
  insertPaymosProblem,
  sanitizeSlatePaymosValue,
  serializePaymosNodesToHtml,
  serializePaymosNodesToMarkdown,
  type PaymosSlateElement,
} from "slate-paymos";

// 1. Compose `withPaymos` onto your Slate editor
const editor = withPaymos(createEditor(), {
  invalidNodePolicy: "remove", // fail-closed default ("problem" replaces with a callout)
  scrubTextSecrets: true, // automatically redacts pasted secrets from Text nodes
});

// 2. Insert a strictly allowlisted Paymos Hosted Checkout block
insertPaymosCheckout(editor, {
  invoiceId: "inv_74BPZFhr9qy9Uz2fbRkdJX",
  paymentUrl: "https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX",
  amount: "47.00",
  currency: "USD",
  status: "awaiting_client",
  isTest: true,
  label: "Studio Pro — Monthly Plan",
});

// 3. Insert an invoice status tracker & reconcile live updates monotonically
insertPaymosInvoiceStatus(editor, {
  invoiceId: "inv_74BPZFhr9qy9Uz2fbRkdJX",
  status: "confirming",
  isFinal: false,
  isTest: true,
  amount: "47.00",
  currency: "USD",
  network: "TRC20",
  updatedAt: 1700000100,
});

// Supports canonical reorg rewinds (`confirming` -> `awaiting_payment`) when newer,
// while rejecting stale `updatedAt < existing.updatedAt` on open & same-terminal snapshots
updatePaymosInvoiceStatus(editor, "inv_74BPZFhr9qy9Uz2fbRkdJX", {
  status: "paid",
  isFinal: true,
  isTest: true,
  updatedAt: 1700000250,
});

// 4. Insert inline asset badges (4 stablecoins vs gold-backed XAUT vs 45 fiats)
insertPaymosAssetBadge(editor, {
  currency: "USDT",
  network: "TRC20",
  assetClass: "stablecoin",
});
insertPaymosAssetBadge(editor, {
  currency: "XAUT",
  network: "ERC20",
  assetClass: "gold_backed",
});

// 5. Normalize, sanitize untrusted JSON, and serialize safely
Editor.normalize(editor, { force: true });
const safeInitialValue = sanitizeSlatePaymosValue(savedUntrustedJson);
const html = serializePaymosNodesToHtml(editor.children);
const markdown = serializePaymosNodesToMarkdown(editor.children);
```

### Custom Paymos Slate Elements

| Element `type` | Void | Inline | Invariants Enforced by `withPaymos` & `sanitizeSlatePaymosValue` |
| --- | --- | --- | --- |
| `paymos-checkout` | Yes | Block | Strict Hosted Checkout allowlist (`https://checkout.paymos.io/invoice/{id}` or `https://pay.paymos.io/i/{id}`) bound to `invoiceId`; exact decimal string `amount`; scrubbed `label`; single `{ text: "" }` child. |
| `paymos-invoice-status` | Yes | Block | 9 lowercase `PaymosInvoiceStatus`; `isFinal` consistency; immutable `isTest` partition; reorg rewinds (`confirming`/`underpaid_waiting` → `awaiting_payment`); stale `updatedAt` guard; write-once `paidLateAt >= expiresAt` preserving `expired`/`underpaid`; atomic `(amount, currency)`. |
| `paymos-asset-badge` | Yes | Inline | Separates 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`), gold-backed `XAUT`, and 45 ISO 4217 fiats; validates 13 deposit networks vs 11 withdrawal networks (`NEAR` & `SUI` deposit-only). |
| `paymos-problem` | Yes | Block | Scrubbed RFC 9457 Problem Details callout (`status` 400–599, safe `code`, redacted `title`/`detail`/`fieldErrors`). |

---

## Server BFF & Webhook Suite (`slate-paymos/server`)

Keep Paymos API keys, signing secrets, and webhook secrets strictly on your server:

```ts
import {
  PaymosServerClient,
  createPaymosWebhookHandler,
  InMemoryWebhookReplayStore,
} from "slate-paymos/server";

const paymos = new PaymosServerClient({
  apiKey: process.env.PAYMOS_PAYMENT_KEY!, // pk_live_* or pk_test_*
  apiSecret: process.env.PAYMOS_PAYMENT_SECRET!, // sk_live_* or sk_test_*
  defaultProjectId: process.env.PAYMOS_PROJECT_ID,
});

const invoice = await paymos.createInvoice({
  amount: "47.00",
  currency: "USD",
  external_order_id: "proposal-1042",
});

// Return ONLY sanitized public fields (`invoice_id`, `payment_url`, `status`, `is_test`, ...)
// from your BFF route to your Slate editor frontend.

const webhookHandler = createPaymosWebhookHandler({
  environment: "live",
  webhookSecret: process.env.PAYMOS_WEBHOOK_SECRET!,
  replayStore: new InMemoryWebhookReplayStore(),
  bodyTimeoutMs: 10_000,
  onWebhookEvent: async (event) => {
    // Reconcile verified invoice/withdrawal/payment-channel event in your database
  },
});
```

---

## Documentation & Links

- [Paymos Overview](https://paymos.io/docs/overview)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Server SDKs & Request Signing](https://paymos.io/docs/server-sdks)
- [Webhooks](https://paymos.io/docs/webhooks) & [Webhook Verification](https://paymos.io/docs/webhooks/verify)
- [Sandbox Testing](https://paymos.io/docs/testing)
- [Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)
- [Paymos Pricing](https://paymos.io/pricing)

---

## License

MIT © 2026 Paymos Labs. Contact: `support@paymos.io` · Security: `security@paymos.io`.
