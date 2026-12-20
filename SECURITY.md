# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `1.x`   | Yes       |

## Architecture & Credential Boundary

`slate-paymos` enforces a strict separation between browser editor code and server-side Paymos Merchant API v1 credentials:

- **Default entrypoint (`slate-paymos`):** 100% browser-safe with zero `node:*`, `Buffer`, or `process` imports. It never accepts or stores Paymos API keys (`pk_*`, `rk_*`), signing secrets (`sk_*`), or webhook secrets (`whsec_*`). The `withPaymos` Slate editor plugin automatically normalizes void nodes, validates Hosted Checkout URLs against the strict `https://checkout.paymos.io/invoice/{id}` / `https://pay.paymos.io/i/{id}` allowlist bound to `invoiceId`, and scrubs accidentally pasted credentials out of Slate text nodes and properties.
- **Server-only entrypoint (`slate-paymos/server`):** Runs exclusively on your backend (Node.js `>= 20`) for HMAC-SHA256 request signing (`PaymosMerchantSigner`), Merchant API v1 BFF calls (`PaymosServerClient`), and constant-time `X-Webhook-Signature` verification (`verifyPaymosWebhook`, `createPaymosWebhookHandler`).

## Reporting a Vulnerability

Please report security vulnerabilities responsibly by emailing **security@paymos.io**.

Do not open public GitHub issues for suspected security vulnerabilities. Include reproduction steps, affected version, and impact assessment. We acknowledge reports within 48 hours and coordinate disclosure once a fix is ready.
