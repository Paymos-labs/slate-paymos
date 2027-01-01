# Changelog

All notable changes to `slate-paymos` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.1] - 2027-01-01

- fix(plugins): normalize LF contract SHA-256 across 38 plugins and dynamic POM JAR versions in 8 Java CIs

## [1.0.0] - 2026-12-20

### Added
- Browser-safe default entrypoint (`slate-paymos`) with zero runtime dependencies and structural `slate` compatibility (`peerDependencies` optional).
- `withPaymos(editor, options?)` Slate plugin supporting 4 custom void Paymos elements (`paymos-checkout`, `paymos-invoice-status`, `paymos-asset-badge`, `paymos-problem`) with automatic `normalizeNode` invariant enforcement, strict Hosted Checkout URL allowlisting bound to `invoiceId`, prototype-pollution protection, and live credential scrubbing.
- Slate helper commands (`insertPaymosCheckout`, `updatePaymosInvoiceStatus`, `insertPaymosAssetBadge`, `insertPaymosProblem`), safe untrusted JSON deserializer (`sanitizeSlatePaymosValue`), and XSS-safe HTML/Markdown serializers (`serializePaymosNodesToHtml`, `serializePaymosNodesToMarkdown`).
- Strictly `O(N)` browser-safe `PaymosRedactor` defending against ANSI/VT500/C1 control splicing and RFC 9110 header redaction bypasses.
- Server-only `slate-paymos/server` entrypoint with `PaymosMerchantSigner` (passing all 20/20 `contract.json` vectors), hardened `PaymosServerClient` (direct `node:http`/`node:https` transport, `agent: false`, IPv4/IPv6 BigInt SSRF CIDR denylist, wall-clock Slowloris deadline, `<= 1 MiB` response cap, 3xx redirect ban), and hardened `verifyPaymosWebhook` / `createPaymosWebhookHandler` with bounded `O(1)` TTL replay store and 128-bit lease ownership tokens.
