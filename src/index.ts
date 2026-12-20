/**
 * `slate-paymos` — 100% browser-safe default entrypoint.
 *
 * Exports:
 * - Zero-dependency structural Slate types & Paymos Slate element type guards
 *   (`PaymosCheckoutElement`, `PaymosInvoiceStatusElement`, `PaymosAssetBadgeElement`,
 *   `PaymosProblemElement`, `SlateEditorLike`, `isPaymosElement`, ...)
 * - `withPaymos(editor, options?)` Slate editor plugin enforcing void/inline behavior,
 *   fail-closed Hosted Checkout URL allowlisting, prototype-pollution guards, and live
 *   credential redaction during `normalizeNode` & `insertText`
 * - Slate helper commands (`insertPaymosCheckout`, `insertPaymosInvoiceStatus`,
 *   `updatePaymosInvoiceStatus`, `insertPaymosAssetBadge`, `insertPaymosProblem`,
 *   `sanitizeSlatePaymosValue`, `createPaymosCheckoutFromInvoice`,
 *   `createPaymosInvoiceStatusFromInvoice`)
 * - XSS-safe HTML & Markdown serializers (`serializePaymosNodesToHtml`,
 *   `serializePaymosNodesToMarkdown`, `escapeHtml`)
 * - Canonical Paymos domain catalog, RFC 9457 ProblemDetails helpers, monotonic 9-state
 *   invoice reconciliation, and strictly O(N) `PaymosRedactor`
 *
 * Server-only HMAC-SHA256 signing, Merchant API v1 client, and webhook verification
 * live strictly under `slate-paymos/server`.
 */

export * from "./catalog.js";
export * from "./checkoutUrl.js";
export * from "./plugin.js";
export * from "./problemDetails.js";
export * from "./reconcile.js";
export * from "./redactor.js";
export * from "./serialize.js";
export * from "./slateTypes.js";
export * from "./transforms.js";
export * from "./types.js";
