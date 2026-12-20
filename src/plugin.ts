/**
 * Real Slate editor plugin (`withPaymos`) and strict element validators /
 * builders for `slate-paymos`.
 *
 * Enforces:
 * - `isVoid` for all 4 Paymos elements (`paymos-checkout`, `paymos-invoice-status`,
 *   `paymos-asset-badge`, `paymos-problem`)
 * - `isInline` (`true` for `paymos-asset-badge`, `false` for block Paymos nodes)
 * - `normalizeNode` enforcing:
 *   1. Strict fail-closed Hosted Checkout URL allowlist bound to `invoiceId`
 *   2. Exact 9-status / `isFinal` / `paidLateAt >= expiresAt` / atomic `(amount, currency)` invariants
 *   3. Strict 4-stablecoin vs gold-backed `XAUT` vs 45-fiat & 13-deposit vs 11-withdrawal network separation
 *   4. Automatic credential redaction (`sk_*`, `rk_*`, `pk_*`, `rs_*`, `whsec_*`, `Authorization`,
 *      `HMAC-SHA256`, `X-Webhook-Signature`) out of `Text` nodes & element properties via `PaymosRedactor`
 *   5. Single empty `{ text: "" }` child invariant on void Paymos elements
 *   6. Prototype-pollution guards (`__proto__`, `constructor`, `prototype`)
 *
 * 100% browser-safe and Node.js-safe (zero Node built-ins, zero host globals).
 */

import {
  assertCheckoutUrl,
  getPaymosAssetClass,
  isAssetCompatibleWithNetwork,
  isPaymosCryptoAsset,
  isPaymosCurrency,
  isPaymosDepositNetwork,
  isPaymosInvoiceStatus,
  isPaymosTerminalInvoiceStatus,
  MAX_PAYLOAD_BYTES,
  MAX_UNIX_TIMESTAMP_SECONDS,
  parseDecimalAmount,
  validateCheckoutUrl,
  type PaymosAssetClass,
  type PaymosCurrency,
  type PaymosDepositNetwork,
  type PaymosInvoiceStatus,
} from "./catalog.js";
import {
  buildFieldErrorMap,
  isSafeProblemCode,
  MAX_JSON_DEPTH,
  MAX_PROBLEM_ERRORS,
  MAX_PROBLEM_STRING_LENGTH,
  parseStrictJsonValue,
  PaymosBrowserCredentialError,
  PaymosHttpError,
  PaymosStateError,
  type PaymosProblemSummary,
  type ProblemDetailsData,
} from "./problemDetails.js";
import { assertValidInvoiceId } from "./reconcile.js";
import {
  containsAnchoredSecretPrefix,
  containsControlChar,
  containsLoneSurrogate,
  isWellFormedUtf8String,
  REDACTED,
  redactAndTruncate,
  redactSecrets,
  sanitizeForDisplay,
  toAsciiLowerCase,
} from "./redactor.js";
import {
  isPaymosAssetBadgeElement,
  isPaymosCheckoutElement,
  isPaymosElement,
  isPaymosInvoiceStatusElement,
  isPaymosProblemElement,
  isSlateElement,
  isSlateText,
  type PaymosAssetBadgeElement,
  type PaymosCheckoutElement,
  type PaymosInvoiceStatusElement,
  type PaymosProblemElement,
  type PaymosSlateElement,
  type SlateDataTransferLike,
  type SlateDescendant,
  type SlateEditorLike,
  type SlateElement,
  type SlateEmptyText,
  type SlateNode,
  type SlateNodeEntry,
  type SlateNormalizeNodeOptions,
  type SlatePath,
} from "./slateTypes.js";

const FORBIDDEN_OBJECT_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

const FORBIDDEN_BROWSER_OPTION_KEYS: ReadonlySet<string> = new Set([
  "apikey",
  "api_key",
  "apisecret",
  "api_secret",
  "webhooksecret",
  "webhook_secret",
  "secondarywebhooksecret",
  "secondary_webhook_secret",
  "previoussecret",
  "previous_secret",
  "secret",
]);

const ALLOWED_CHECKOUT_KEYS: ReadonlySet<string> = new Set([
  "type",
  "invoiceId",
  "paymentUrl",
  "amount",
  "currency",
  "network",
  "status",
  "isTest",
  "label",
  "children",
]);

const ALLOWED_INVOICE_STATUS_KEYS: ReadonlySet<string> = new Set([
  "type",
  "invoiceId",
  "status",
  "isFinal",
  "isTest",
  "amount",
  "currency",
  "network",
  "updatedAt",
  "expiresAt",
  "paidLateAt",
  "children",
]);

const ALLOWED_ASSET_BADGE_KEYS: ReadonlySet<string> = new Set([
  "type",
  "currency",
  "network",
  "assetClass",
  "purpose",
  "children",
]);

const ALLOWED_PROBLEM_KEYS: ReadonlySet<string> = new Set([
  "type",
  "status",
  "code",
  "title",
  "detail",
  "fieldErrors",
  "children",
]);

export type PaymosInvalidNodePolicy = "remove" | "problem";

export interface PaymosSlateViolation {
  readonly kind:
    | "invalid_checkout_node"
    | "invalid_invoice_status_node"
    | "invalid_asset_badge_node"
    | "invalid_problem_node"
    | "secret_redacted"
    | "prototype_pollution_blocked"
    | "void_children_normalized";
  readonly path: readonly number[];
  readonly code: string;
  readonly message: string;
}

export interface WithPaymosOptions {
  /**
   * Fail-closed policy when `normalizeNode` encounters an invalid or untrusted Paymos node:
   * - `"remove"` (default): removes the unsafe node from the editor.
   * - `"problem"`: replaces the unsafe node with a scrubbed `paymos-problem` callout node.
   */
  readonly invalidNodePolicy?: PaymosInvalidNodePolicy | undefined;
  /**
   * Automatically scrub Paymos credentials (`sk_*`, `rk_*`, `pk_*`, `rs_*`, `whsec_*`,
   * `Authorization`, `HMAC-SHA256`, `X-Webhook-Signature`) from `Text` nodes & string props.
   * Defaults to `true`.
   */
  readonly scrubTextSecrets?: boolean | undefined;
  /** Optional explicit secret strings to redact in addition to built-in Paymos patterns. */
  readonly extraSecrets?: readonly (string | null | undefined)[] | undefined;
  /** Optional callback invoked when `normalizeNode` remediates a violation. */
  readonly onViolation?: ((violation: PaymosSlateViolation) => void) | undefined;
}

export interface PaymosCheckoutNodeInput {
  readonly invoiceId: string;
  readonly paymentUrl: string;
  readonly amount: string;
  readonly currency: PaymosCurrency;
  readonly network?: PaymosDepositNetwork | undefined;
  readonly status: PaymosInvoiceStatus;
  readonly isTest: boolean;
  readonly label?: string | undefined;
}

export interface PaymosInvoiceStatusNodeInput {
  readonly invoiceId: string;
  readonly status: PaymosInvoiceStatus;
  readonly isFinal?: boolean | undefined;
  readonly isTest: boolean;
  readonly amount: string;
  readonly currency: PaymosCurrency;
  readonly network?: PaymosDepositNetwork | undefined;
  readonly updatedAt?: number | undefined;
  readonly expiresAt?: number | undefined;
  readonly paidLateAt?: number | undefined;
}

export interface PaymosAssetBadgeNodeInput {
  readonly currency: PaymosCurrency;
  readonly network?: PaymosDepositNetwork | undefined;
  readonly assetClass?: PaymosAssetClass | undefined;
  readonly purpose?: "deposit" | "withdrawal" | undefined;
}

export interface PaymosProblemNodeInput {
  readonly status: number;
  readonly code: string;
  readonly title: string;
  readonly detail?: string | undefined;
  readonly fieldErrors?: Readonly<Record<string, string>> | undefined;
}

export type PaymosProblemSource =
  | PaymosProblemNodeInput
  | ProblemDetailsData
  | PaymosProblemSummary
  | PaymosHttpError;

export type PaymosNodeValidationResult<T extends PaymosSlateElement> =
  | { readonly ok: true; readonly node: T; readonly scrubbed: boolean }
  | { readonly ok: false; readonly code: string; readonly message: string };

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function hasOwnForbiddenProtoKey(obj: unknown): boolean {
  if (obj === null || typeof obj !== "object") return false;
  for (const key of Object.getOwnPropertyNames(obj)) {
    if (FORBIDDEN_OBJECT_KEYS.has(key)) {
      return true;
    }
  }
  return false;
}

function isValidUnixSeconds(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 1 &&
    value <= MAX_UNIX_TIMESTAMP_SECONDS
  );
}

function isSingleEmptyTextChild(children: unknown): children is [SlateEmptyText] {
  if (!Array.isArray(children) || children.length !== 1) return false;
  const first = children[0];
  if (!isSlateText(first)) return false;
  if (first.text !== "") return false;
  const keys = Object.getOwnPropertyNames(first);
  return keys.length === 1 && keys[0] === "text";
}

function checkAllowedKeys(obj: Record<string, unknown>, allowed: ReadonlySet<string>): string | null {
  for (const key of Object.getOwnPropertyNames(obj)) {
    if (FORBIDDEN_OBJECT_KEYS.has(key)) {
      return `Forbidden prototype key "${key}".`;
    }
    if (!allowed.has(key)) {
      return `Unsupported property "${key}".`;
    }
  }
  return null;
}

function validateNetworkForCurrency(
  currency: PaymosCurrency,
  network: unknown,
  purpose: "deposit" | "withdrawal" | "invoice",
): { readonly ok: true; readonly network: PaymosDepositNetwork | undefined } | { readonly ok: false; readonly message: string } {
  if (network === undefined) {
    return { ok: true, network: undefined };
  }
  if (typeof network !== "string" || !isPaymosDepositNetwork(network)) {
    return {
      ok: false,
      message: "network must be one of the 13 canonical Paymos mainnet deposit networks.",
    };
  }
  if (isPaymosCryptoAsset(currency)) {
    const kind = purpose === "withdrawal" ? "withdrawal" : "deposit";
    if (!isAssetCompatibleWithNetwork(currency, network, kind)) {
      return {
        ok: false,
        message:
          kind === "withdrawal"
            ? `Network "${network}" is not supported for ${currency} withdrawals (NEAR and SUI are deposit-only).`
            : `Network "${network}" is not supported for ${currency} deposits.`,
      };
    }
    return { ok: true, network };
  }
  if (purpose === "invoice") {
    return { ok: true, network };
  }
  return {
    ok: false,
    message: "Fiat currencies cannot specify a blockchain network.",
  };
}

/**
 * Validates and builds a normalized `paymos-checkout` void Slate element.
 * Fails closed on any untrusted/mismatched `paymentUrl`, float amount, or invalid status.
 */
export function validatePaymosCheckoutElement(
  raw: unknown,
  extraSecrets?: readonly (string | null | undefined)[],
): PaymosNodeValidationResult<PaymosCheckoutElement> {
  if (!isPlainObject(raw)) {
    return { ok: false, code: "invalid_checkout_node", message: "paymos-checkout node must be a plain object." };
  }
  const keyErr = checkAllowedKeys(raw, ALLOWED_CHECKOUT_KEYS);
  if (keyErr !== null) {
    return { ok: false, code: "invalid_checkout_node", message: keyErr };
  }
  if (raw.type !== undefined && raw.type !== "paymos-checkout") {
    return { ok: false, code: "invalid_checkout_node", message: 'Expected type "paymos-checkout".' };
  }

  let invoiceId: string;
  try {
    invoiceId = assertValidInvoiceId(raw.invoiceId);
  } catch (err) {
    return {
      ok: false,
      code: "invalid_invoice_id",
      message: err instanceof Error ? err.message : "Invalid Paymos invoiceId.",
    };
  }

  const urlCheck = validateCheckoutUrl(raw.paymentUrl, invoiceId);
  if (!urlCheck.valid) {
    return { ok: false, code: urlCheck.reason, message: urlCheck.message };
  }

  if (typeof raw.currency !== "string" || !isPaymosCurrency(raw.currency)) {
    return {
      ok: false,
      code: "invalid_currency",
      message:
        "currency must be a canonical uppercase Paymos currency (4 stablecoins, gold-backed XAUT, or 45 ISO 4217 fiats).",
    };
  }

  const amountCheck = parseDecimalAmount(raw.amount, raw.currency);
  if (!amountCheck.valid) {
    return { ok: false, code: "invalid_amount", message: amountCheck.message };
  }

  const netCheck = validateNetworkForCurrency(raw.currency, raw.network, "invoice");
  if (!netCheck.ok) {
    return { ok: false, code: "invalid_network", message: netCheck.message };
  }

  if (!isPaymosInvoiceStatus(raw.status)) {
    return {
      ok: false,
      code: "invalid_status",
      message: "status must be one of the 9 canonical lowercase Paymos invoice statuses.",
    };
  }

  if (typeof raw.isTest !== "boolean") {
    return { ok: false, code: "invalid_environment", message: "isTest must be a strict boolean." };
  }

  let label: string | undefined;
  let scrubbed = false;
  if (raw.label !== undefined) {
    if (typeof raw.label !== "string" || containsLoneSurrogate(raw.label)) {
      return { ok: false, code: "invalid_label", message: "label must be a valid UTF-8 string." };
    }
    const cleanLabel = redactAndTruncate(raw.label, 128, extraSecrets);
    if (cleanLabel !== raw.label) {
      scrubbed = true;
    }
    if (cleanLabel.length > 0) {
      label = cleanLabel;
    }
  }

  const node: PaymosCheckoutElement = {
    type: "paymos-checkout",
    invoiceId,
    paymentUrl: urlCheck.url,
    amount: amountCheck.amount,
    currency: raw.currency,
    ...(netCheck.network !== undefined ? { network: netCheck.network } : {}),
    status: raw.status,
    isTest: raw.isTest,
    ...(label !== undefined ? { label } : {}),
    children: [{ text: "" }],
  };

  return { ok: true, node, scrubbed };
}

/**
 * Validates and builds a normalized `paymos-invoice-status` void Slate element.
 * Enforces 9 lowercase statuses, `isFinal` consistency, atomic same-domain `(amount, currency)`,
 * and `paidLateAt >= expiresAt` strictly on terminal `"expired"` or `"underpaid"` statuses.
 */
export function validatePaymosInvoiceStatusElement(
  raw: unknown,
): PaymosNodeValidationResult<PaymosInvoiceStatusElement> {
  if (!isPlainObject(raw)) {
    return {
      ok: false,
      code: "invalid_invoice_status_node",
      message: "paymos-invoice-status node must be a plain object.",
    };
  }
  const keyErr = checkAllowedKeys(raw, ALLOWED_INVOICE_STATUS_KEYS);
  if (keyErr !== null) {
    return { ok: false, code: "invalid_invoice_status_node", message: keyErr };
  }
  if (raw.type !== undefined && raw.type !== "paymos-invoice-status") {
    return {
      ok: false,
      code: "invalid_invoice_status_node",
      message: 'Expected type "paymos-invoice-status".',
    };
  }

  let invoiceId: string;
  try {
    invoiceId = assertValidInvoiceId(raw.invoiceId);
  } catch (err) {
    return {
      ok: false,
      code: "invalid_invoice_id",
      message: err instanceof Error ? err.message : "Invalid Paymos invoiceId.",
    };
  }

  if (!isPaymosInvoiceStatus(raw.status)) {
    return {
      ok: false,
      code: "invalid_status",
      message: "status must be one of the 9 canonical lowercase Paymos invoice statuses.",
    };
  }
  const status: PaymosInvoiceStatus = raw.status;
  const expectedIsFinal = isPaymosTerminalInvoiceStatus(status);
  if (raw.isFinal !== undefined) {
    if (typeof raw.isFinal !== "boolean" || raw.isFinal !== expectedIsFinal) {
      return {
        ok: false,
        code: "inconsistent_is_final",
        message: `isFinal (${String(raw.isFinal)}) contradicts status "${status}".`,
      };
    }
  }

  if (typeof raw.isTest !== "boolean") {
    return { ok: false, code: "invalid_environment", message: "isTest must be a strict boolean." };
  }

  if (typeof raw.currency !== "string" || !isPaymosCurrency(raw.currency)) {
    return {
      ok: false,
      code: "invalid_currency",
      message:
        "currency must be a canonical uppercase Paymos currency (4 stablecoins, gold-backed XAUT, or 45 ISO 4217 fiats).",
    };
  }
  const amountCheck = parseDecimalAmount(raw.amount, raw.currency);
  if (!amountCheck.valid) {
    return { ok: false, code: "invalid_amount", message: amountCheck.message };
  }

  const netCheck = validateNetworkForCurrency(raw.currency, raw.network, "invoice");
  if (!netCheck.ok) {
    return { ok: false, code: "invalid_network", message: netCheck.message };
  }

  let updatedAt: number | undefined;
  if (raw.updatedAt !== undefined) {
    if (!isValidUnixSeconds(raw.updatedAt)) {
      return {
        ok: false,
        code: "invalid_timestamp",
        message: "updatedAt must be a positive safe integer Unix timestamp in seconds.",
      };
    }
    updatedAt = raw.updatedAt;
  }

  let expiresAt: number | undefined;
  if (raw.expiresAt !== undefined) {
    if (!isValidUnixSeconds(raw.expiresAt)) {
      return {
        ok: false,
        code: "invalid_timestamp",
        message: "expiresAt must be a positive safe integer Unix timestamp in seconds.",
      };
    }
    expiresAt = raw.expiresAt;
  }

  let paidLateAt: number | undefined;
  if (raw.paidLateAt !== undefined) {
    if (!isValidUnixSeconds(raw.paidLateAt)) {
      return {
        ok: false,
        code: "invalid_paid_late_timestamp",
        message: "paidLateAt must be a positive safe integer Unix timestamp in seconds.",
      };
    }
    if (status !== "expired" && status !== "underpaid") {
      return {
        ok: false,
        code: "invalid_paid_late_status",
        message: 'paidLateAt is only valid on terminal "expired" or "underpaid" invoices.',
      };
    }
    if (expiresAt !== undefined && raw.paidLateAt < expiresAt) {
      return {
        ok: false,
        code: "invalid_paid_late_timestamp",
        message: "paidLateAt must be greater than or equal to expiresAt.",
      };
    }
    paidLateAt = raw.paidLateAt;
  }

  const node: PaymosInvoiceStatusElement = {
    type: "paymos-invoice-status",
    invoiceId,
    status,
    isFinal: expectedIsFinal,
    isTest: raw.isTest,
    amount: amountCheck.amount,
    currency: raw.currency,
    ...(netCheck.network !== undefined ? { network: netCheck.network } : {}),
    ...(updatedAt !== undefined ? { updatedAt } : {}),
    ...(expiresAt !== undefined ? { expiresAt } : {}),
    ...(paidLateAt !== undefined ? { paidLateAt } : {}),
    children: [{ text: "" }],
  };

  return { ok: true, node, scrubbed: false };
}

/**
 * Validates and builds a normalized `paymos-asset-badge` inline void Slate element.
 * Strictly separates 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`), gold-backed `XAUT`,
 * and 45 ISO 4217 fiats, plus 13 mainnet deposit networks vs 11 withdrawal networks (`NEAR`/`SUI` deposit-only).
 */
export function validatePaymosAssetBadgeElement(
  raw: unknown,
): PaymosNodeValidationResult<PaymosAssetBadgeElement> {
  if (!isPlainObject(raw)) {
    return {
      ok: false,
      code: "invalid_asset_badge_node",
      message: "paymos-asset-badge node must be a plain object.",
    };
  }
  const keyErr = checkAllowedKeys(raw, ALLOWED_ASSET_BADGE_KEYS);
  if (keyErr !== null) {
    return { ok: false, code: "invalid_asset_badge_node", message: keyErr };
  }
  if (raw.type !== undefined && raw.type !== "paymos-asset-badge") {
    return {
      ok: false,
      code: "invalid_asset_badge_node",
      message: 'Expected type "paymos-asset-badge".',
    };
  }

  if (typeof raw.currency !== "string" || !isPaymosCurrency(raw.currency)) {
    return {
      ok: false,
      code: "invalid_currency",
      message:
        "currency must be one of the 4 stablecoins (USDT, USDC, USD1, DAI), gold-backed XAUT, or 45 supported ISO 4217 fiats.",
    };
  }

  const expectedAssetClass = getPaymosAssetClass(raw.currency)!;
  if (raw.assetClass !== undefined && raw.assetClass !== expectedAssetClass) {
    return {
      ok: false,
      code: "invalid_asset_class",
      message: `Currency "${raw.currency}" has canonical assetClass "${expectedAssetClass}", not "${String(raw.assetClass)}".`,
    };
  }

  let purpose: "deposit" | "withdrawal" | undefined;
  if (raw.purpose !== undefined) {
    if (raw.purpose !== "deposit" && raw.purpose !== "withdrawal") {
      return {
        ok: false,
        code: "invalid_purpose",
        message: 'purpose must be "deposit" or "withdrawal".',
      };
    }
    purpose = raw.purpose;
  }

  const netCheck = validateNetworkForCurrency(
    raw.currency,
    raw.network,
    purpose ?? "deposit",
  );
  if (!netCheck.ok) {
    return { ok: false, code: "invalid_network", message: netCheck.message };
  }

  const node: PaymosAssetBadgeElement = {
    type: "paymos-asset-badge",
    currency: raw.currency,
    ...(netCheck.network !== undefined ? { network: netCheck.network } : {}),
    assetClass: expectedAssetClass,
    ...(purpose !== undefined ? { purpose } : {}),
    children: [{ text: "" }],
  };

  return { ok: true, node, scrubbed: false };
}

/**
 * Validates and scrubs a `paymos-problem` RFC 9457 callout void Slate element.
 */
export function validatePaymosProblemElement(
  raw: unknown,
  extraSecrets?: readonly (string | null | undefined)[],
): PaymosNodeValidationResult<PaymosProblemElement> {
  if (!isPlainObject(raw)) {
    return {
      ok: false,
      code: "invalid_problem_node",
      message: "paymos-problem node must be a plain object.",
    };
  }
  const keyErr = checkAllowedKeys(raw, ALLOWED_PROBLEM_KEYS);
  if (keyErr !== null) {
    return { ok: false, code: "invalid_problem_node", message: keyErr };
  }
  if (raw.type !== undefined && raw.type !== "paymos-problem") {
    return {
      ok: false,
      code: "invalid_problem_node",
      message: 'Expected type "paymos-problem".',
    };
  }

  if (
    typeof raw.status !== "number" ||
    !Number.isInteger(raw.status) ||
    raw.status < 400 ||
    raw.status > 599
  ) {
    return {
      ok: false,
      code: "invalid_problem_status",
      message: "paymos-problem status must be an HTTP error integer (400-599).",
    };
  }

  if (typeof raw.code !== "string" || !isSafeProblemCode(raw.code, extraSecrets)) {
    return {
      ok: false,
      code: "invalid_problem_code",
      message: "paymos-problem code must be a safe lowercase RFC 9457 error code.",
    };
  }

  if (typeof raw.title !== "string" || containsLoneSurrogate(raw.title)) {
    return {
      ok: false,
      code: "invalid_problem_title",
      message: "paymos-problem title must be a valid UTF-8 string.",
    };
  }

  let scrubbed = false;
  const cleanTitle = redactAndTruncate(raw.title, 128, extraSecrets);
  if (cleanTitle.length === 0) {
    return {
      ok: false,
      code: "invalid_problem_title",
      message: "paymos-problem title must not be empty.",
    };
  }
  if (cleanTitle !== raw.title) scrubbed = true;

  let detail: string | undefined;
  if (raw.detail !== undefined) {
    if (typeof raw.detail !== "string" || containsLoneSurrogate(raw.detail)) {
      return {
        ok: false,
        code: "invalid_problem_detail",
        message: "paymos-problem detail must be a valid UTF-8 string.",
      };
    }
    const cleanDetail = redactAndTruncate(raw.detail, MAX_PROBLEM_STRING_LENGTH, extraSecrets);
    if (cleanDetail !== raw.detail) scrubbed = true;
    if (cleanDetail.length > 0) {
      detail = cleanDetail;
    }
  }

  let fieldErrors: Record<string, string> | undefined;
  if (raw.fieldErrors !== undefined) {
    if (!isPlainObject(raw.fieldErrors) || hasOwnForbiddenProtoKey(raw.fieldErrors)) {
      return {
        ok: false,
        code: "invalid_problem_field_errors",
        message: "paymos-problem fieldErrors must be a plain string record.",
      };
    }
    const entries = Object.getOwnPropertyNames(raw.fieldErrors);
    if (entries.length > MAX_PROBLEM_ERRORS) {
      return {
        ok: false,
        code: "invalid_problem_field_errors",
        message: `paymos-problem fieldErrors must contain at most ${MAX_PROBLEM_ERRORS} entries.`,
      };
    }
const PROBLEM_FIELD_ERROR_KEY_RE = /^[A-Za-z0-9_.\-\[\]\/$]{1,128}$/;

    const cleanedMap: Record<string, string> = {};
    let count = 0;
    for (const k of entries) {
      if (
        FORBIDDEN_OBJECT_KEYS.has(k) ||
        !PROBLEM_FIELD_ERROR_KEY_RE.test(k) ||
        containsControlChar(k) ||
        containsLoneSurrogate(k) ||
        containsAnchoredSecretPrefix(k) ||
        redactSecrets(k, extraSecrets) !== k
      ) {
        return {
          ok: false,
          code: "invalid_problem_field_errors",
          message: "paymos-problem fieldErrors contains an invalid field key.",
        };
      }
      const val = raw.fieldErrors[k];
      if (typeof val !== "string" || containsLoneSurrogate(val)) {
        return {
          ok: false,
          code: "invalid_problem_field_errors",
          message: "paymos-problem fieldErrors values must be valid UTF-8 strings.",
        };
      }
      const cleanVal = redactAndTruncate(val, 256, extraSecrets) || "Validation error.";
      if (cleanVal !== val) scrubbed = true;
      cleanedMap[k] = cleanVal;
      count += 1;
    }
    if (count > 0) {
      fieldErrors = cleanedMap;
    }
  }

  const node: PaymosProblemElement = {
    type: "paymos-problem",
    status: raw.status,
    code: raw.code,
    title: cleanTitle,
    ...(detail !== undefined ? { detail } : {}),
    ...(fieldErrors !== undefined ? { fieldErrors } : {}),
    children: [{ text: "" }],
  };

  return { ok: true, node, scrubbed };
}

/** Builds a validated `PaymosCheckoutElement` (throws `RangeError` if invalid). */
export function createPaymosCheckoutElement(
  input: PaymosCheckoutNodeInput,
  extraSecrets?: readonly (string | null | undefined)[],
): PaymosCheckoutElement {
  assertCheckoutUrl(input?.paymentUrl, input?.invoiceId);
  const res = validatePaymosCheckoutElement({ ...input, type: "paymos-checkout" }, extraSecrets);
  if (!res.ok) {
    throw new RangeError(res.message);
  }
  return res.node;
}

/** Builds a validated `PaymosInvoiceStatusElement` (throws `RangeError` if invalid). */
export function createPaymosInvoiceStatusElement(
  input: PaymosInvoiceStatusNodeInput,
): PaymosInvoiceStatusElement {
  const res = validatePaymosInvoiceStatusElement({ ...input, type: "paymos-invoice-status" });
  if (!res.ok) {
    throw new RangeError(res.message);
  }
  return res.node;
}

/** Builds a validated `PaymosAssetBadgeElement` (throws `RangeError` if invalid). */
export function createPaymosAssetBadgeElement(
  input: PaymosAssetBadgeNodeInput,
): PaymosAssetBadgeElement {
  const res = validatePaymosAssetBadgeElement({ ...input, type: "paymos-asset-badge" });
  if (!res.ok) {
    throw new RangeError(res.message);
  }
  return res.node;
}

/** Builds a scrubbed, validated `PaymosProblemElement` from an error or ProblemDetails object. */
export function createPaymosProblemElement(
  source: PaymosProblemSource,
  extraSecrets?: readonly (string | null | undefined)[],
): PaymosProblemElement {
  let rawInput: PaymosProblemNodeInput;
  if (source instanceof PaymosHttpError) {
    const summary = source.toProblemSummary();
    rawInput = {
      status: summary.status,
      code: summary.code,
      title: summary.title,
      detail: summary.detail,
      ...(summary.fieldErrors !== undefined ? { fieldErrors: summary.fieldErrors } : {}),
    };
  } else if (source && typeof source === "object" && !Array.isArray(source)) {
    const rec = source as unknown as Record<string, unknown>;
    const maybeFieldErrors =
      rec.fieldErrors && isPlainObject(rec.fieldErrors)
        ? (rec.fieldErrors as Readonly<Record<string, string>>)
        : Array.isArray(rec.errors) || typeof rec.field === "string"
          ? buildFieldErrorMap(source as ProblemDetailsData)
          : undefined;
    rawInput = {
      status:
        typeof rec.status === "number" && Number.isInteger(rec.status) && rec.status >= 400 && rec.status <= 599
          ? rec.status
          : 500,
      code:
        typeof rec.code === "string" && isSafeProblemCode(rec.code, extraSecrets)
          ? rec.code
          : "paymos_error",
      title:
        typeof rec.title === "string"
          ? redactAndTruncate(rec.title, 128, extraSecrets) || "Error"
          : "Error",
      ...(typeof rec.detail === "string" && rec.detail.length > 0
        ? { detail: redactAndTruncate(rec.detail, MAX_PROBLEM_STRING_LENGTH, extraSecrets) }
        : {}),
      ...(maybeFieldErrors !== undefined ? { fieldErrors: maybeFieldErrors } : {}),
    };
  } else {
    throw new RangeError("Paymos problem input must be an object or PaymosHttpError.");
  }

  const res = validatePaymosProblemElement({ ...rawInput, type: "paymos-problem" }, extraSecrets);
  if (!res.ok) {
    throw new RangeError(res.message);
  }
  return res.node;
}

function buildFallbackProblemNode(
  code: string,
  title: string,
  detail: string,
  extraSecrets?: readonly (string | null | undefined)[],
): PaymosProblemElement {
  const safeCode = isSafeProblemCode(code, extraSecrets) ? code : "invalid_paymos_node";
  return {
    type: "paymos-problem",
    status: 400,
    code: safeCode,
    title: redactAndTruncate(title, 128, extraSecrets) || "Invalid Paymos Node",
    detail: redactAndTruncate(detail, MAX_PROBLEM_STRING_LENGTH, extraSecrets) || "Removed unsafe Paymos node.",
    children: [{ text: "" }],
  };
}

function assertSafeWithPaymosOptions(options: unknown): WithPaymosOptions {
  if (options === undefined) return {};
  if (!isPlainObject(options) || hasOwnForbiddenProtoKey(options)) {
    throw new RangeError("withPaymos options must be a plain object.");
  }
  for (const key of Object.getOwnPropertyNames(options)) {
    if (FORBIDDEN_BROWSER_OPTION_KEYS.has(toAsciiLowerCase(key))) {
      throw new PaymosBrowserCredentialError();
    }
  }
  const opts = options as WithPaymosOptions;
  if (
    opts.invalidNodePolicy !== undefined &&
    opts.invalidNodePolicy !== "remove" &&
    opts.invalidNodePolicy !== "problem"
  ) {
    throw new RangeError('withPaymos invalidNodePolicy must be "remove" or "problem".');
  }
  if (opts.scrubTextSecrets !== undefined && typeof opts.scrubTextSecrets !== "boolean") {
    throw new RangeError("withPaymos scrubTextSecrets must be a boolean.");
  }
  if (opts.onViolation !== undefined && typeof opts.onViolation !== "function") {
    throw new RangeError("withPaymos onViolation must be a function.");
  }
  return opts;
}

function normalizeVoidChildren(
  editor: SlateEditorLike,
  node: SlateElement,
  path: SlatePath,
  onViolation?: (v: PaymosSlateViolation) => void,
): boolean {
  if (isSingleEmptyTextChild(node.children)) {
    return false;
  }

  const children = node.children;
  if (children.length === 0) {
    editor.apply({
      type: "insert_node",
      path: [...path, 0],
      node: { text: "" },
    });
    onViolation?.({
      kind: "void_children_normalized",
      path: [...path],
      code: "void_children_normalized",
      message: "Restored empty text leaf on void Paymos element.",
    });
    return true;
  }

  if (children.length > 1) {
    for (let idx = children.length - 1; idx >= 1; idx -= 1) {
      editor.apply({
        type: "remove_node",
        path: [...path, idx],
        node: children[idx]!,
      });
    }
    onViolation?.({
      kind: "void_children_normalized",
      path: [...path],
      code: "void_children_normalized",
      message: "Trimmed extra children on void Paymos element.",
    });
    return true;
  }

  const onlyChild = children[0]!;
  const childPath = [...path, 0];
  if (!isSlateText(onlyChild)) {
    editor.apply({ type: "remove_node", path: childPath, node: onlyChild });
    editor.apply({ type: "insert_node", path: childPath, node: { text: "" } });
    onViolation?.({
      kind: "void_children_normalized",
      path: [...path],
      code: "void_children_normalized",
      message: "Replaced non-text child on void Paymos element with empty text leaf.",
    });
    return true;
  }

  let mutated = false;
  if (onlyChild.text.length > 0) {
    editor.apply({
      type: "remove_text",
      path: childPath,
      offset: 0,
      text: onlyChild.text,
    });
    mutated = true;
  }

  const extraMarkProps: Record<string, unknown> = {};
  const newMarkProps: Record<string, unknown> = {};
  let hasExtraMarks = false;
  for (const k of Object.getOwnPropertyNames(onlyChild)) {
    if (k !== "text") {
      extraMarkProps[k] = (onlyChild as unknown as Record<string, unknown>)[k];
      newMarkProps[k] = undefined;
      hasExtraMarks = true;
    }
  }
  if (hasExtraMarks) {
    editor.apply({
      type: "set_node",
      path: childPath,
      properties: extraMarkProps,
      newProperties: newMarkProps,
    });
    mutated = true;
  }

  if (mutated) {
    onViolation?.({
      kind: "void_children_normalized",
      path: [...path],
      code: "void_children_normalized",
      message: "Cleared non-empty text or marks inside void Paymos element.",
    });
  }
  return mutated;
}

function safeDeepEqual(
  a: unknown,
  b: unknown,
  seen: Map<object, Set<object>> = new Map(),
  depth = 0,
): boolean {
  if (Object.is(a, b)) return true;
  if (depth > MAX_JSON_DEPTH) return false;
  if (a === null || b === null || typeof a !== "object" || typeof b !== "object") {
    return false;
  }
  const aIsArr = Array.isArray(a);
  const bIsArr = Array.isArray(b);
  if (aIsArr !== bIsArr) return false;

  let visitedForA = seen.get(a);
  if (visitedForA?.has(b)) return true;
  if (!visitedForA) {
    visitedForA = new Set<object>();
    seen.set(a, visitedForA);
  }
  visitedForA.add(b);

  if (aIsArr && bIsArr) {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i += 1) {
      if (!safeDeepEqual(a[i], b[i], seen, depth + 1)) return false;
    }
    return true;
  }

  const aRec = a as Record<string, unknown>;
  const bRec = b as Record<string, unknown>;
  const aKeys = Object.getOwnPropertyNames(aRec);
  const bKeys = Object.getOwnPropertyNames(bRec);
  if (aKeys.length !== bKeys.length) return false;
  for (const key of aKeys) {
    if (!Object.prototype.hasOwnProperty.call(bRec, key)) return false;
    if (!safeDeepEqual(aRec[key], bRec[key], seen, depth + 1)) return false;
  }
  return true;
}

function applyNodeDiffIfNeeded(
  editor: SlateEditorLike,
  path: SlatePath,
  current: Record<string, unknown>,
  canonical: Record<string, unknown>,
): boolean {
  const properties: Record<string, unknown> = {};
  const newProperties: Record<string, unknown> = {};
  let changed = false;

  const allKeys = new Set([
    ...Object.getOwnPropertyNames(current),
    ...Object.getOwnPropertyNames(canonical),
  ]);
  for (const key of allKeys) {
    if (key === "children") continue;
    const oldVal = current[key];
    const nextVal = canonical[key];
    if (!safeDeepEqual(oldVal, nextVal)) {
      properties[key] = oldVal;
      newProperties[key] = nextVal;
      changed = true;
    }
  }

  if (changed) {
    editor.apply({
      type: "set_node",
      path,
      properties,
      newProperties,
    });
  }
  return changed;
}

function getSlateNodeAtPath(editor: SlateEditorLike, path: SlatePath): SlateNode | undefined {
  let current: SlateNode = editor;
  for (const idx of path) {
    if (!current || typeof current !== "object" || !("children" in current)) {
      return undefined;
    }
    const children = (current as { children?: unknown }).children;
    if (!Array.isArray(children) || idx < 0 || idx >= children.length) {
      return undefined;
    }
    current = children[idx] as SlateNode;
  }
  return current;
}

function isInlineHostingParent(
  editor: SlateEditorLike,
  node: SlateElement,
  path: SlatePath,
): boolean {
  if (path.length < 2) return false;
  if (isPaymosAssetBadgeElement(node) || editor.isInline(node)) {
    return true;
  }
  const parent = getSlateNodeAtPath(editor, path.slice(0, -1));
  if (!parent || !isSlateElement(parent)) return true;
  for (const sibling of parent.children) {
    if (sibling === node) continue;
    if (isSlateText(sibling) || (isSlateElement(sibling) && editor.isInline(sibling))) {
      return true;
    }
  }
  return false;
}

function handleInvalidPaymosNode(
  editor: SlateEditorLike,
  node: SlateElement,
  path: SlatePath,
  policy: PaymosInvalidNodePolicy,
  kind: PaymosSlateViolation["kind"],
  code: string,
  message: string,
  extraSecrets?: readonly (string | null | undefined)[],
  onViolation?: (v: PaymosSlateViolation) => void,
): void {
  onViolation?.({
    kind,
    path: [...path],
    code,
    message,
  });

  if (policy === "problem") {
    const replacement = buildFallbackProblemNode(code, "Blocked Unsafe Paymos Node", message, extraSecrets);
    if (isInlineHostingParent(editor, node, path)) {
      // NEVER insert a block `paymos-problem` inside an inline/text parent (e.g. a paragraph);
      // remove the invalid inline node and insert the problem block after the enclosing top-level
      // block so all sibling paragraph text is preserved in real Slate.
      editor.apply({ type: "remove_node", path, node });
      const hoistPath: SlatePath = [Math.min(path[0]! + 1, editor.children.length)];
      editor.apply({ type: "insert_node", path: hoistPath, node: replacement });
      return;
    }
    editor.apply({ type: "remove_node", path, node });
    editor.apply({ type: "insert_node", path, node: replacement });
    return;
  }

  editor.apply({ type: "remove_node", path, node });
}

const MAX_SANITIZE_NODES = 10_000;

function scrubPropertyKey(
  rawKey: string,
  scrubTextSecrets: boolean,
  extraSecrets?: readonly (string | null | undefined)[],
): string {
  const safe = isWellFormedUtf8String(rawKey)
    ? rawKey
    : sanitizeForDisplay(rawKey, extraSecrets);
  return scrubTextSecrets ? redactSecrets(safe, extraSecrets) : safe;
}

function scrubNodePropValue(
  value: unknown,
  extraSecrets: readonly (string | null | undefined)[] | undefined,
  active: WeakSet<object>,
  depth: number,
): { readonly changed: boolean; readonly value: unknown } {
  if (depth > MAX_JSON_DEPTH) {
    return { changed: true, value: REDACTED };
  }
  if (typeof value === "string") {
    const clean = isWellFormedUtf8String(value)
      ? redactSecrets(value, extraSecrets)
      : sanitizeForDisplay(value, extraSecrets);
    return { changed: clean !== value, value: clean };
  }
  if (value === null || typeof value !== "object") {
    return { changed: false, value };
  }
  if (active.has(value)) {
    return { changed: false, value };
  }
  active.add(value);
  try {
    if (Array.isArray(value)) {
      let anyChanged = false;
      const out = new Array<unknown>(value.length);
      for (let i = 0; i < value.length; i += 1) {
        const res = scrubNodePropValue(value[i], extraSecrets, active, depth + 1);
        if (res.changed) anyChanged = true;
        out[i] = res.value;
      }
      return anyChanged ? { changed: true, value: out } : { changed: false, value };
    }
    if (!isPlainObject(value)) {
      return { changed: false, value };
    }
    let anyChanged = false;
    const out: Record<string, unknown> = {};
    for (const rawKey of Object.getOwnPropertyNames(value)) {
      if (FORBIDDEN_OBJECT_KEYS.has(rawKey)) {
        anyChanged = true;
        continue;
      }
      const cleanKey = scrubPropertyKey(rawKey, true, extraSecrets);
      if (cleanKey !== rawKey) anyChanged = true;
      if (FORBIDDEN_OBJECT_KEYS.has(cleanKey)) {
        anyChanged = true;
        continue;
      }
      const res = scrubNodePropValue(value[rawKey], extraSecrets, active, depth + 1);
      if (res.changed) anyChanged = true;
      out[cleanKey] = res.value;
    }
    return anyChanged ? { changed: true, value: out } : { changed: false, value };
  } finally {
    active.delete(value);
  }
}

function scrubNodeOwnProperties(
  rec: Record<string, unknown>,
  skipKeys: ReadonlySet<string>,
  extraSecrets: readonly (string | null | undefined)[] | undefined,
): {
  readonly dirty: boolean;
  readonly properties: Record<string, unknown>;
  readonly newProperties: Record<string, unknown>;
} {
  const properties: Record<string, unknown> = {};
  const newProperties: Record<string, unknown> = {};
  const active = new WeakSet<object>();
  let dirty = false;

  for (const rawKey of Object.getOwnPropertyNames(rec)) {
    if (skipKeys.has(rawKey) || FORBIDDEN_OBJECT_KEYS.has(rawKey)) continue;
    const rawVal = rec[rawKey];
    const cleanKey = scrubPropertyKey(rawKey, true, extraSecrets);
    const valRes = scrubNodePropValue(rawVal, extraSecrets, active, 0);

    if (cleanKey !== rawKey) {
      properties[rawKey] = rawVal;
      newProperties[rawKey] = undefined;
      if (!FORBIDDEN_OBJECT_KEYS.has(cleanKey) && !skipKeys.has(cleanKey)) {
        properties[cleanKey] = rec[cleanKey];
        newProperties[cleanKey] = valRes.value;
      }
      dirty = true;
    } else if (valRes.changed) {
      properties[rawKey] = rawVal;
      newProperties[rawKey] = valRes.value;
      dirty = true;
    }
  }

  return { dirty, properties, newProperties };
}

const SKIP_TEXT_PROP_KEYS: ReadonlySet<string> = new Set(["text"]);
const SKIP_ELEMENT_PROP_KEYS: ReadonlySet<string> = new Set(["children", "type"]);

function sanitizeJsonStructureInternal(
  value: unknown,
  scrubTextSecrets: boolean,
  extraSecrets: readonly (string | null | undefined)[] | undefined,
  active: WeakSet<object>,
  depth: number,
  counter: { count: number },
  onScrub?: () => void,
): unknown {
  if (depth > MAX_JSON_DEPTH) {
    throw new PaymosStateError(
      `Slate document exceeded maximum nesting depth (${MAX_JSON_DEPTH}).`,
    );
  }
  if (value === null || typeof value === "boolean" || typeof value === "number") {
    if (typeof value === "number" && !Number.isFinite(value)) return undefined;
    return value;
  }
  if (typeof value === "string") {
    const cleanStr = isWellFormedUtf8String(value) ? value : sanitizeForDisplay(value, extraSecrets);
    const finalStr = scrubTextSecrets ? redactSecrets(cleanStr, extraSecrets) : cleanStr;
    if (finalStr !== value) onScrub?.();
    return finalStr;
  }
  if (typeof value !== "object") {
    return undefined;
  }
  if (active.has(value)) {
    throw new PaymosStateError("Circular reference detected in Slate document.");
  }
  counter.count += 1;
  if (counter.count > MAX_SANITIZE_NODES) {
    throw new PaymosStateError(
      `Slate document exceeded maximum node budget (${MAX_SANITIZE_NODES}).`,
    );
  }
  active.add(value);
  try {
    if (Array.isArray(value)) {
      const out: unknown[] = [];
      for (const item of value) {
        const cloned = sanitizeJsonStructureInternal(
          item,
          scrubTextSecrets,
          extraSecrets,
          active,
          depth + 1,
          counter,
          onScrub,
        );
        if (cloned !== undefined) out.push(cloned);
      }
      return out;
    }
    if (!isPlainObject(value)) {
      return undefined;
    }
    const out: Record<string, unknown> = {};
    for (const rawKey of Object.getOwnPropertyNames(value)) {
      if (FORBIDDEN_OBJECT_KEYS.has(rawKey)) {
        onScrub?.();
        continue;
      }
      const cleanKey = scrubPropertyKey(rawKey, scrubTextSecrets, extraSecrets);
      if (cleanKey !== rawKey) onScrub?.();
      if (FORBIDDEN_OBJECT_KEYS.has(cleanKey)) continue;
      const cloned = sanitizeJsonStructureInternal(
        value[rawKey],
        scrubTextSecrets,
        extraSecrets,
        active,
        depth + 1,
        counter,
        onScrub,
      );
      if (cloned !== undefined) {
        out[cleanKey] = cloned;
      }
    }
    return out;
  } finally {
    active.delete(value);
  }
}

function sanitizeDescendantNodeInternal(
  rawNode: unknown,
  policy: PaymosInvalidNodePolicy,
  scrubTextSecrets: boolean,
  extraSecrets: readonly (string | null | undefined)[] | undefined,
  active: WeakSet<object>,
  depth: number,
  counter: { count: number },
  inInlineParent: boolean,
  hoistedProblems: PaymosProblemElement[],
  onScrub?: () => void,
): SlateDescendant | null {
  if (depth > MAX_JSON_DEPTH) {
    throw new PaymosStateError(
      `Slate document exceeded maximum nesting depth (${MAX_JSON_DEPTH}).`,
    );
  }
  if (!isPlainObject(rawNode)) {
    return null;
  }
  if (active.has(rawNode)) {
    throw new PaymosStateError("Circular reference detected in Slate document.");
  }
  counter.count += 1;
  if (counter.count > MAX_SANITIZE_NODES) {
    throw new PaymosStateError(
      `Slate document exceeded maximum node budget (${MAX_SANITIZE_NODES}).`,
    );
  }

  const emitInvalidProblem = (code: string, title: string, detail: string): SlateDescendant | null => {
    onScrub?.();
    if (policy !== "problem") return null;
    const problemNode = createPaymosProblemElement(
      { status: 400, code, title, detail },
      extraSecrets,
    );
    if (inInlineParent) {
      hoistedProblems.push(problemNode);
      return null;
    }
    return problemNode;
  };

  active.add(rawNode);
  try {
    const isPaymosCandidate =
      isPaymosElement(rawNode) ||
      rawNode.type === "paymos-checkout" ||
      rawNode.type === "paymos-invoice-status" ||
      rawNode.type === "paymos-asset-badge" ||
      rawNode.type === "paymos-problem";

    if (isPaymosCandidate) {
      if (hasOwnForbiddenProtoKey(rawNode)) {
        return emitInvalidProblem(
          "prototype_pollution_blocked",
          "Blocked Unsafe Paymos Node",
          "Removed Paymos node containing forbidden prototype keys.",
        );
      }

      if (rawNode.type === "paymos-checkout") {
        const res = validatePaymosCheckoutElement(rawNode, extraSecrets);
        if (res.ok) {
          if (res.scrubbed) onScrub?.();
          return res.node;
        }
        return emitInvalidProblem(res.code, "Blocked Unsafe Paymos Checkout", res.message);
      }

      if (rawNode.type === "paymos-invoice-status") {
        const res = validatePaymosInvoiceStatusElement(rawNode);
        if (res.ok) return res.node;
        return emitInvalidProblem(res.code, "Blocked Invalid Paymos Status", res.message);
      }

      if (rawNode.type === "paymos-asset-badge") {
        const res = validatePaymosAssetBadgeElement(rawNode);
        if (res.ok) return res.node;
        // `paymos-asset-badge` is always inline; hoist any replacement block problem node
        // when nested (`depth > 0`) so enclosing paragraph text is never corrupted.
        onScrub?.();
        if (policy !== "problem") return null;
        const problemNode = createPaymosProblemElement(
          {
            status: 400,
            code: res.code,
            title: "Blocked Invalid Paymos Asset Badge",
            detail: res.message,
          },
          extraSecrets,
        );
        if (depth > 0 || inInlineParent) {
          hoistedProblems.push(problemNode);
          return null;
        }
        return problemNode;
      }

      if (rawNode.type === "paymos-problem") {
        const res = validatePaymosProblemElement(rawNode, extraSecrets);
        if (res.ok) {
          if (res.scrubbed) onScrub?.();
          return res.node;
        }
        return emitInvalidProblem(res.code, "Blocked Invalid Paymos Problem", res.message);
      }
    }

    if (isSlateText(rawNode)) {
      const cleanText = isWellFormedUtf8String(rawNode.text)
        ? scrubTextSecrets
          ? redactSecrets(rawNode.text, extraSecrets)
          : rawNode.text
        : sanitizeForDisplay(rawNode.text, extraSecrets);
      if (cleanText !== rawNode.text) onScrub?.();
      const out: Record<string, unknown> = { text: cleanText };
      for (const rawKey of Object.getOwnPropertyNames(rawNode)) {
        if (rawKey === "text") continue;
        if (FORBIDDEN_OBJECT_KEYS.has(rawKey)) {
          onScrub?.();
          continue;
        }
        const cleanKey = scrubPropertyKey(rawKey, scrubTextSecrets, extraSecrets);
        if (cleanKey !== rawKey) onScrub?.();
        if (FORBIDDEN_OBJECT_KEYS.has(cleanKey) || cleanKey === "text") continue;
        const cloned = sanitizeJsonStructureInternal(
          rawNode[rawKey],
          scrubTextSecrets,
          extraSecrets,
          active,
          depth + 1,
          counter,
          onScrub,
        );
        if (cloned !== undefined) {
          out[cleanKey] = cloned;
        }
      }
      return out as unknown as SlateDescendant;
    }

    if (isSlateElement(rawNode)) {
      const hasInlineOrTextChild = rawNode.children.some(
        (child) =>
          isSlateText(child) ||
          (isPlainObject(child) && child.type === "paymos-asset-badge"),
      );
      const cleanChildren: SlateDescendant[] = [];
      for (const child of rawNode.children) {
        const sanitizedChild = sanitizeDescendantNodeInternal(
          child,
          policy,
          scrubTextSecrets,
          extraSecrets,
          active,
          depth + 1,
          counter,
          hasInlineOrTextChild,
          hoistedProblems,
          onScrub,
        );
        if (sanitizedChild !== null) {
          cleanChildren.push(sanitizedChild);
        }
      }
      if (cleanChildren.length === 0) {
        cleanChildren.push({ text: "" });
      }
      const out: Record<string, unknown> = {};
      for (const rawKey of Object.getOwnPropertyNames(rawNode)) {
        if (rawKey === "children") continue;
        if (FORBIDDEN_OBJECT_KEYS.has(rawKey)) {
          onScrub?.();
          continue;
        }
        const cleanKey = scrubPropertyKey(rawKey, scrubTextSecrets, extraSecrets);
        if (cleanKey !== rawKey) onScrub?.();
        if (FORBIDDEN_OBJECT_KEYS.has(cleanKey) || cleanKey === "children") continue;
        const cloned = sanitizeJsonStructureInternal(
          rawNode[rawKey],
          scrubTextSecrets,
          extraSecrets,
          active,
          depth + 1,
          counter,
          onScrub,
        );
        if (cloned !== undefined) {
          out[cleanKey] = cloned;
        }
      }
      out.children = cleanChildren;
      return out as unknown as SlateDescendant;
    }

    return null;
  } finally {
    active.delete(rawNode);
  }
}

/** @internal Shared deep-cloning sanitizer used by both `withPaymos` and `sanitizeSlatePaymosValue`. */
export function sanitizeSlatePaymosNodesInternal(
  nodesOrJson: unknown,
  options?: {
    readonly invalidNodePolicy?: PaymosInvalidNodePolicy | undefined;
    readonly scrubTextSecrets?: boolean | undefined;
    readonly extraSecrets?: readonly (string | null | undefined)[] | undefined;
    readonly maxBytes?: number | undefined;
    readonly onScrub?: (() => void) | undefined;
  },
): SlateDescendant[] {
  const policy: PaymosInvalidNodePolicy = options?.invalidNodePolicy ?? "remove";
  if (policy !== "remove" && policy !== "problem") {
    throw new RangeError('sanitizeSlatePaymosValue invalidNodePolicy must be "remove" or "problem".');
  }
  const scrubTextSecrets = options?.scrubTextSecrets !== false;
  const extraSecrets = options?.extraSecrets;
  const maxBytes = options?.maxBytes ?? MAX_PAYLOAD_BYTES;

  let rawArray: unknown;
  if (typeof nodesOrJson === "string" || nodesOrJson instanceof Uint8Array) {
    const parsed = parseStrictJsonValue(nodesOrJson, maxBytes);
    if (!parsed.ok) {
      throw new PaymosStateError(parsed.message);
    }
    rawArray = parsed.value;
  } else {
    rawArray = nodesOrJson;
  }

  if (!Array.isArray(rawArray)) {
    throw new PaymosStateError("Slate document value must be an array of Slate nodes.");
  }

  const active = new WeakSet<object>();
  const counter = { count: 0 };
  const sanitized: SlateDescendant[] = [];

  for (const item of rawArray) {
    const hoistedProblems: PaymosProblemElement[] = [];
    const clean = sanitizeDescendantNodeInternal(
      item,
      policy,
      scrubTextSecrets,
      extraSecrets,
      active,
      0,
      counter,
      false,
      hoistedProblems,
      options?.onScrub,
    );
    if (clean !== null) {
      sanitized.push(clean);
    }
    for (const problem of hoistedProblems) {
      sanitized.push(problem);
    }
  }

  return sanitized;
}

const BASE64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64_DECODE_MAP = (() => {
  const map = new Int8Array(128).fill(-1);
  for (let i = 0; i < BASE64_CHARS.length; i += 1) {
    map[BASE64_CHARS.charCodeAt(i)] = i;
  }
  return map;
})();

function decodeBase64ToBytes(input: string): Uint8Array | null {
  const cleaned = input.replace(/[\r\n\t ]+/g, "");
  if (cleaned.length === 0 || cleaned.length % 4 !== 0) return null;
  let padding = 0;
  if (cleaned.endsWith("==")) padding = 2;
  else if (cleaned.endsWith("=")) padding = 1;
  const outLen = (cleaned.length / 4) * 3 - padding;
  const out = new Uint8Array(outLen);
  let outIdx = 0;
  for (let i = 0; i < cleaned.length; i += 4) {
    const c0 = cleaned.charCodeAt(i);
    const c1 = cleaned.charCodeAt(i + 1);
    const c2 = cleaned.charCodeAt(i + 2);
    const c3 = cleaned.charCodeAt(i + 3);
    const v0 = c0 < 128 ? BASE64_DECODE_MAP[c0]! : -1;
    const v1 = c1 < 128 ? BASE64_DECODE_MAP[c1]! : -1;
    const v2 = c2 === 0x3d ? 0 : c2 < 128 ? BASE64_DECODE_MAP[c2]! : -1;
    const v3 = c3 === 0x3d ? 0 : c3 < 128 ? BASE64_DECODE_MAP[c3]! : -1;
    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) return null;
    if ((c2 === 0x3d || c3 === 0x3d) && i + 4 !== cleaned.length) return null;
    const triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    if (outIdx < outLen) out[outIdx++] = (triple >>> 16) & 0xff;
    if (outIdx < outLen) out[outIdx++] = (triple >>> 8) & 0xff;
    if (outIdx < outLen) out[outIdx++] = triple & 0xff;
  }
  return out;
}

function encodeBytesToBase64(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i]!;
    const has1 = i + 1 < bytes.length;
    const has2 = i + 2 < bytes.length;
    const b1 = has1 ? bytes[i + 1]! : 0;
    const b2 = has2 ? bytes[i + 2]! : 0;
    const triple = (b0 << 16) | (b1 << 8) | b2;
    out += BASE64_CHARS[(triple >>> 18) & 0x3f]!;
    out += BASE64_CHARS[(triple >>> 12) & 0x3f]!;
    out += has1 ? BASE64_CHARS[(triple >>> 6) & 0x3f]! : "=";
    out += has2 ? BASE64_CHARS[triple & 0x3f]! : "=";
  }
  return out;
}

function encodeAsciiStringToBytes(str: string): Uint8Array {
  const bytes = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i += 1) {
    bytes[i] = str.charCodeAt(i) & 0xff;
  }
  return bytes;
}

function decodeAsciiOrUtf8Bytes(bytes: Uint8Array): string | null {
  let out = "";
  for (let i = 0; i < bytes.length; ) {
    const b0 = bytes[i]!;
    if (b0 < 0x80) {
      out += String.fromCharCode(b0);
      i += 1;
    } else if ((b0 & 0xe0) === 0xc0 && i + 1 < bytes.length) {
      const b1 = bytes[i + 1]!;
      if ((b1 & 0xc0) !== 0x80) return null;
      const cp = ((b0 & 0x1f) << 6) | (b1 & 0x3f);
      if (cp < 0x80) return null;
      out += String.fromCharCode(cp);
      i += 2;
    } else if ((b0 & 0xf0) === 0xe0 && i + 2 < bytes.length) {
      const b1 = bytes[i + 1]!;
      const b2 = bytes[i + 2]!;
      if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80) return null;
      const cp = ((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f);
      if (cp < 0x800 || (cp >= 0xd800 && cp <= 0xdfff)) return null;
      out += String.fromCharCode(cp);
      i += 3;
    } else if ((b0 & 0xf8) === 0xf0 && i + 3 < bytes.length) {
      const b1 = bytes[i + 1]!;
      const b2 = bytes[i + 2]!;
      const b3 = bytes[i + 3]!;
      if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80 || (b3 & 0xc0) !== 0x80) return null;
      const cp = ((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f);
      if (cp < 0x10000 || cp > 0x10ffff) return null;
      const u = cp - 0x10000;
      out += String.fromCharCode(0xd800 + (u >> 10), 0xdc00 + (u & 0x3ff));
      i += 4;
    } else {
      return null;
    }
  }
  return out;
}

function sanitizeEncodedSlateFragment(
  encoded: string,
  policy: PaymosInvalidNodePolicy,
  scrubTextSecrets: boolean,
  extraSecrets: readonly (string | null | undefined)[] | undefined,
  onViolation?: (v: PaymosSlateViolation) => void,
): string {
  if (encoded.length === 0 || encoded.length > MAX_PAYLOAD_BYTES * 2) return "";
  try {
    const decodedBytes = decodeBase64ToBytes(encoded);
    if (decodedBytes === null || decodedBytes.byteLength > MAX_PAYLOAD_BYTES) {
      return "";
    }
    const rawStr = decodeAsciiOrUtf8Bytes(decodedBytes);
    if (rawStr === null) return "";
    let jsonStr = rawStr;
    if (rawStr.includes("%")) {
      try {
        jsonStr = decodeURIComponent(rawStr);
      } catch {
        return "";
      }
    }
    let scrubbed = false;
    const sanitized = sanitizeSlatePaymosNodesInternal(jsonStr, {
      invalidNodePolicy: policy,
      scrubTextSecrets,
      extraSecrets,
      onScrub: () => {
        scrubbed = true;
      },
    });
    if (scrubbed) {
      onViolation?.({
        kind: "secret_redacted",
        path: [],
        code: "secret_redacted",
        message: "Sanitized pasted Slate fragment in insertData.",
      });
    }
    return encodeBytesToBase64(encodeAsciiStringToBytes(encodeURIComponent(JSON.stringify(sanitized))));
  } catch {
    onViolation?.({
      kind: "secret_redacted",
      path: [],
      code: "invalid_fragment_blocked",
      message: "Blocked malformed Slate fragment in insertData.",
    });
    return "";
  }
}

/**
 * Composable Slate editor plugin (`withPaymos`) registering Paymos void/inline
 * element behavior, live secret redaction, prototype-pollution protection, and
 * fail-closed `normalizeNode` validation.
 */
export function withPaymos<TEditor extends SlateEditorLike>(
  editor: TEditor,
  options?: WithPaymosOptions,
): TEditor {
  if (!editor || typeof editor !== "object") {
    throw new RangeError("withPaymos requires a valid Slate editor instance.");
  }
  const opts = assertSafeWithPaymosOptions(options);
  const policy: PaymosInvalidNodePolicy = opts.invalidNodePolicy ?? "remove";
  const scrubTextSecrets = opts.scrubTextSecrets !== false;
  const extraSecrets = opts.extraSecrets;
  const onViolation = opts.onViolation;

  const originalIsVoid = editor.isVoid.bind(editor);
  const originalIsInline = editor.isInline.bind(editor);
  const originalMarkableVoid =
    typeof editor.markableVoid === "function" ? editor.markableVoid.bind(editor) : undefined;
  const originalNormalizeNode = editor.normalizeNode.bind(editor);
  const originalInsertText =
    typeof editor.insertText === "function" ? editor.insertText.bind(editor) : undefined;
  const originalInsertFragment =
    typeof editor.insertFragment === "function" ? editor.insertFragment.bind(editor) : undefined;
  const originalInsertData =
    typeof editor.insertData === "function" ? editor.insertData.bind(editor) : undefined;

  editor.isVoid = (element: SlateElement): boolean => {
    if (isPaymosElement(element)) {
      return true;
    }
    return originalIsVoid(element);
  };

  editor.isInline = (element: SlateElement): boolean => {
    if (isPaymosAssetBadgeElement(element)) {
      return true;
    }
    if (
      isPaymosCheckoutElement(element) ||
      isPaymosInvoiceStatusElement(element) ||
      isPaymosProblemElement(element)
    ) {
      return false;
    }
    return originalIsInline(element);
  };

  if (originalMarkableVoid) {
    editor.markableVoid = (element: SlateElement): boolean => {
      if (isPaymosElement(element)) {
        return false;
      }
      return originalMarkableVoid(element);
    };
  }

  if (originalInsertText) {
    editor.insertText = (text: string): void => {
      if (scrubTextSecrets && typeof text === "string" && text.length > 0) {
        const scrubbed = redactSecrets(text, extraSecrets);
        if (scrubbed !== text) {
          onViolation?.({
            kind: "secret_redacted",
            path: [],
            code: "secret_redacted",
            message: "Scrubbed credential pattern from inserted text.",
          });
          originalInsertText(scrubbed);
          return;
        }
      }
      originalInsertText(text);
    };
  }

  if (originalInsertFragment) {
    editor.insertFragment = (fragment: SlateNode[]): void => {
      if (!Array.isArray(fragment)) {
        return;
      }
      let scrubbed = false;
      let sanitized: SlateDescendant[];
      try {
        sanitized = sanitizeSlatePaymosNodesInternal(fragment, {
          invalidNodePolicy: policy,
          scrubTextSecrets,
          extraSecrets,
          onScrub: () => {
            scrubbed = true;
          },
        });
      } catch {
        onViolation?.({
          kind: "secret_redacted",
          path: [],
          code: "invalid_fragment_blocked",
          message: "Blocked unsafe or malformed Slate fragment in insertFragment.",
        });
        return;
      }
      if (scrubbed) {
        onViolation?.({
          kind: "secret_redacted",
          path: [],
          code: "secret_redacted",
          message: "Sanitized Slate fragment before insertFragment.",
        });
      }
      if (sanitized.length === 0) {
        return;
      }
      originalInsertFragment(sanitized);
    };
  }

  if (originalInsertData) {
    editor.insertData = (data: SlateDataTransferLike): void => {
      if (!data || typeof data.getData !== "function") {
        originalInsertData(data);
        return;
      }
      const safeGetData = (format: string): string => {
        const raw = data.getData(format);
        if (typeof raw !== "string" || raw.length === 0) return "";
        const lowerFmt = toAsciiLowerCase(format.trim());
        if (lowerFmt === "application/x-slate-fragment") {
          return sanitizeEncodedSlateFragment(raw, policy, scrubTextSecrets, extraSecrets, onViolation);
        }
        if (scrubTextSecrets) {
          const clean = redactSecrets(raw, extraSecrets);
          if (clean !== raw) {
            onViolation?.({
              kind: "secret_redacted",
              path: [],
              code: "secret_redacted",
              message: "Scrubbed credential pattern from clipboard data in insertData.",
            });
          }
          return clean;
        }
        return raw;
      };
      const wrappedData: SlateDataTransferLike =
        typeof Proxy === "function"
          ? new Proxy(data, {
              get(target, prop) {
                if (prop === "getData") return safeGetData;
                const val = Reflect.get(target, prop, target);
                return typeof val === "function" ? val.bind(target) : val;
              },
            })
          : {
              get types() {
                return data.types;
              },
              getData: safeGetData,
            };
      originalInsertData(wrappedData);
    };
  }

  editor.normalizeNode = (
    entry: SlateNodeEntry,
    normalizeOptions?: SlateNormalizeNodeOptions,
  ): void => {
    const [node, path] = entry;

    // 1. Prototype-pollution guard on any element or text node
    if (path.length > 0 && hasOwnForbiddenProtoKey(node)) {
      if (isPaymosElement(node)) {
        handleInvalidPaymosNode(
          editor,
          node,
          path,
          policy,
          "prototype_pollution_blocked",
          "prototype_pollution_blocked",
          "Blocked prototype-polluting property on Paymos Slate node.",
          extraSecrets,
          onViolation,
        );
        return;
      }
      const cleaned: Record<string, unknown> = {};
      for (const k of Object.getOwnPropertyNames(node)) {
        if (!FORBIDDEN_OBJECT_KEYS.has(k)) {
          cleaned[k] = (node as unknown as Record<string, unknown>)[k];
        }
      }
      editor.apply({ type: "remove_node", path, node });
      editor.apply({ type: "insert_node", path, node: cleaned as unknown as SlateElement });
      onViolation?.({
        kind: "prototype_pollution_blocked",
        path: [...path],
        code: "prototype_pollution_blocked",
        message: "Stripped forbidden prototype key from Slate node.",
      });
      return;
    }

    // 2. Scrub accidentally pasted Paymos credentials in Text nodes & custom text marks
    if (isSlateText(node)) {
      if (scrubTextSecrets) {
        if (typeof node.text === "string" && node.text.length > 0) {
          const scrubbed = redactSecrets(node.text, extraSecrets);
          if (scrubbed !== node.text) {
            editor.apply({ type: "remove_text", path, offset: 0, text: node.text });
            editor.apply({ type: "insert_text", path, offset: 0, text: scrubbed });
            onViolation?.({
              kind: "secret_redacted",
              path: [...path],
              code: "secret_redacted",
              message: "Scrubbed Paymos credential pattern from Slate text node.",
            });
            return;
          }
        }
        const markDiff = scrubNodeOwnProperties(
          node as unknown as Record<string, unknown>,
          SKIP_TEXT_PROP_KEYS,
          extraSecrets,
        );
        if (markDiff.dirty) {
          editor.apply({
            type: "set_node",
            path,
            properties: markDiff.properties,
            newProperties: markDiff.newProperties,
          });
          onViolation?.({
            kind: "secret_redacted",
            path: [...path],
            code: "secret_redacted",
            message: "Scrubbed Paymos credential pattern from Slate text mark.",
          });
          return;
        }
      }
      originalNormalizeNode(entry, normalizeOptions);
      return;
    }

    // 3. Enforce strict invariants on all 4 Paymos void elements
    if (isPaymosCheckoutElement(node)) {
      const checked = validatePaymosCheckoutElement(node, extraSecrets);
      if (!checked.ok) {
        handleInvalidPaymosNode(
          editor,
          node,
          path,
          policy,
          "invalid_checkout_node",
          checked.code,
          checked.message,
          extraSecrets,
          onViolation,
        );
        return;
      }
      if (checked.scrubbed) {
        onViolation?.({
          kind: "secret_redacted",
          path: [...path],
          code: "secret_redacted",
          message: "Scrubbed secret or control characters from paymos-checkout label.",
        });
      }
      if (
        applyNodeDiffIfNeeded(
          editor,
          path,
          node as unknown as Record<string, unknown>,
          checked.node as unknown as Record<string, unknown>,
        )
      ) {
        return;
      }
      if (normalizeVoidChildren(editor, node, path, onViolation)) {
        return;
      }
      originalNormalizeNode(entry, normalizeOptions);
      return;
    }

    if (isPaymosInvoiceStatusElement(node)) {
      const checked = validatePaymosInvoiceStatusElement(node);
      if (!checked.ok) {
        handleInvalidPaymosNode(
          editor,
          node,
          path,
          policy,
          "invalid_invoice_status_node",
          checked.code,
          checked.message,
          extraSecrets,
          onViolation,
        );
        return;
      }
      if (
        applyNodeDiffIfNeeded(
          editor,
          path,
          node as unknown as Record<string, unknown>,
          checked.node as unknown as Record<string, unknown>,
        )
      ) {
        return;
      }
      if (normalizeVoidChildren(editor, node, path, onViolation)) {
        return;
      }
      originalNormalizeNode(entry, normalizeOptions);
      return;
    }

    if (isPaymosAssetBadgeElement(node)) {
      const checked = validatePaymosAssetBadgeElement(node);
      if (!checked.ok) {
        handleInvalidPaymosNode(
          editor,
          node,
          path,
          policy,
          "invalid_asset_badge_node",
          checked.code,
          checked.message,
          extraSecrets,
          onViolation,
        );
        return;
      }
      if (
        applyNodeDiffIfNeeded(
          editor,
          path,
          node as unknown as Record<string, unknown>,
          checked.node as unknown as Record<string, unknown>,
        )
      ) {
        return;
      }
      if (normalizeVoidChildren(editor, node, path, onViolation)) {
        return;
      }
      originalNormalizeNode(entry, normalizeOptions);
      return;
    }

    if (isPaymosProblemElement(node)) {
      const checked = validatePaymosProblemElement(node, extraSecrets);
      if (!checked.ok) {
        handleInvalidPaymosNode(
          editor,
          node,
          path,
          policy,
          "invalid_problem_node",
          checked.code,
          checked.message,
          extraSecrets,
          onViolation,
        );
        return;
      }
      if (checked.scrubbed) {
        onViolation?.({
          kind: "secret_redacted",
          path: [...path],
          code: "secret_redacted",
          message: "Scrubbed secret or control characters from paymos-problem node.",
        });
      }
      if (
        applyNodeDiffIfNeeded(
          editor,
          path,
          node as unknown as Record<string, unknown>,
          checked.node as unknown as Record<string, unknown>,
        )
      ) {
        return;
      }
      if (normalizeVoidChildren(editor, node, path, onViolation)) {
        return;
      }
      originalNormalizeNode(entry, normalizeOptions);
      return;
    }

    // 4. Recursively scrub secrets pasted into nested props & keys on ordinary Slate elements
    if (path.length > 0 && isSlateElement(node) && scrubTextSecrets) {
      const elemDiff = scrubNodeOwnProperties(
        node as unknown as Record<string, unknown>,
        SKIP_ELEMENT_PROP_KEYS,
        extraSecrets,
      );
      if (elemDiff.dirty) {
        editor.apply({
          type: "set_node",
          path,
          properties: elemDiff.properties,
          newProperties: elemDiff.newProperties,
        });
        onViolation?.({
          kind: "secret_redacted",
          path: [...path],
          code: "secret_redacted",
          message: "Scrubbed Paymos credential pattern from Slate element property.",
        });
        return;
      }
    }

    originalNormalizeNode(entry, normalizeOptions);
  };

  return editor;
}
