/**
 * Server-only Paymos Merchant API v1 BFF client (`PaymosServerClient`) covering
 * all canonical Merchant API v1 routes with strict domain fidelity, direct
 * `node:http`/`node:https` transport (`agent: false`), full IPv4/IPv6 BigInt
 * SSRF CIDR denylist, wall-clock Slowloris deadline, `<= 1 MiB` response cap,
 * 3xx redirect ban, RFC 9457 error handling, and `confirmed_from` cursor binding.
 *
 * Strictly under `slate-paymos/server`.
 */

import { lookup as defaultDnsLookup, type LookupAddress, type LookupOptions } from "node:dns";
import {
  request as httpRequest,
  type IncomingHttpHeaders,
  type IncomingMessage,
  type RequestOptions,
} from "node:http";
import { request as httpsRequest } from "node:https";
import { isCanonicalLoopbackIp, isPrivateOrDisallowedIp } from "./ssrf.js";
import {
  isAssetCompatibleWithNetwork,
  isPaymosCryptoAsset,
  isPaymosDepositNetwork,
  isPaymosInvoiceStatus,
  isPaymosPaymentChannelNetwork,
  isPaymosWithdrawalNetwork,
  isPaymosWithdrawalStatus,
  isValidPaymosChainId,
  MAX_PAYLOAD_BYTES,
  MAX_UNIX_TIMESTAMP_SECONDS,
  PAYMOS_API_BASE_URL,
  PAYMOS_REQUEST_TIMESTAMP_HEADER,
  PAYMOS_TIME_PATH,
  PAYMOS_USER_AGENT,
} from "./catalog.js";
import {
  parseRetryAfterSeconds,
  parseStrictJsonObject,
  parseStrictJsonValue,
  PaymosHttpError,
  PaymosPartitionConflictError,
} from "./problemDetails.js";
import {
  assertNoCredentialLeak,
  assertNoNumericFinancialFields,
  assertValidCancelReason,
  assertValidCustomerFeePercent,
  assertValidExternalId,
  assertValidExternalOrderId,
  assertValidInvoiceId,
  assertValidProjectId,
  isCanonicalNonNegativeDecimal18,
  isCanonicalPositiveDecimal18,
  sanitizePaymosInvoiceState,
  validateCreateInvoiceInput,
  validateCreatePaymentChannelInput,
  validateCreateRefundInput,
  validateCreateWithdrawalInput,
} from "./reconcile.js";
import {
  containsAnchoredSecretPrefix,
  containsControlChar,
  containsLoneSurrogate,
  containsNonWidgetSecretPrefix,
  isCleanAllowingWidgetToken,
  isWellFormedUtf8String,
  redactSecrets,
} from "./redactor.js";
import {
  encodePathSegment,
  normalizeApiBaseUrl,
  PaymosMerchantSigner,
  type QueryParamsInput,
} from "./signer.js";
import type {
  ConfirmPaymosInvoicePaymentInput,
  CreatePaymosInvoiceInput,
  CreatePaymosPaymentChannelInput,
  CreatePaymosRefundInput,
  CreatePaymosWithdrawalInput,
  ListPaymosInvoicesQuery,
  ListPaymosInvoicesResult,
  ListPaymosPaymentChannelDepositsQuery,
  ListPaymosPaymentChannelDepositsResult,
  ListPaymosPaymentChannelsQuery,
  ListPaymosPaymentChannelsResult,
  ListPaymosRefundsQuery,
  ListPaymosRefundsResult,
  ListPaymosWithdrawalsQuery,
  ListPaymosWithdrawalsResult,
  PaymosAssetBalance,
  PaymosInvoiceState,
  PaymosKeyEnvironment,
  PaymosKeyScope,
  PaymosPaymentChannelDepositFeedBlockage,
  PaymosPaymentChannelDepositRecord,
  PaymosPaymentChannelDepositStatus,
  PaymosPaymentChannelNetworkInfo,
  PaymosPaymentChannelNetworkStatus,
  PaymosPaymentChannelRecord,
  PaymosPaymentChannelStatus,
  PaymosPaymentChannelTokenInfo,
  PaymosRefundRecord,
  PaymosSystemTimeResult,
  PaymosWithdrawalRecord,
  SimulatePaymosInvoicePaymentInput,
  SimulatePaymosPaymentChannelDepositInput,
} from "./types.js";

export type ServerFetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export type DnsLookupLike = (
  hostname: string,
  options: LookupOptions,
  callback: (err: NodeJS.ErrnoException | null, address: string | LookupAddress[], family?: number) => void,
) => void;

export interface PaymosServerClientOptions {
  readonly apiKey: string;
  readonly apiSecret: string;
  readonly baseUrl?: string | undefined;
  readonly allowLoopbackHttp?: boolean | undefined;
  readonly defaultProjectId?: string | undefined;
  readonly timeoutMs?: number | undefined;
  readonly maxResponseBytes?: number | undefined;
  readonly nowSeconds?: (() => number) | undefined;
  readonly dnsLookup?: DnsLookupLike | undefined;
  readonly fetch?: ServerFetchLike | undefined;
}

export type PaymosBffServerClientOptions = PaymosServerClientOptions;

const DEFAULT_TIMEOUT_MS = 15_000;
const MIN_TIMEOUT_MS = 50;
const MAX_TIMEOUT_MS = 60_000;
const MAX_LIST_UNIX_TIMESTAMP_SECONDS = 253_402_300_799;
const MAX_CURSOR_BINDINGS = 512;

const PRINTABLE_ASCII_RE = /^[\x21-\x7e]+$/;
const CONTENT_LENGTH_DIGITS_RE = /^(?:0|[1-9]\d*)$/;
const RFC3339_TIMESTAMP_RE =
  /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(?:[Zz]|([+-])(\d{2}):(\d{2}))$/;

const ALLOWED_INVOICE_LIST_FIELDS: ReadonlySet<string> = new Set([
  "project_id",
  "status",
  "external_order_id",
  "created_from",
  "created_to",
  "cursor",
  "limit",
]);

const ALLOWED_WITHDRAWAL_LIST_FIELDS: ReadonlySet<string> = new Set([
  "limit",
  "cursor",
  "status",
  "external_order_id",
  "created_from",
  "created_to",
]);

const ALLOWED_REFUND_LIST_FIELDS: ReadonlySet<string> = new Set([
  "limit",
  "cursor",
  "invoice_id",
  "status",
  "created_from",
  "created_to",
]);

const ALLOWED_PAYMENT_CHANNEL_LIST_FIELDS: ReadonlySet<string> = new Set([
  "limit",
  "cursor",
  "status",
  "external_id",
  "project_id",
]);

const ALLOWED_DEPOSIT_LIST_FIELDS: ReadonlySet<string> = new Set([
  "limit",
  "cursor",
  "project_id",
  "payment_channel_id",
  "confirmed_from",
]);

const ALLOWED_CONFIRM_PAYMENT_FIELDS: ReadonlySet<string> = new Set(["currency", "network"]);
const ALLOWED_SIMULATE_INVOICE_FIELDS: ReadonlySet<string> = new Set(["stage"]);
const SANDBOX_INVOICE_SIMULATE_STAGES: ReadonlySet<string> = new Set([
  "paid",
  "overpaid",
  "underpay",
  "cancel",
]);
const SANDBOX_REFUND_STATUSES: ReadonlySet<string> = new Set([
  "completed",
  "failed",
  "cancelled",
]);
const PAYMENT_CHANNEL_STATUS_SET: ReadonlySet<string> = new Set([
  "active",
  "blocked",
  "provisioning",
]);
const PAYMENT_CHANNEL_NETWORK_STATUS_SET: ReadonlySet<string> = new Set([
  "active",
  "provisioning",
]);
const ALLOWED_SIMULATE_DEPOSIT_FIELDS: ReadonlySet<string> = new Set([
  "amount",
  "currency",
  "network",
  "stage",
]);
const WITHDRAWAL_TERMINAL_STATUS_SET: ReadonlySet<string> = new Set([
  "completed",
  "failed",
  "cancelled",
]);
const DEPOSIT_STATUS_SET: ReadonlySet<string> = new Set(["confirming", "reorged", "confirmed"]);

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  return Object.prototype.toString.call(value) === "[object Object]";
}

function isValidUnixSeconds(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 1 &&
    value <= MAX_UNIX_TIMESTAMP_SECONDS
  );
}

function isValidListUnixSeconds(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 0 &&
    value <= MAX_LIST_UNIX_TIMESTAMP_SECONDS
  );
}

function parseStrictRfc3339Millis(value: unknown, fieldName: string): number {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > 64 ||
    containsControlChar(value) ||
    containsLoneSurrogate(value)
  ) {
    throw new RangeError(`${fieldName} must be a strict RFC 3339 timestamp string.`);
  }
  const match = RFC3339_TIMESTAMP_RE.exec(value);
  if (!match) {
    throw new RangeError(`${fieldName} must be a strict RFC 3339 timestamp string.`);
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  if (month < 1 || month > 12 || hour > 23 || minute > 59 || second > 60) {
    throw new RangeError(`${fieldName} contains an out-of-range RFC 3339 date/time component.`);
  }
  if (match[9] !== undefined && match[10] !== undefined) {
    const tzH = Number(match[9]);
    const tzM = Number(match[10]);
    if (tzH > 23 || tzM > 59) {
      throw new RangeError(`${fieldName} contains an invalid RFC 3339 timezone offset.`);
    }
  }
  const maxDay = new Date(Date.UTC(year, month, 0)).getUTCDate();
  if (day < 1 || day > maxDay) {
    throw new RangeError(`${fieldName} contains an invalid calendar date.`);
  }
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) {
    throw new RangeError(`${fieldName} is not a valid RFC 3339 timestamp.`);
  }
  return ms;
}

function isPaymosPaymentChannelStatus(value: unknown): value is PaymosPaymentChannelStatus {
  return typeof value === "string" && PAYMENT_CHANNEL_STATUS_SET.has(value);
}

function normalizeUniqueStatusFilter<T extends string>(
  raw: unknown,
  validator: (value: unknown) => value is T,
  label: string,
): T | readonly T[] {
  if (Array.isArray(raw)) {
    if (raw.length === 0) {
      throw new RangeError(`${label} filter array must not be empty.`);
    }
    const seen = new Set<string>();
    const out: T[] = [];
    for (const item of raw) {
      if (!validator(item)) {
        throw new RangeError(`Invalid ${label} filter value.`);
      }
      if (seen.has(item)) {
        throw new RangeError(`Duplicate ${label} filter value "${item}" is not allowed.`);
      }
      seen.add(item);
      out.push(item);
    }
    return out;
  }
  if (!validator(raw)) {
    throw new RangeError(`Invalid ${label} filter value.`);
  }
  return raw;
}

function assertCleanWireString(value: unknown, fieldName: string, maxLen = 256): string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > maxLen ||
    containsControlChar(value) ||
    containsLoneSurrogate(value) ||
    containsAnchoredSecretPrefix(value) ||
    redactSecrets(value) !== value
  ) {
    throw new RangeError(`Paymos response field "${fieldName}" must be a clean UTF-8 string.`);
  }
  return value;
}

function assertCleanOptionalId(
  value: unknown,
  fieldName: string,
  maxLen = 128,
): string | undefined {
  if (value === undefined) return undefined;
  if (
    typeof value !== "string" ||
    value.trim().length === 0 ||
    value.length > maxLen ||
    containsControlChar(value) ||
    containsLoneSurrogate(value) ||
    containsNonWidgetSecretPrefix(value)
  ) {
    throw new RangeError(
      `${fieldName} must be a valid non-empty UTF-8 string (<= ${maxLen} chars).`,
    );
  }
  return value.trim();
}

function normalizeOptionalSafeString(value: unknown, maxLen = 256): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > maxLen ||
    !isWellFormedUtf8String(trimmed) ||
    containsControlChar(trimmed) ||
    containsAnchoredSecretPrefix(trimmed)
  ) {
    return undefined;
  }
  return trimmed;
}

function normalizeOptionalWidgetSafeString(value: unknown, maxLen = 256): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > maxLen ||
    !isWellFormedUtf8String(trimmed) ||
    containsControlChar(trimmed) ||
    containsNonWidgetSecretPrefix(trimmed) ||
    !isCleanAllowingWidgetToken(trimmed)
  ) {
    return undefined;
  }
  return trimmed;
}

function normalizeOptionalHttpsUrl(value: unknown, fieldName: string): string | null | undefined {
  if (value === undefined) return undefined;
  if (value === null) return null;
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > 2_048 ||
    !value.startsWith("https://") ||
    !PRINTABLE_ASCII_RE.test(value) ||
    containsControlChar(value) ||
    containsAnchoredSecretPrefix(value) ||
    redactSecrets(value) !== value
  ) {
    throw new RangeError(`${fieldName} must be a valid https:// URL or null.`);
  }
  return value;
}

interface DirectTransportResult {
  readonly status: number;
  readonly statusText: string;
  readonly headers: IncomingHttpHeaders;
  readonly body: Buffer;
}

function getHeaderSingle(headers: IncomingHttpHeaders, name: string): string | undefined {
  const val = headers[name.toLowerCase()];
  if (typeof val === "string") return val;
  if (Array.isArray(val) && val.length > 0 && typeof val[0] === "string") return val[0];
  return undefined;
}

function assertResolvedIpAllowed(address: string, allowLoopbackHttp: boolean): void {
  if (allowLoopbackHttp) {
    if (!isCanonicalLoopbackIp(address)) {
      throw new Error("SSRF guard blocked non-loopback IP address in loopback test mode.");
    }
    return;
  }
  if (isPrivateOrDisallowedIp(address)) {
    throw new Error("SSRF guard blocked connection to non-public IP address.");
  }
}

function executeDirectNodeHttpRequest(params: {
  readonly url: string;
  readonly method: "GET" | "POST";
  readonly headers: Readonly<Record<string, string>>;
  readonly body?: string | undefined;
  readonly timeoutMs: number;
  readonly maxResponseBytes: number;
  readonly allowLoopbackHttp: boolean;
  readonly dnsLookup: DnsLookupLike;
  readonly redactionSecrets: readonly string[];
}): Promise<DirectTransportResult> {
  return new Promise((resolvePromise, rejectPromise) => {
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(params.url);
    } catch {
      rejectPromise(
        PaymosHttpError.fromProblemInput({
          status: 502,
          code: "upstream_unreachable",
          title: "Bad Gateway",
          detail: "Invalid Paymos API request URL.",
          secrets: params.redactionSecrets,
        }),
      );
      return;
    }

    const isHttps = parsedUrl.protocol === "https:";
    const port = parsedUrl.port ? Number(parsedUrl.port) : isHttps ? 443 : 80;
    const hostname = parsedUrl.hostname.replace(/^\[|\]$/g, "");
    const bodyBuf = params.body !== undefined ? Buffer.from(params.body, "utf8") : undefined;

    const reqHeaders: Record<string, string | number> = { ...params.headers };
    if (bodyBuf !== undefined) {
      reqHeaders["Content-Length"] = bodyBuf.byteLength;
    }

    let settled = false;
    let activeRes: IncomingMessage | undefined;

    const fail = (err: PaymosHttpError): void => {
      if (settled) return;
      settled = true;
      clearTimeout(deadlineTimer);
      rejectPromise(err);
    };

    const succeed = (result: DirectTransportResult): void => {
      if (settled) return;
      settled = true;
      clearTimeout(deadlineTimer);
      resolvePromise(result);
    };

    const reqOptions: RequestOptions = {
      protocol: parsedUrl.protocol,
      hostname,
      port,
      method: params.method,
      path: `${parsedUrl.pathname}${parsedUrl.search}`,
      headers: reqHeaders,
      // Explicitly disable connection pooling / shared agents & bypass HTTP_PROXY/HTTPS_PROXY
      agent: false,
      timeout: params.timeoutMs,
      lookup: (host, options, callback) => {
        params.dnsLookup(host, options, (dnsErr, address, family) => {
          if (dnsErr) {
            callback(dnsErr, address as string, family as number);
            return;
          }
          try {
            if (Array.isArray(address)) {
              if (address.length === 0) {
                throw new Error("SSRF guard blocked empty DNS lookup response.");
              }
              for (const entry of address) {
                assertResolvedIpAllowed(entry.address, params.allowLoopbackHttp);
              }
            } else if (typeof address === "string") {
              assertResolvedIpAllowed(address, params.allowLoopbackHttp);
            } else {
              throw new Error("SSRF guard blocked invalid DNS lookup response.");
            }
          } catch (ssrfErr) {
            callback(
              ssrfErr instanceof Error ? ssrfErr : new Error("SSRF guard blocked request."),
              address as unknown as string,
              family as number,
            );
            return;
          }
          callback(null, address as string, family as number);
        });
      },
    };

    const transportFn = isHttps ? httpsRequest : httpRequest;
    const req = transportFn(reqOptions, (res) => {
      activeRes = res;
      const status = res.statusCode ?? 0;
      const statusText = res.statusMessage ?? "";

      // Strict 3xx redirect ban: NEVER follow redirects so Authorization never leaks
      if (status === 0 || (status >= 300 && status <= 399)) {
        res.destroy();
        req.destroy();
        fail(
          PaymosHttpError.fromProblemInput({
            status: 502,
            code: "upstream_redirect_forbidden",
            title: "Bad Gateway",
            detail: "Upstream Paymos API returned an unexpected HTTP redirect.",
            secrets: params.redactionSecrets,
          }),
        );
        return;
      }

      const declaredCl = getHeaderSingle(res.headers, "content-length");
      if (declaredCl !== undefined) {
        const trimmedCl = declaredCl.trim();
        if (CONTENT_LENGTH_DIGITS_RE.test(trimmedCl)) {
          const declared = Number(trimmedCl);
          if (
            trimmedCl.length > 15 ||
            !Number.isSafeInteger(declared) ||
            declared > params.maxResponseBytes
          ) {
            res.destroy();
            req.destroy();
            fail(
              PaymosHttpError.fromProblemInput({
                status: 502,
                code: "response_too_large",
                title: "Bad Gateway",
                detail: `Upstream Paymos API response exceeded maximum allowed size (${params.maxResponseBytes} bytes).`,
                secrets: params.redactionSecrets,
              }),
            );
            return;
          }
        }
      }

      const chunks: Buffer[] = [];
      let totalBytes = 0;

      res.on("data", (chunk: Buffer | string) => {
        if (settled) return;
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8");
        totalBytes += buf.byteLength;
        if (totalBytes > params.maxResponseBytes) {
          res.destroy();
          req.destroy();
          fail(
            PaymosHttpError.fromProblemInput({
              status: 502,
              code: "response_too_large",
              title: "Bad Gateway",
              detail: `Upstream Paymos API response exceeded maximum allowed size (${params.maxResponseBytes} bytes).`,
              secrets: params.redactionSecrets,
            }),
          );
          return;
        }
        chunks.push(buf);
      });

      res.on("end", () => {
        if (settled) return;
        succeed({
          status,
          statusText,
          headers: res.headers,
          body: Buffer.concat(chunks, totalBytes),
        });
      });

      res.on("error", () => {
        fail(
          PaymosHttpError.fromProblemInput({
            status: 502,
            code: "upstream_unreachable",
            title: "Bad Gateway",
            detail: "Upstream Paymos API response stream terminated unexpectedly.",
            secrets: params.redactionSecrets,
          }),
        );
      });
    });

    // Strict wall-clock Slowloris deadline covering DNS + connect + headers + full body read
    const deadlineTimer = setTimeout(() => {
      activeRes?.destroy();
      req.destroy();
      fail(
        PaymosHttpError.fromProblemInput({
          status: 502,
          code: "upstream_timeout",
          title: "Bad Gateway",
          detail: "Upstream Paymos API request exceeded wall-clock deadline.",
          secrets: params.redactionSecrets,
        }),
      );
    }, params.timeoutMs);

    req.on("timeout", () => {
      activeRes?.destroy();
      req.destroy();
      fail(
        PaymosHttpError.fromProblemInput({
          status: 502,
          code: "upstream_timeout",
          title: "Bad Gateway",
          detail: "Upstream Paymos API request timed out.",
          secrets: params.redactionSecrets,
        }),
      );
    });

    req.on("error", (netErr: Error) => {
      const isSsrf = typeof netErr?.message === "string" && netErr.message.includes("SSRF guard");
      fail(
        PaymosHttpError.fromProblemInput({
          status: 502,
          code: isSsrf ? "ssrf_blocked" : "upstream_unreachable",
          title: "Bad Gateway",
          detail: isSsrf
            ? "Upstream Paymos API connection blocked by SSRF IP guard."
            : "Upstream Paymos API request failed or timed out.",
          secrets: params.redactionSecrets,
        }),
      );
    });

    if (bodyBuf !== undefined && bodyBuf.byteLength > 0) {
      req.write(bodyBuf);
    }
    req.end();
  });
}

async function readBoundedResponse(
  response: Response,
  maxBytes: number,
): Promise<
  | { readonly ok: true; readonly bytes: Buffer }
  | { readonly ok: false; readonly reason: "payload_too_large" | "stream_error" }
> {
  try {
    const cl = response.headers?.get("content-length");
    if (cl !== null && cl !== undefined) {
      const trimmedCl = cl.trim();
      if (CONTENT_LENGTH_DIGITS_RE.test(trimmedCl)) {
        const declared = Number(trimmedCl);
        if (trimmedCl.length > 15 || !Number.isSafeInteger(declared) || declared > maxBytes) {
          if (response.body && typeof response.body.cancel === "function") {
            await response.body.cancel().catch(() => {});
          }
          return { ok: false, reason: "payload_too_large" };
        }
      }
    }

    if (response.body && typeof response.body.getReader === "function") {
      const reader = response.body.getReader();
      const chunks: Uint8Array[] = [];
      let total = 0;
      try {
        while (true) {
          const next = await reader.read();
          if (next.done) break;
          const chunk = next.value;
          if (!(chunk instanceof Uint8Array)) continue;
          total += chunk.byteLength;
          if (total > maxBytes) {
            await reader.cancel().catch(() => {});
            return { ok: false, reason: "payload_too_large" };
          }
          chunks.push(chunk);
        }
      } finally {
        reader.releaseLock();
      }
      return { ok: true, bytes: Buffer.concat(chunks, total) };
    }

    const ab = await response.arrayBuffer();
    if (ab.byteLength > maxBytes) {
      return { ok: false, reason: "payload_too_large" };
    }
    return { ok: true, bytes: Buffer.from(ab) };
  } catch {
    return { ok: false, reason: "stream_error" };
  }
}

export function normalizeRefundRecord(raw: unknown, expectedIsTest: boolean): PaymosRefundRecord {
  if (!isPlainRecord(raw)) {
    throw new RangeError("Paymos refund response must be a JSON object.");
  }
  assertNoCredentialLeak(raw, { allowWidgetExternalOrderId: true });
  assertNoNumericFinancialFields(raw);
  const withdrawalId = assertCleanWireString(raw.withdrawal_id, "withdrawal_id", 128);
  const invoiceId = assertValidInvoiceId(raw.invoice_id);
  if (raw.mode !== "full" && raw.mode !== "overpayment") {
    throw new RangeError("Paymos refund response has invalid mode.");
  }
  if (typeof raw.currency !== "string" || !isPaymosCryptoAsset(raw.currency)) {
    throw new RangeError("Paymos refund response has invalid crypto currency.");
  }
  if (typeof raw.network !== "string" || !isPaymosPaymentChannelNetwork(raw.network)) {
    throw new RangeError(
      "Paymos refund response has invalid network (NEAR and SUI are deposit-only).",
    );
  }
  if (!isCanonicalPositiveDecimal18(raw.amount)) {
    throw new RangeError(
      "Paymos refund response amount must be a positive canonical decimal string (up to 18 decimals).",
    );
  }
  if (typeof raw.status !== "string" || !isPaymosWithdrawalStatus(raw.status)) {
    throw new RangeError("Paymos refund response has invalid withdrawal/refund status.");
  }
  const firstSender = assertCleanWireString(raw.first_sender, "first_sender", 256);
  if (!isValidUnixSeconds(raw.created_at)) {
    throw new RangeError("Paymos refund response is missing valid created_at.");
  }
  if (typeof raw.is_test !== "boolean") {
    throw new RangeError("Paymos refund response requires strict boolean is_test.");
  }
  if (raw.is_test !== expectedIsTest) {
    throw new PaymosPartitionConflictError(withdrawalId, expectedIsTest, raw.is_test);
  }
  if (raw.type !== undefined && raw.type !== "refund") {
    throw new RangeError('Paymos refund response field "type" must be "refund".');
  }
  const projectId = assertValidProjectId(raw.project_id);
  const destinationAddress = normalizeOptionalSafeString(raw.destination_address, 256);
  const txHash = normalizeOptionalSafeString(raw.tx_hash, 256);
  const explorerUrl = normalizeOptionalHttpsUrl(raw.explorer_url, "explorer_url");

  return Object.freeze({
    withdrawal_id: withdrawalId,
    invoice_id: invoiceId,
    mode: raw.mode,
    amount: raw.amount,
    currency: raw.currency,
    network: raw.network,
    status: raw.status,
    first_sender: firstSender,
    created_at: raw.created_at,
    type: "refund",
    project_id: projectId,
    is_test: raw.is_test,
    ...(typeof raw.external_order_id === "string"
      ? { external_order_id: assertValidExternalOrderId(raw.external_order_id, 200, false) }
      : {}),
    ...(typeof raw.is_final === "boolean" ? { is_final: raw.is_final } : {}),
    ...(isValidUnixSeconds(raw.completed_at) ? { completed_at: raw.completed_at } : {}),
    ...(destinationAddress !== undefined ? { destination_address: destinationAddress } : {}),
    ...(txHash !== undefined ? { tx_hash: txHash } : {}),
    ...(explorerUrl !== undefined ? { explorer_url: explorerUrl } : {}),
  });
}

export function normalizeWithdrawalRecord(
  raw: unknown,
  expectedIsTest: boolean,
): PaymosWithdrawalRecord {
  if (!isPlainRecord(raw)) {
    throw new RangeError("Paymos withdrawal response must be a JSON object.");
  }
  assertNoCredentialLeak(raw, { allowWidgetExternalOrderId: true });
  assertNoNumericFinancialFields(raw);

  const withdrawalId = assertCleanWireString(raw.withdrawal_id, "withdrawal_id", 128);
  const externalOrderId = assertValidExternalOrderId(raw.external_order_id, 200, false);
  if (typeof raw.status !== "string" || !isPaymosWithdrawalStatus(raw.status)) {
    throw new RangeError("Paymos withdrawal response has invalid status.");
  }
  const expectedIsFinal = WITHDRAWAL_TERMINAL_STATUS_SET.has(raw.status);
  if (typeof raw.is_final !== "boolean") {
    throw new RangeError("Paymos withdrawal response requires strict boolean is_final.");
  }
  if (raw.is_final !== expectedIsFinal) {
    throw new RangeError(
      `Paymos withdrawal is_final (${String(raw.is_final)}) contradicts status "${raw.status}".`,
    );
  }
  if (typeof raw.is_test !== "boolean") {
    throw new RangeError("Paymos withdrawal response requires strict boolean is_test.");
  }
  if (raw.is_test !== expectedIsTest) {
    throw new PaymosPartitionConflictError(withdrawalId, expectedIsTest, raw.is_test);
  }
  if (!isCanonicalPositiveDecimal18(raw.amount)) {
    throw new RangeError(
      "Paymos withdrawal response amount must be a positive canonical decimal string (up to 18 decimals).",
    );
  }
  let fee: string | undefined;
  if (raw.fee !== undefined && raw.fee !== null) {
    if (!isCanonicalNonNegativeDecimal18(raw.fee)) {
      throw new RangeError(
        "Paymos withdrawal response fee must be a non-negative canonical decimal string (up to 18 decimals).",
      );
    }
    fee = raw.fee;
  }
  if (typeof raw.currency !== "string" || !isPaymosCryptoAsset(raw.currency)) {
    throw new RangeError("Paymos withdrawal response has invalid crypto currency.");
  }
  if (typeof raw.network !== "string" || !isPaymosWithdrawalNetwork(raw.network)) {
    throw new RangeError(
      "Paymos withdrawal response has invalid network (NEAR and SUI are deposit-only).",
    );
  }
  const destinationAddress = assertCleanWireString(
    raw.destination_address,
    "destination_address",
    256,
  );
  if (!isValidUnixSeconds(raw.created_at)) {
    throw new RangeError("Paymos withdrawal response is missing valid created_at.");
  }
  const txHash = normalizeOptionalSafeString(raw.tx_hash, 256);
  const explorerUrl = normalizeOptionalHttpsUrl(raw.explorer_url, "explorer_url");

  return Object.freeze({
    withdrawal_id: withdrawalId,
    external_order_id: externalOrderId,
    status: raw.status,
    is_final: raw.is_final,
    is_test: raw.is_test,
    amount: raw.amount,
    ...(fee !== undefined ? { fee } : {}),
    currency: raw.currency,
    network: raw.network,
    destination_address: destinationAddress,
    ...(txHash !== undefined ? { tx_hash: txHash } : {}),
    ...(explorerUrl !== undefined ? { explorer_url: explorerUrl } : {}),
    created_at: raw.created_at,
    ...(isValidUnixSeconds(raw.completed_at) ? { completed_at: raw.completed_at } : {}),
    ...(isValidUnixSeconds(raw.failed_at) ? { failed_at: raw.failed_at } : {}),
    ...(isValidUnixSeconds(raw.cancelled_at) ? { cancelled_at: raw.cancelled_at } : {}),
  });
}

export function normalizePaymentChannelRecord(
  raw: unknown,
  expectedIsTest: boolean,
): PaymosPaymentChannelRecord {
  if (!isPlainRecord(raw)) {
    throw new RangeError("Paymos payment channel response must be a JSON object.");
  }
  assertNoCredentialLeak(raw, { allowWidgetExternalId: true });
  assertNoNumericFinancialFields(raw);

  const id = assertCleanWireString(raw.id, "id", 128);
  const projectId = assertValidProjectId(raw.project_id);
  const externalId = assertValidExternalId(raw.external_id, 128);
  const status = assertCleanWireString(raw.status, "status", 64);
  if (!PAYMENT_CHANNEL_STATUS_SET.has(status)) {
    throw new RangeError(
      'Paymos payment channel status must be "active", "blocked", or "provisioning".',
    );
  }

  if (typeof raw.is_accepting_payments !== "boolean") {
    throw new RangeError("Paymos payment channel response requires boolean is_accepting_payments.");
  }
  if (typeof raw.is_fully_provisioned !== "boolean") {
    throw new RangeError("Paymos payment channel response requires boolean is_fully_provisioned.");
  }
  if (typeof raw.is_test !== "boolean") {
    throw new RangeError("Paymos payment channel response requires boolean is_test.");
  }
  if (raw.is_test !== expectedIsTest) {
    throw new PaymosPartitionConflictError(id, expectedIsTest, raw.is_test);
  }
  if (
    typeof raw.applied_fee_percent !== "number" ||
    !Number.isFinite(raw.applied_fee_percent) ||
    raw.applied_fee_percent < 0 ||
    raw.applied_fee_percent > 100
  ) {
    throw new RangeError("Paymos payment channel response has invalid numeric applied_fee_percent.");
  }
  const customerFeePercent = assertValidCustomerFeePercent(raw.customer_fee_percent);
  if (!isValidUnixSeconds(raw.created_at)) {
    throw new RangeError("Paymos payment channel response has invalid created_at.");
  }
  if (!isValidUnixSeconds(raw.updated_at)) {
    throw new RangeError("Paymos payment channel response has invalid updated_at.");
  }
  if (!Array.isArray(raw.networks)) {
    throw new RangeError("Paymos payment channel response requires a networks array.");
  }

  const networks: PaymosPaymentChannelNetworkInfo[] = [];
  for (const rawNet of raw.networks) {
    if (!isPlainRecord(rawNet)) {
      throw new RangeError("Each payment channel network entry must be a JSON object.");
    }
    if (typeof rawNet.network !== "string" || !isPaymosPaymentChannelNetwork(rawNet.network)) {
      throw new RangeError(
        "Paymos payment channel network must be one of the 11 canonical networks (NEAR and SUI are deposit-only).",
      );
    }
    const netStatus = assertCleanWireString(rawNet.status, "networks[].status", 64);
    if (!PAYMENT_CHANNEL_NETWORK_STATUS_SET.has(netStatus)) {
      throw new RangeError(
        'Paymos payment channel network status must be "active" or "provisioning".',
      );
    }
    let address: string | null | undefined;
    if (netStatus === "provisioning") {
      if (rawNet.address !== undefined && rawNet.address !== null) {
        throw new RangeError(
          'Provisioning payment channel network must not carry a non-null address.',
        );
      }
      address = rawNet.address === null ? null : undefined;
    } else if (rawNet.address === undefined) {
      address = undefined;
    } else if (rawNet.address === null) {
      address = null;
    } else {
      address = assertCleanWireString(rawNet.address, "networks[].address", 256);
    }
    if (!Array.isArray(rawNet.tokens)) {
      throw new RangeError("Each payment channel network entry requires a tokens array.");
    }
    const tokens: PaymosPaymentChannelTokenInfo[] = [];
    for (const rawTok of rawNet.tokens) {
      if (!isPlainRecord(rawTok)) {
        throw new RangeError("Each payment channel token entry must be a JSON object.");
      }
      if (typeof rawTok.symbol !== "string" || !isPaymosCryptoAsset(rawTok.symbol)) {
        throw new RangeError(
          "Payment channel token symbol must be a canonical Paymos crypto asset (USDT, USDC, USD1, DAI, or XAUT).",
        );
      }
      let minimumDeposit: string | null | undefined;
      if (netStatus === "provisioning") {
        if (rawTok.minimum_deposit !== undefined && rawTok.minimum_deposit !== null) {
          throw new RangeError(
            "Provisioning payment channel token must not carry a non-null minimum_deposit.",
          );
        }
        minimumDeposit = rawTok.minimum_deposit === null ? null : undefined;
      } else if (rawTok.minimum_deposit === undefined) {
        minimumDeposit = undefined;
      } else if (rawTok.minimum_deposit === null) {
        minimumDeposit = null;
      } else if (isCanonicalNonNegativeDecimal18(rawTok.minimum_deposit)) {
        minimumDeposit = rawTok.minimum_deposit;
      } else {
        throw new RangeError(
          "Payment channel token minimum_deposit must be a canonical non-negative decimal string or null.",
        );
      }
      tokens.push(
        Object.freeze({
          symbol: rawTok.symbol,
          ...(minimumDeposit !== undefined ? { minimum_deposit: minimumDeposit } : {}),
        }),
      );
    }
    networks.push(
      Object.freeze({
        network: rawNet.network,
        status: netStatus as PaymosPaymentChannelNetworkStatus,
        ...(address !== undefined ? { address } : {}),
        tokens: Object.freeze(tokens),
      }),
    );
  }

  return Object.freeze({
    id,
    project_id: projectId,
    external_id: externalId,
    status: status as PaymosPaymentChannelStatus,
    is_accepting_payments: raw.is_accepting_payments,
    is_fully_provisioned: raw.is_fully_provisioned,
    is_test: raw.is_test,
    applied_fee_percent: raw.applied_fee_percent,
    customer_fee_percent: customerFeePercent,
    networks: Object.freeze(networks),
    created_at: raw.created_at,
    updated_at: raw.updated_at,
  });
}

export function normalizePaymentChannelDepositRecord(
  raw: unknown,
  expectedIsTest: boolean,
): PaymosPaymentChannelDepositRecord {
  if (!isPlainRecord(raw)) {
    throw new RangeError("Paymos payment channel deposit response must be a JSON object.");
  }
  assertNoCredentialLeak(raw, { allowWidgetExternalId: true });
  assertNoNumericFinancialFields(raw);

  const id = assertCleanWireString(raw.id, "id", 128);
  if (typeof raw.status !== "string" || !DEPOSIT_STATUS_SET.has(raw.status)) {
    throw new RangeError("Paymos payment channel deposit has invalid status.");
  }
  if (typeof raw.is_test !== "boolean") {
    throw new RangeError("Paymos payment channel deposit requires strict boolean is_test.");
  }
  if (raw.is_test !== expectedIsTest) {
    throw new PaymosPartitionConflictError(id, expectedIsTest, raw.is_test);
  }
  if (typeof raw.currency !== "string" || !isPaymosCryptoAsset(raw.currency)) {
    throw new RangeError("Paymos payment channel deposit has invalid crypto currency.");
  }
  if (typeof raw.network !== "string" || !isPaymosPaymentChannelNetwork(raw.network)) {
    throw new RangeError(
      "Paymos payment channel deposit network must be one of the 11 canonical networks (NEAR and SUI are deposit-only).",
    );
  }
  if (!isCanonicalPositiveDecimal18(raw.gross)) {
    throw new RangeError(
      "Paymos payment channel deposit gross must be a positive canonical decimal string.",
    );
  }

  let chainId: number | undefined;
  if (raw.chain_id !== undefined && raw.chain_id !== null) {
    if (!isValidPaymosChainId(raw.chain_id, expectedIsTest)) {
      throw new RangeError("Paymos payment channel deposit has invalid chain_id.");
    }
    chainId = raw.chain_id;
  }

  const fee =
    raw.fee !== undefined && raw.fee !== null
      ? (() => {
          if (!isCanonicalNonNegativeDecimal18(raw.fee)) {
            throw new RangeError("Paymos payment channel deposit fee must be a decimal string.");
          }
          return raw.fee;
        })()
      : undefined;

  const net =
    raw.net !== undefined && raw.net !== null
      ? (() => {
          if (!isCanonicalNonNegativeDecimal18(raw.net)) {
            throw new RangeError("Paymos payment channel deposit net must be a decimal string.");
          }
          return raw.net;
        })()
      : undefined;

  const paymentChannelId = normalizeOptionalSafeString(raw.payment_channel_id, 128);
  const projectId =
    raw.project_id !== undefined && raw.project_id !== null
      ? assertValidProjectId(raw.project_id)
      : undefined;
  const paymentChannelExternalId = normalizeOptionalWidgetSafeString(
    raw.payment_channel_external_id,
    128,
  );
  const contractAddress = normalizeOptionalSafeString(raw.contract_address, 256);
  const txHash = normalizeOptionalSafeString(raw.tx_hash, 256);
  const transferId = normalizeOptionalSafeString(raw.transfer_id, 128);
  const sourceAddress = normalizeOptionalSafeString(raw.source_address, 256);
  const destinationAddress = normalizeOptionalSafeString(raw.destination_address, 256);
  const explorerUrl = normalizeOptionalHttpsUrl(raw.explorer_url, "explorer_url");

  return Object.freeze({
    id,
    status: raw.status as PaymosPaymentChannelDepositStatus,
    is_test: raw.is_test,
    currency: raw.currency,
    network: raw.network,
    gross: raw.gross,
    ...(paymentChannelId !== undefined ? { payment_channel_id: paymentChannelId } : {}),
    ...(projectId !== undefined ? { project_id: projectId } : {}),
    ...(paymentChannelExternalId !== undefined
      ? { payment_channel_external_id: paymentChannelExternalId }
      : {}),
    ...(typeof raw.is_final === "boolean" ? { is_final: raw.is_final } : {}),
    ...(chainId !== undefined ? { chain_id: chainId } : {}),
    ...(contractAddress !== undefined ? { contract_address: contractAddress } : {}),
    ...(fee !== undefined ? { fee } : {}),
    ...(net !== undefined ? { net } : {}),
    ...(txHash !== undefined ? { tx_hash: txHash } : {}),
    ...(transferId !== undefined ? { transfer_id: transferId } : {}),
    ...(sourceAddress !== undefined ? { source_address: sourceAddress } : {}),
    ...(destinationAddress !== undefined ? { destination_address: destinationAddress } : {}),
    ...(typeof raw.block_height === "number" &&
    Number.isSafeInteger(raw.block_height) &&
    raw.block_height >= 0
      ? { block_height: raw.block_height }
      : {}),
    ...(explorerUrl !== undefined ? { explorer_url: explorerUrl } : {}),
    ...(isValidUnixSeconds(raw.created_at) ? { created_at: raw.created_at } : {}),
    ...(isValidUnixSeconds(raw.updated_at) ? { updated_at: raw.updated_at } : {}),
    ...(isValidUnixSeconds(raw.confirmed_at) ? { confirmed_at: raw.confirmed_at } : {}),
  });
}

export function normalizeBalancesPayload(raw: unknown): readonly PaymosAssetBalance[] {
  if (!Array.isArray(raw)) {
    throw new RangeError(
      "Paymos GET /v1/balances response must be a top-level JSON array of asset balances.",
    );
  }
  assertNoNumericFinancialFields(raw);

  const normalized: PaymosAssetBalance[] = [];
  for (const entry of raw) {
    if (!isPlainRecord(entry)) {
      throw new RangeError("Each Paymos balance item must be a JSON object.");
    }
    assertNoCredentialLeak(entry);
    if (typeof entry.currency !== "string" || !isPaymosCryptoAsset(entry.currency)) {
      throw new RangeError("Paymos balance entry contains unsupported crypto asset.");
    }
    if (!isCanonicalNonNegativeDecimal18(entry.available)) {
      throw new RangeError(
        "Paymos balance available amount must be a canonical non-negative decimal string (up to 18 decimals).",
      );
    }
    const parseOptBalance = (field: string, val: unknown): string | undefined => {
      if (val === undefined || val === null) return undefined;
      if (!isCanonicalNonNegativeDecimal18(val)) {
        throw new RangeError(
          `Paymos balance ${field} amount must be a canonical non-negative decimal string (up to 18 decimals).`,
        );
      }
      return val;
    };
    const pending = parseOptBalance("pending", entry.pending);
    const locked = parseOptBalance("locked", entry.locked);
    const total = parseOptBalance("total", entry.total);
    normalized.push(
      Object.freeze({
        currency: entry.currency,
        available: entry.available,
        ...(pending !== undefined ? { pending } : {}),
        ...(locked !== undefined ? { locked } : {}),
        ...(total !== undefined ? { total } : {}),
      }),
    );
  }

  return Object.freeze(normalized);
}

/**
 * Server-only Paymos Merchant API v1 BFF client covering all canonical routes:
 * `/v1/time`, `/v1/balances`, `/v1/invoices`, `/v1/withdrawals`, `/v1/refunds`,
 * `/v1/payment-channels`, `/v1/payment-channel-deposits`, and `/v1/sandbox/...`.
 */
export class PaymosServerClient {
  readonly #signer: PaymosMerchantSigner;
  readonly #defaultProjectId: string | undefined;
  readonly #timeoutMs: number;
  readonly #maxResponseBytes: number;
  readonly #allowLoopbackHttp: boolean;
  readonly #dnsLookup: DnsLookupLike;
  readonly #customFetch: ServerFetchLike | undefined;
  readonly #depositCursorBindings = new Map<string, number | undefined>();

  readonly baseUrl: string;
  readonly scope: PaymosKeyScope;
  readonly environment: PaymosKeyEnvironment;
  readonly isTest: boolean;

  constructor(options: PaymosServerClientOptions) {
    if (!isPlainRecord(options)) {
      throw new RangeError("PaymosServerClient options must be a plain object.");
    }
    if (options.allowLoopbackHttp !== undefined && typeof options.allowLoopbackHttp !== "boolean") {
      throw new RangeError("allowLoopbackHttp must be a strict boolean.");
    }

    this.#signer = new PaymosMerchantSigner({
      apiKey: options.apiKey,
      apiSecret: options.apiSecret,
      nowSeconds: options.nowSeconds,
    });

    this.#allowLoopbackHttp = options.allowLoopbackHttp === true;
    this.baseUrl = normalizeApiBaseUrl(options.baseUrl ?? PAYMOS_API_BASE_URL, {
      allowLoopbackHttp: this.#allowLoopbackHttp,
    });
    this.scope = this.#signer.scope;
    this.environment = this.#signer.environment;
    this.isTest = this.#signer.isTest;

    this.#defaultProjectId =
      options.defaultProjectId !== undefined
        ? assertValidProjectId(options.defaultProjectId)
        : undefined;

    const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    if (
      !Number.isSafeInteger(timeoutMs) ||
      timeoutMs < MIN_TIMEOUT_MS ||
      timeoutMs > MAX_TIMEOUT_MS
    ) {
      throw new RangeError(
        `timeoutMs must be an integer between ${MIN_TIMEOUT_MS} and ${MAX_TIMEOUT_MS}.`,
      );
    }
    this.#timeoutMs = timeoutMs;

    const maxResponseBytes = options.maxResponseBytes ?? MAX_PAYLOAD_BYTES;
    if (
      !Number.isSafeInteger(maxResponseBytes) ||
      maxResponseBytes < 1 ||
      maxResponseBytes > MAX_PAYLOAD_BYTES
    ) {
      throw new RangeError(`maxResponseBytes must be an integer between 1 and ${MAX_PAYLOAD_BYTES}.`);
    }
    this.#maxResponseBytes = maxResponseBytes;

    if (options.dnsLookup !== undefined && typeof options.dnsLookup !== "function") {
      throw new RangeError("dnsLookup must be a function when provided.");
    }
    this.#dnsLookup =
      options.dnsLookup ??
      ((host, opts, cb) => {
        defaultDnsLookup(host, opts, (err, address, family) => {
          cb(err, address, family);
        });
      });

    if (options.fetch !== undefined && typeof options.fetch !== "function") {
      throw new RangeError("fetch must be a function when provided.");
    }
    this.#customFetch = options.fetch;
  }

  async #performHttpRequest(
    method: "GET" | "POST",
    url: string,
    headers: Readonly<Record<string, string>>,
    serializedBody: string | undefined,
    redactionSecrets: readonly string[],
  ): Promise<{
    readonly status: number;
    readonly statusText: string;
    readonly retryAfterHeader: string | undefined;
    readonly bytes: Buffer;
  }> {
    if (this.#customFetch === undefined) {
      const direct = await executeDirectNodeHttpRequest({
        url,
        method,
        headers,
        body: serializedBody,
        timeoutMs: this.#timeoutMs,
        maxResponseBytes: this.#maxResponseBytes,
        allowLoopbackHttp: this.#allowLoopbackHttp,
        dnsLookup: this.#dnsLookup,
        redactionSecrets,
      });
      return {
        status: direct.status,
        statusText: direct.statusText,
        retryAfterHeader: getHeaderSingle(direct.headers, "retry-after"),
        bytes: direct.body,
      };
    }

    let res: Response;
    try {
      const init: RequestInit = {
        method,
        headers: { ...headers },
        redirect: "manual",
        signal: AbortSignal.timeout(this.#timeoutMs),
        ...(serializedBody !== undefined ? { body: serializedBody } : {}),
      };
      res = await this.#customFetch(url, init);
    } catch {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "upstream_unreachable",
        title: "Bad Gateway",
        detail: "Upstream Paymos API request failed or timed out.",
        secrets: redactionSecrets,
      });
    }

    if (
      res.type === "opaqueredirect" ||
      res.status === 0 ||
      (res.status >= 300 && res.status <= 399)
    ) {
      if (res.body && typeof res.body.cancel === "function") {
        await res.body.cancel().catch(() => {});
      }
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "upstream_redirect_forbidden",
        title: "Bad Gateway",
        detail: "Upstream Paymos API returned an unexpected HTTP redirect.",
        secrets: redactionSecrets,
      });
    }

    const bounded = await readBoundedResponse(res, this.#maxResponseBytes);
    if (!bounded.ok) {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code:
          bounded.reason === "payload_too_large" ? "response_too_large" : "upstream_unreachable",
        title: "Bad Gateway",
        detail:
          bounded.reason === "payload_too_large"
            ? `Upstream Paymos API response exceeded maximum allowed size (${this.#maxResponseBytes} bytes).`
            : "Upstream Paymos API response stream terminated unexpectedly.",
        secrets: redactionSecrets,
      });
    }

    return {
      status: res.status,
      statusText: res.statusText,
      retryAfterHeader: res.headers?.get("retry-after") ?? undefined,
      bytes: bounded.bytes,
    };
  }

  #assertScope(required: PaymosKeyScope, operation: string): void {
    if (this.scope !== required) {
      throw new RangeError(
        required === "payout"
          ? `${operation} requires a Paymos Payout key (rk_live_* or rk_test_*).`
          : `${operation} requires a Paymos Payment key (pk_live_* or pk_test_*).`,
      );
    }
  }

  #sanitizeAndVerifyInvoice(raw: unknown): PaymosInvoiceState {
    const sanitized = sanitizePaymosInvoiceState(raw);
    if (sanitized.is_test !== this.isTest) {
      throw new PaymosPartitionConflictError(sanitized.invoice_id, this.isTest, sanitized.is_test);
    }
    return sanitized;
  }

  async #executeSignedRequest(
    method: "GET" | "POST",
    path: string,
    query?: QueryParamsInput,
    body?: Readonly<Record<string, unknown>>,
  ): Promise<unknown> {
    const serializedBody = body !== undefined ? JSON.stringify(body) : undefined;
    const signed = this.#signer.sign({
      method,
      path,
      query,
      body: serializedBody,
    });
    const redactionSecrets = this.#signer.getRedactionSecrets();

    const url = `${this.baseUrl}${signed.path}${signed.query}`;
    const headers: Record<string, string> = {
      Authorization: signed.headers.Authorization,
      [PAYMOS_REQUEST_TIMESTAMP_HEADER]: signed.headers[PAYMOS_REQUEST_TIMESTAMP_HEADER],
      Accept: "application/json, application/problem+json",
      "User-Agent": PAYMOS_USER_AGENT,
      ...(serializedBody !== undefined ? { "Content-Type": "application/json; charset=utf-8" } : {}),
    };

    const res = await this.#performHttpRequest(
      method,
      url,
      headers,
      serializedBody,
      redactionSecrets,
    );

    if (res.status < 200 || res.status > 299) {
      const retryAfterSeconds =
        res.status === 429 || res.status === 503
          ? parseRetryAfterSeconds(res.retryAfterHeader)
          : undefined;
      throw PaymosHttpError.fromResponseBody(
        res.status,
        res.bytes,
        res.statusText,
        redactionSecrets,
        retryAfterSeconds,
      );
    }

    const parsed = parseStrictJsonValue(res.bytes, this.#maxResponseBytes);
    if (!parsed.ok) {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "invalid_upstream_json",
        title: "Bad Gateway",
        detail: "Upstream Paymos API returned invalid JSON.",
        secrets: redactionSecrets,
      });
    }

    return parsed.value;
  }

  /** Unsigned `GET /v1/time` returning canonical `server_time` (Unix seconds). */
  async getTime(): Promise<PaymosSystemTimeResult> {
    const redactionSecrets = this.#signer.getRedactionSecrets();
    const url = `${this.baseUrl}${PAYMOS_TIME_PATH}`;
    const res = await this.#performHttpRequest(
      "GET",
      url,
      {
        Accept: "application/json, application/problem+json",
        "User-Agent": PAYMOS_USER_AGENT,
      },
      undefined,
      redactionSecrets,
    );

    if (res.status < 200 || res.status > 299) {
      throw PaymosHttpError.fromResponseBody(res.status, res.bytes, res.statusText, redactionSecrets);
    }

    const parsed = parseStrictJsonObject(res.bytes, this.#maxResponseBytes);
    if (!parsed.ok || !isValidUnixSeconds(parsed.value.server_time)) {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "invalid_upstream_json",
        title: "Bad Gateway",
        detail: "Upstream Paymos /v1/time response is missing valid server_time.",
        secrets: redactionSecrets,
      });
    }

    return Object.freeze({
      server_time: parsed.value.server_time,
      raw: Object.freeze({ ...parsed.value }),
    });
  }

  /** Signed `GET /v1/balances` (`rk_*` Payout key ONLY; top-level JSON array response). */
  async getBalances(): Promise<readonly PaymosAssetBalance[]> {
    this.#assertScope("payout", "getBalances");
    const raw = await this.#executeSignedRequest("GET", "/v1/balances");
    return normalizeBalancesPayload(raw);
  }

  /** Signed `POST /v1/invoices` (`pk_*` Payment key). */
  async createInvoice(input: CreatePaymosInvoiceInput): Promise<PaymosInvoiceState> {
    this.#assertScope("payment", "createInvoice");
    const body = validateCreateInvoiceInput(input, this.#defaultProjectId);
    if (body.project_id === undefined) {
      throw new RangeError('Invalid Paymos project_id (must match canonical "prj_*" format).');
    }
    const raw = await this.#executeSignedRequest("POST", "/v1/invoices", undefined, body);
    return this.#sanitizeAndVerifyInvoice(raw);
  }

  /** Signed `GET /v1/invoices/{id}` (`pk_*` Payment key). */
  async getInvoice(invoiceId: string): Promise<PaymosInvoiceState> {
    this.#assertScope("payment", "getInvoice");
    const validId = assertValidInvoiceId(invoiceId);
    const raw = await this.#executeSignedRequest(
      "GET",
      `/v1/invoices/${encodePathSegment(validId, "invoice_id")}`,
    );
    const invoice = this.#sanitizeAndVerifyInvoice(raw);
    if (invoice.invoice_id !== validId) {
      throw new RangeError("Upstream Paymos invoice_id did not match requested invoiceId.");
    }
    return invoice;
  }

  /** Signed `GET /v1/invoices` (`pk_*`; closed query without `client_id`). */
  async listInvoices(query?: ListPaymosInvoicesQuery): Promise<ListPaymosInvoicesResult> {
    this.#assertScope("payment", "listInvoices");
    const q: Record<string, string | number | readonly string[]> = {};
    if (query !== undefined) {
      if (!isPlainRecord(query)) {
        throw new RangeError("listInvoices query must be a plain object.");
      }
      for (const key of Object.getOwnPropertyNames(query)) {
        if (!ALLOWED_INVOICE_LIST_FIELDS.has(key)) {
          throw new RangeError(
            `Unsupported query parameter "${key}" on GET /v1/invoices; allowed parameters are project_id, status, external_order_id, created_from, created_to, cursor, and limit (client_id is not supported).`,
          );
        }
      }
      if (query.project_id !== undefined) {
        q.project_id = assertValidProjectId(query.project_id);
      }
      if (query.status !== undefined) {
        q.status = normalizeUniqueStatusFilter(query.status, isPaymosInvoiceStatus, "invoice status");
      }
      if (query.external_order_id !== undefined) {
        q.external_order_id = assertValidExternalOrderId(query.external_order_id, 128, false);
      }
      let createdFrom: number | undefined;
      if (query.created_from !== undefined) {
        if (!isValidListUnixSeconds(query.created_from)) {
          throw new RangeError(
            `created_from must be an integer Unix timestamp between 0 and ${MAX_LIST_UNIX_TIMESTAMP_SECONDS}.`,
          );
        }
        createdFrom = query.created_from;
        q.created_from = createdFrom;
      }
      let createdTo: number | undefined;
      if (query.created_to !== undefined) {
        if (!isValidListUnixSeconds(query.created_to)) {
          throw new RangeError(
            `created_to must be an integer Unix timestamp between 0 and ${MAX_LIST_UNIX_TIMESTAMP_SECONDS}.`,
          );
        }
        createdTo = query.created_to;
        q.created_to = createdTo;
      }
      if (createdFrom !== undefined && createdTo !== undefined && createdFrom >= createdTo) {
        throw new RangeError("created_from must be strictly less than created_to.");
      }
      if (query.cursor !== undefined) {
        q.cursor = assertCleanOptionalId(query.cursor, "cursor", 512)!;
      }
      if (query.limit !== undefined) {
        const limitVal: unknown = query.limit;
        if (
          typeof limitVal !== "number" ||
          !Number.isSafeInteger(limitVal) ||
          limitVal < 1 ||
          limitVal > 100
        ) {
          throw new RangeError("limit must be an integer between 1 and 100.");
        }
        q.limit = limitVal;
      }
    }

    const raw = await this.#executeSignedRequest("GET", "/v1/invoices", q);
    if (!isPlainRecord(raw) || !Array.isArray(raw.items)) {
      throw new RangeError("Paymos listInvoices response must contain an items array.");
    }
    const items = raw.items.map((item) => this.#sanitizeAndVerifyInvoice(item));
    const nextCursor =
      typeof raw.next_cursor === "string"
        ? assertCleanWireString(raw.next_cursor, "next_cursor", 512)
        : raw.next_cursor === null
          ? null
          : undefined;
    return Object.freeze({
      items: Object.freeze(items),
      ...(nextCursor !== undefined ? { next_cursor: nextCursor } : {}),
    });
  }

  /** Signed `POST /v1/invoices/{id}/cancel` (`pk_*`) with required `{"reason"}`. */
  async cancelInvoice(invoiceId: string, reason: string): Promise<PaymosInvoiceState> {
    this.#assertScope("payment", "cancelInvoice");
    const validId = assertValidInvoiceId(invoiceId);
    const validReason = assertValidCancelReason(reason);
    const raw = await this.#executeSignedRequest(
      "POST",
      `/v1/invoices/${encodePathSegment(validId, "invoice_id")}/cancel`,
      undefined,
      { reason: validReason },
    );
    return this.#sanitizeAndVerifyInvoice(raw);
  }

  /** Signed `POST /v1/invoices/{id}/confirm-payment` (`pk_*`). */
  async confirmInvoicePayment(
    invoiceId: string,
    payload: ConfirmPaymosInvoicePaymentInput,
  ): Promise<PaymosInvoiceState> {
    this.#assertScope("payment", "confirmInvoicePayment");
    const validId = assertValidInvoiceId(invoiceId);
    if (!isPlainRecord(payload)) {
      throw new RangeError("confirmInvoicePayment payload must be a plain object.");
    }
    assertNoCredentialLeak(payload);
    assertNoNumericFinancialFields(payload);
    for (const key of Object.getOwnPropertyNames(payload)) {
      if (!ALLOWED_CONFIRM_PAYMENT_FIELDS.has(key)) {
        throw new RangeError(
          `Unsupported field "${key}" on POST /v1/invoices/{id}/confirm-payment; allowed fields are currency and network only.`,
        );
      }
    }
    const rawCurrency: unknown = payload.currency;
    const rawNetwork: unknown = payload.network;
    if (typeof rawCurrency !== "string" || !isPaymosCryptoAsset(rawCurrency)) {
      throw new RangeError(
        "confirmInvoicePayment currency must be a supported Paymos crypto asset (USDT, USDC, USD1, DAI, or XAUT).",
      );
    }
    if (typeof rawNetwork !== "string" || !isPaymosDepositNetwork(rawNetwork)) {
      throw new RangeError(
        "confirmInvoicePayment network must be one of the 13 supported Paymos deposit networks.",
      );
    }
    if (!isAssetCompatibleWithNetwork(rawCurrency, rawNetwork, "deposit")) {
      throw new RangeError(
        `Asset "${rawCurrency}" is not supported for deposits on network "${rawNetwork}".`,
      );
    }
    const raw = await this.#executeSignedRequest(
      "POST",
      `/v1/invoices/${encodePathSegment(validId, "invoice_id")}/confirm-payment`,
      undefined,
      { currency: rawCurrency, network: rawNetwork },
    );
    return this.#sanitizeAndVerifyInvoice(raw);
  }

  /** Signed `POST /v1/withdrawals` (`rk_*`; strictly 5 fields without `project_id`). */
  async createWithdrawal(input: CreatePaymosWithdrawalInput): Promise<PaymosWithdrawalRecord> {
    this.#assertScope("payout", "createWithdrawal");
    const body = validateCreateWithdrawalInput(input);
    const raw = await this.#executeSignedRequest("POST", "/v1/withdrawals", undefined, body);
    return normalizeWithdrawalRecord(raw, this.isTest);
  }

  /** Signed `GET /v1/withdrawals/{id}` (`rk_*`). */
  async getWithdrawal(withdrawalId: string): Promise<PaymosWithdrawalRecord> {
    this.#assertScope("payout", "getWithdrawal");
    const encoded = encodePathSegment(withdrawalId, "withdrawal_id");
    const raw = await this.#executeSignedRequest("GET", `/v1/withdrawals/${encoded}`);
    return normalizeWithdrawalRecord(raw, this.isTest);
  }

  /** Signed `GET /v1/withdrawals` (`rk_*`; with `external_order_id` & without `currency`/`network`). */
  async listWithdrawals(query?: ListPaymosWithdrawalsQuery): Promise<ListPaymosWithdrawalsResult> {
    this.#assertScope("payout", "listWithdrawals");
    const q: Record<string, string | number | readonly string[]> = {};
    if (query !== undefined) {
      if (!isPlainRecord(query)) {
        throw new RangeError("listWithdrawals query must be a plain object.");
      }
      for (const key of Object.getOwnPropertyNames(query)) {
        if (!ALLOWED_WITHDRAWAL_LIST_FIELDS.has(key)) {
          throw new RangeError(
            `Unsupported query parameter "${key}" on GET /v1/withdrawals; allowed parameters are limit, cursor, status, external_order_id, created_from, and created_to (currency and network are not supported).`,
          );
        }
      }
      if (query.limit !== undefined) {
        const limitVal: unknown = query.limit;
        if (
          typeof limitVal !== "number" ||
          !Number.isSafeInteger(limitVal) ||
          limitVal < 1 ||
          limitVal > 100
        ) {
          throw new RangeError("limit must be an integer between 1 and 100.");
        }
        q.limit = limitVal;
      }
      if (query.cursor !== undefined) {
        q.cursor = assertCleanOptionalId(query.cursor, "cursor", 512)!;
      }
      if (query.status !== undefined) {
        q.status = normalizeUniqueStatusFilter(
          query.status,
          isPaymosWithdrawalStatus,
          "withdrawal status",
        );
      }
      if (query.external_order_id !== undefined) {
        q.external_order_id = assertValidExternalOrderId(query.external_order_id, 200, false);
      }
      let createdFrom: number | undefined;
      if (query.created_from !== undefined) {
        if (!isValidListUnixSeconds(query.created_from)) {
          throw new RangeError(
            `created_from must be an integer Unix timestamp between 0 and ${MAX_LIST_UNIX_TIMESTAMP_SECONDS}.`,
          );
        }
        createdFrom = query.created_from;
        q.created_from = createdFrom;
      }
      let createdTo: number | undefined;
      if (query.created_to !== undefined) {
        if (!isValidListUnixSeconds(query.created_to)) {
          throw new RangeError(
            `created_to must be an integer Unix timestamp between 0 and ${MAX_LIST_UNIX_TIMESTAMP_SECONDS}.`,
          );
        }
        createdTo = query.created_to;
        q.created_to = createdTo;
      }
      if (createdFrom !== undefined && createdTo !== undefined && createdFrom >= createdTo) {
        throw new RangeError("created_from must be strictly less than created_to.");
      }
    }

    const raw = await this.#executeSignedRequest("GET", "/v1/withdrawals", q);
    if (!isPlainRecord(raw) || !Array.isArray(raw.items)) {
      throw new RangeError("Paymos listWithdrawals response must contain an items array.");
    }
    const nextCursor =
      typeof raw.next_cursor === "string"
        ? assertCleanWireString(raw.next_cursor, "next_cursor", 512)
        : null;
    return Object.freeze({
      items: Object.freeze(raw.items.map((item) => normalizeWithdrawalRecord(item, this.isTest))),
      next_cursor: nextCursor,
    });
  }

  /** Signed `POST /v1/withdrawals/{id}/cancel` (`rk_*`) with required `{"reason"}`. */
  async cancelWithdrawal(withdrawalId: string, reason: string): Promise<PaymosWithdrawalRecord> {
    this.#assertScope("payout", "cancelWithdrawal");
    const encoded = encodePathSegment(withdrawalId, "withdrawal_id");
    const validReason = assertValidCancelReason(reason);
    const raw = await this.#executeSignedRequest(
      "POST",
      `/v1/withdrawals/${encoded}/cancel`,
      undefined,
      { reason: validReason },
    );
    return normalizeWithdrawalRecord(raw, this.isTest);
  }

  /** Signed `POST /v1/refunds` (`pk_*`; `external_order_id <= 200`, no `wgt_` ban). */
  async createRefund(input: CreatePaymosRefundInput): Promise<PaymosRefundRecord> {
    this.#assertScope("payment", "createRefund");
    const body = validateCreateRefundInput(input);
    const raw = await this.#executeSignedRequest("POST", "/v1/refunds", undefined, body);
    return normalizeRefundRecord(raw, this.isTest);
  }

  /** Signed `GET /v1/refunds/{id}` (`pk_*`). */
  async getRefund(refundId: string): Promise<PaymosRefundRecord> {
    this.#assertScope("payment", "getRefund");
    const encoded = encodePathSegment(refundId, "refund_id");
    const raw = await this.#executeSignedRequest("GET", `/v1/refunds/${encoded}`);
    return normalizeRefundRecord(raw, this.isTest);
  }

  /** Signed `GET /v1/refunds` (`pk_*`; RFC 3339 `created_from`/`created_to`). */
  async listRefunds(query?: ListPaymosRefundsQuery): Promise<ListPaymosRefundsResult> {
    this.#assertScope("payment", "listRefunds");
    const q: Record<string, string | number | readonly string[]> = {};
    if (query !== undefined) {
      if (!isPlainRecord(query)) {
        throw new RangeError("listRefunds query must be a plain object.");
      }
      for (const key of Object.getOwnPropertyNames(query)) {
        if (!ALLOWED_REFUND_LIST_FIELDS.has(key)) {
          throw new RangeError(
            `Unsupported query parameter "${key}" on GET /v1/refunds; allowed parameters are limit, cursor, invoice_id, status, created_from, and created_to.`,
          );
        }
      }
      if (query.limit !== undefined) {
        const limitVal: unknown = query.limit;
        if (
          typeof limitVal !== "number" ||
          !Number.isSafeInteger(limitVal) ||
          limitVal < 1 ||
          limitVal > 100
        ) {
          throw new RangeError("limit must be an integer between 1 and 100.");
        }
        q.limit = limitVal;
      }
      if (query.cursor !== undefined) {
        q.cursor = assertCleanOptionalId(query.cursor, "cursor", 512)!;
      }
      if (query.invoice_id !== undefined) {
        q.invoice_id = assertValidInvoiceId(query.invoice_id);
      }
      if (query.status !== undefined) {
        q.status = normalizeUniqueStatusFilter(
          query.status,
          isPaymosWithdrawalStatus,
          "refund status",
        );
      }
      let createdFromMs: number | undefined;
      if (query.created_from !== undefined) {
        createdFromMs = parseStrictRfc3339Millis(query.created_from, "created_from");
        q.created_from = query.created_from as string;
      }
      let createdToMs: number | undefined;
      if (query.created_to !== undefined) {
        createdToMs = parseStrictRfc3339Millis(query.created_to, "created_to");
        q.created_to = query.created_to as string;
      }
      if (createdFromMs !== undefined && createdToMs !== undefined && createdFromMs >= createdToMs) {
        throw new RangeError("created_from must be strictly earlier than created_to.");
      }
    }

    const raw = await this.#executeSignedRequest("GET", "/v1/refunds", q);
    const arr = Array.isArray(raw)
      ? raw
      : isPlainRecord(raw) && Array.isArray(raw.items)
        ? raw.items
        : null;
    if (arr === null) {
      throw new RangeError("Paymos listRefunds response must contain an items array.");
    }
    const nextCursor =
      isPlainRecord(raw) && typeof raw.next_cursor === "string"
        ? assertCleanWireString(raw.next_cursor, "next_cursor", 512)
        : null;
    return Object.freeze({
      items: Object.freeze(arr.map((item) => normalizeRefundRecord(item, this.isTest))),
      next_cursor: nextCursor,
    });
  }

  /** Signed `POST /v1/payment-channels` (`pk_*`; `{ project_id, external_id }`). */
  async createPaymentChannel(
    input: CreatePaymosPaymentChannelInput,
  ): Promise<PaymosPaymentChannelRecord> {
    this.#assertScope("payment", "createPaymentChannel");
    const body = validateCreatePaymentChannelInput(input, this.#defaultProjectId);
    const raw = await this.#executeSignedRequest("POST", "/v1/payment-channels", undefined, body);
    return normalizePaymentChannelRecord(raw, this.isTest);
  }

  /** Signed `GET /v1/payment-channels/{id}` (`pk_*`). */
  async getPaymentChannel(channelId: string): Promise<PaymosPaymentChannelRecord> {
    this.#assertScope("payment", "getPaymentChannel");
    const encoded = encodePathSegment(channelId, "channel_id");
    const raw = await this.#executeSignedRequest("GET", `/v1/payment-channels/${encoded}`);
    return normalizePaymentChannelRecord(raw, this.isTest);
  }

  /** Signed `GET /v1/payment-channels` (`pk_*`). */
  async listPaymentChannels(
    query?: ListPaymosPaymentChannelsQuery,
  ): Promise<ListPaymosPaymentChannelsResult> {
    this.#assertScope("payment", "listPaymentChannels");
    const q: Record<string, string | number | readonly string[]> = {};
    if (query !== undefined) {
      if (!isPlainRecord(query)) {
        throw new RangeError("listPaymentChannels query must be a plain object.");
      }
      for (const key of Object.getOwnPropertyNames(query)) {
        if (!ALLOWED_PAYMENT_CHANNEL_LIST_FIELDS.has(key)) {
          throw new RangeError(
            `Unsupported query parameter "${key}" on GET /v1/payment-channels; allowed parameters are limit, cursor, status, external_id, and project_id.`,
          );
        }
      }
      if (query.limit !== undefined) {
        const limitVal: unknown = query.limit;
        if (
          typeof limitVal !== "number" ||
          !Number.isSafeInteger(limitVal) ||
          limitVal < 1 ||
          limitVal > 100
        ) {
          throw new RangeError("limit must be an integer between 1 and 100.");
        }
        q.limit = limitVal;
      }
      if (query.cursor !== undefined) {
        q.cursor = assertCleanOptionalId(query.cursor, "cursor", 512)!;
      }
      if (query.status !== undefined) {
        q.status = normalizeUniqueStatusFilter(
          query.status,
          isPaymosPaymentChannelStatus,
          "payment channel status",
        );
      }
      if (query.external_id !== undefined) {
        q.external_id = assertValidExternalId(query.external_id, 128);
      }
      if (query.project_id !== undefined) {
        q.project_id = assertValidProjectId(query.project_id);
      }
    }

    const raw = await this.#executeSignedRequest("GET", "/v1/payment-channels", q);
    const arr = Array.isArray(raw)
      ? raw
      : isPlainRecord(raw) && Array.isArray(raw.items)
        ? raw.items
        : null;
    if (arr === null) {
      throw new RangeError("Paymos listPaymentChannels response must contain an items array.");
    }
    const nextCursor =
      isPlainRecord(raw) && typeof raw.next_cursor === "string"
        ? assertCleanWireString(raw.next_cursor, "next_cursor", 512)
        : null;
    return Object.freeze({
      items: Object.freeze(arr.map((item) => normalizePaymentChannelRecord(item, this.isTest))),
      next_cursor: nextCursor,
    });
  }

  /** Signed `POST /v1/payment-channels/{id}/block` (`pk_*`, empty body). */
  async blockPaymentChannel(channelId: string): Promise<PaymosPaymentChannelRecord> {
    this.#assertScope("payment", "blockPaymentChannel");
    const encoded = encodePathSegment(channelId, "channel_id");
    const raw = await this.#executeSignedRequest("POST", `/v1/payment-channels/${encoded}/block`);
    return normalizePaymentChannelRecord(raw, this.isTest);
  }

  /** Signed `POST /v1/payment-channels/{id}/unblock` (`pk_*`, empty body). */
  async unblockPaymentChannel(channelId: string): Promise<PaymosPaymentChannelRecord> {
    this.#assertScope("payment", "unblockPaymentChannel");
    const encoded = encodePathSegment(channelId, "channel_id");
    const raw = await this.#executeSignedRequest("POST", `/v1/payment-channels/${encoded}/unblock`);
    return normalizePaymentChannelRecord(raw, this.isTest);
  }

  /** Signed `GET /v1/payment-channel-deposits/{id}` (`pk_*`). */
  async getPaymentChannelDeposit(depositId: string): Promise<PaymosPaymentChannelDepositRecord> {
    this.#assertScope("payment", "getPaymentChannelDeposit");
    const encoded = encodePathSegment(depositId, "deposit_id");
    const raw = await this.#executeSignedRequest("GET", `/v1/payment-channel-deposits/${encoded}`);
    return normalizePaymentChannelDepositRecord(raw, this.isTest);
  }

  /**
   * Signed `GET /v1/payment-channel-deposits` (`pk_*`):
   * - Closed query `[limit, cursor, project_id, payment_channel_id, confirmed_from]`
   * - Binds `confirmed_from` across paginated `next_cursor` calls
   * - Requires non-null `next_cursor` and preserves paired `blocked` metadata
   */
  async listPaymentChannelDeposits(
    query: ListPaymosPaymentChannelDepositsQuery = {},
  ): Promise<ListPaymosPaymentChannelDepositsResult> {
    this.#assertScope("payment", "listPaymentChannelDeposits");
    if (!isPlainRecord(query)) {
      throw new RangeError("listPaymentChannelDeposits query must be a plain object.");
    }
    for (const key of Object.getOwnPropertyNames(query)) {
      if (!ALLOWED_DEPOSIT_LIST_FIELDS.has(key)) {
        throw new RangeError(
          `Unsupported query parameter "${key}" on GET /v1/payment-channel-deposits; allowed parameters are limit, cursor, project_id, payment_channel_id, and confirmed_from.`,
        );
      }
    }

    const q: Record<string, string | number> = {};
    let boundConfirmedFrom: unknown = query.confirmed_from;
    let projectId: string | undefined;
    let paymentChannelId: string | undefined;
    let limitVal: number | undefined;

    if (query.cursor !== undefined) {
      const cleanCursor = assertCleanOptionalId(query.cursor, "cursor", 1_024)!;
      q.cursor = cleanCursor;
      if (this.#depositCursorBindings.has(cleanCursor)) {
        const expectedFrom = this.#depositCursorBindings.get(cleanCursor);
        if (boundConfirmedFrom === undefined && expectedFrom !== undefined) {
          boundConfirmedFrom = expectedFrom;
        } else if (boundConfirmedFrom !== expectedFrom) {
          throw new RangeError(
            "Payment channel deposit cursor was issued with a different confirmed_from bound; confirmed_from MUST remain identical across paginated requests.",
          );
        }
      }
    }

    let validatedConfirmedFrom: number | undefined;
    if (boundConfirmedFrom !== undefined) {
      if (!isValidListUnixSeconds(boundConfirmedFrom)) {
        throw new RangeError(
          `confirmed_from must be an integer Unix timestamp between 0 and ${MAX_LIST_UNIX_TIMESTAMP_SECONDS}.`,
        );
      }
      validatedConfirmedFrom = boundConfirmedFrom;
      q.confirmed_from = validatedConfirmedFrom;
    }

    if (query.project_id !== undefined) {
      projectId = assertValidProjectId(query.project_id);
      q.project_id = projectId;
    }

    if (query.payment_channel_id !== undefined) {
      paymentChannelId = assertCleanOptionalId(
        query.payment_channel_id,
        "payment_channel_id",
        128,
      )!;
      q.payment_channel_id = paymentChannelId;
    }

    if (query.limit !== undefined) {
      if (
        typeof query.limit !== "number" ||
        !Number.isSafeInteger(query.limit) ||
        query.limit < 1 ||
        query.limit > 100
      ) {
        throw new RangeError("limit must be an integer between 1 and 100.");
      }
      limitVal = query.limit;
      q.limit = limitVal;
    }

    const raw = await this.#executeSignedRequest("GET", "/v1/payment-channel-deposits", q);
    if (!isPlainRecord(raw) || !Array.isArray(raw.items)) {
      throw new RangeError(
        "Paymos listPaymentChannelDeposits response must contain an items array.",
      );
    }
    if (typeof raw.next_cursor !== "string" || raw.next_cursor.length === 0) {
      throw new RangeError(
        "Paymos listPaymentChannelDeposits response must include a non-null, non-empty next_cursor.",
      );
    }
    const nextCursor = assertCleanWireString(raw.next_cursor, "next_cursor", 1_024);

    if (this.#depositCursorBindings.size >= MAX_CURSOR_BINDINGS) {
      const oldest = this.#depositCursorBindings.keys().next().value;
      if (oldest !== undefined) this.#depositCursorBindings.delete(oldest);
    }
    this.#depositCursorBindings.set(nextCursor, validatedConfirmedFrom);

    let blocked: PaymosPaymentChannelDepositFeedBlockage | undefined;
    if (raw.blocked !== undefined && raw.blocked !== null) {
      if (!isPlainRecord(raw.blocked)) {
        throw new RangeError("Paymos deposit feed blocked field must be an object.");
      }
      blocked = Object.freeze({
        deposit_id: assertCleanWireString(raw.blocked.deposit_id, "blocked.deposit_id", 128),
        reason: assertCleanWireString(raw.blocked.reason, "blocked.reason", 64),
      });
    }

    const items = Object.freeze(
      raw.items.map((item) => normalizePaymentChannelDepositRecord(item, this.isTest)),
    );

    const nextQuery = (overrideLimit?: number): ListPaymosPaymentChannelDepositsQuery =>
      Object.freeze({
        cursor: nextCursor,
        ...(validatedConfirmedFrom !== undefined ? { confirmed_from: validatedConfirmedFrom } : {}),
        ...(projectId !== undefined ? { project_id: projectId } : {}),
        ...(paymentChannelId !== undefined ? { payment_channel_id: paymentChannelId } : {}),
        ...(overrideLimit !== undefined
          ? { limit: overrideLimit }
          : limitVal !== undefined
            ? { limit: limitVal }
            : {}),
      });

    return Object.freeze({
      items,
      next_cursor: nextCursor,
      ...(validatedConfirmedFrom !== undefined ? { confirmed_from: validatedConfirmedFrom } : {}),
      ...(blocked !== undefined ? { blocked } : {}),
      nextQuery,
    });
  }

  /** Sandbox-only `POST /v1/sandbox/invoices/{id}/simulate-payment` (`pk_test_*`). */
  async simulateSandboxInvoicePayment(
    invoiceId: string,
    payload: SimulatePaymosInvoicePaymentInput,
  ): Promise<PaymosInvoiceState> {
    this.#assertScope("payment", "simulateSandboxInvoicePayment");
    if (!this.isTest) {
      throw new RangeError("Sandbox simulation requires test credentials (pk_test_*).");
    }
    const validId = assertValidInvoiceId(invoiceId);
    if (!isPlainRecord(payload)) {
      throw new RangeError("simulateSandboxInvoicePayment payload must be a plain object.");
    }
    for (const key of Object.getOwnPropertyNames(payload)) {
      if (!ALLOWED_SIMULATE_INVOICE_FIELDS.has(key)) {
        throw new RangeError(`Unsupported field "${key}" on sandbox invoice simulation.`);
      }
    }
    if (typeof payload.stage !== "string" || !SANDBOX_INVOICE_SIMULATE_STAGES.has(payload.stage)) {
      throw new RangeError('stage must be "paid", "overpaid", "underpay", or "cancel".');
    }
    const raw = await this.#executeSignedRequest(
      "POST",
      `/v1/sandbox/invoices/${encodePathSegment(validId, "invoice_id")}/simulate-payment`,
      undefined,
      { stage: payload.stage },
    );
    return this.#sanitizeAndVerifyInvoice(raw);
  }

  /** Sandbox-only `POST /v1/sandbox/withdrawals/{id}/simulate-completion` (`rk_test_*`). */
  async simulateSandboxWithdrawalCompletion(
    withdrawalId: string,
  ): Promise<PaymosWithdrawalRecord> {
    this.#assertScope("payout", "simulateSandboxWithdrawalCompletion");
    if (!this.isTest) {
      throw new RangeError("Sandbox simulation requires test credentials (rk_test_*).");
    }
    const encoded = encodePathSegment(withdrawalId, "withdrawal_id");
    const raw = await this.#executeSignedRequest(
      "POST",
      `/v1/sandbox/withdrawals/${encoded}/simulate-completion`,
    );
    return normalizeWithdrawalRecord(raw, true);
  }

  /** Sandbox-only `POST /v1/sandbox/refunds/{id}/simulate` (`pk_test_*`). */
  async simulateSandboxRefund(
    refundId: string,
    status: "completed" | "failed" | "cancelled",
  ): Promise<PaymosRefundRecord> {
    this.#assertScope("payment", "simulateSandboxRefund");
    if (!this.isTest) {
      throw new RangeError("Sandbox simulation requires test credentials (pk_test_*).");
    }
    if (!SANDBOX_REFUND_STATUSES.has(status)) {
      throw new RangeError('Sandbox refund status must be "completed", "failed", or "cancelled".');
    }
    const encoded = encodePathSegment(refundId, "refund_id");
    const raw = await this.#executeSignedRequest(
      "POST",
      `/v1/sandbox/refunds/${encoded}/simulate`,
      undefined,
      { status },
    );
    return normalizeRefundRecord(raw, true);
  }

  /** Sandbox-only `POST /v1/sandbox/payment-channels/{id}/simulate-deposit` (`pk_test_*`). */
  async simulateSandboxPaymentChannelDeposit(
    channelId: string,
    payload: SimulatePaymosPaymentChannelDepositInput,
  ): Promise<PaymosPaymentChannelDepositRecord> {
    this.#assertScope("payment", "simulateSandboxPaymentChannelDeposit");
    if (!this.isTest) {
      throw new RangeError("Sandbox simulation requires test credentials (pk_test_*).");
    }
    const encodedId = encodePathSegment(channelId, "channel_id");
    if (!isPlainRecord(payload)) {
      throw new RangeError("simulateSandboxPaymentChannelDeposit payload must be a plain object.");
    }
    assertNoCredentialLeak(payload);
    assertNoNumericFinancialFields(payload);
    for (const key of Object.getOwnPropertyNames(payload)) {
      if (!ALLOWED_SIMULATE_DEPOSIT_FIELDS.has(key)) {
        throw new RangeError(
          `Unsupported field "${key}" on sandbox payment channel deposit simulation.`,
        );
      }
    }
    const rawCurrency: unknown = payload.currency;
    const rawNetwork: unknown = payload.network;
    if (typeof rawCurrency !== "string" || !isPaymosCryptoAsset(rawCurrency)) {
      throw new RangeError(
        "simulateSandboxPaymentChannelDeposit currency must be a supported Paymos crypto asset (USDT, USDC, USD1, DAI, or XAUT).",
      );
    }
    if (typeof rawNetwork !== "string" || !isPaymosPaymentChannelNetwork(rawNetwork)) {
      throw new RangeError(
        "simulateSandboxPaymentChannelDeposit network must be one of the 11 canonical payment channel networks (NEAR and SUI are deposit-only).",
      );
    }
    if (!isAssetCompatibleWithNetwork(rawCurrency, rawNetwork, "withdrawal")) {
      throw new RangeError(
        `Asset "${rawCurrency}" is not supported on payment channel network "${rawNetwork}".`,
      );
    }
    if (!isCanonicalPositiveDecimal18(payload.amount)) {
      throw new RangeError(
        "simulateSandboxPaymentChannelDeposit amount must be a positive canonical decimal string (up to 18 decimals, never a float).",
      );
    }
    let stage: PaymosPaymentChannelDepositStatus | undefined;
    if (payload.stage !== undefined) {
      if (typeof payload.stage !== "string" || !DEPOSIT_STATUS_SET.has(payload.stage)) {
        throw new RangeError('stage must be "confirming", "reorged", or "confirmed".');
      }
      stage = payload.stage as PaymosPaymentChannelDepositStatus;
    }
    const body: Record<string, unknown> = {
      amount: payload.amount,
      currency: rawCurrency,
      network: rawNetwork,
      ...(stage !== undefined ? { stage } : {}),
    };
    const raw = await this.#executeSignedRequest(
      "POST",
      `/v1/sandbox/payment-channels/${encodedId}/simulate-deposit`,
      undefined,
      body,
    );
    return normalizePaymentChannelDepositRecord(raw, true);
  }
}

export const PaymosBffServerClient = PaymosServerClient;

export function createPaymosServerClient(
  options: PaymosServerClientOptions,
): PaymosServerClient {
  return new PaymosServerClient(options);
}

export const createPaymosBffServerClient = createPaymosServerClient;
