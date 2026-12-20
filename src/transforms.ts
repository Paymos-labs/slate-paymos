/**
 * Slate helper commands, monotonic invoice status reconciler, and safe
 * untrusted JSON deserializer (`sanitizeSlatePaymosValue`) for `slate-paymos`.
 *
 * All editor mutations flow through standard Slate `editor.apply(...)`
 * operations (`insert_node`, `set_node`) so real `slate` history, selection,
 * and `Editor.normalize` stay 100% consistent.
 *
 * 100% browser-safe and Node.js-safe (zero Node built-ins, zero host globals).
 */

import {
  canTransitionInvoiceStatus,
  isAssetCompatibleWithNetwork,
  isPaymosCryptoAsset,
  isPaymosCurrency,
  isPaymosDepositNetwork,
  isPaymosInvoiceStatus,
  isPaymosTerminalInvoiceStatus,
  isReorgRewindTransition,
  MAX_UNIX_TIMESTAMP_SECONDS,
  parseDecimalAmount,
  type PaymosCurrency,
  type PaymosDepositNetwork,
  type PaymosInvoiceStatus,
} from "./catalog.js";
import {
  createPaymosAssetBadgeElement,
  createPaymosCheckoutElement,
  createPaymosInvoiceStatusElement,
  createPaymosProblemElement,
  hasOwnForbiddenProtoKey,
  sanitizeSlatePaymosNodesInternal,
  type PaymosAssetBadgeNodeInput,
  type PaymosCheckoutNodeInput,
  type PaymosInvalidNodePolicy,
  type PaymosInvoiceStatusNodeInput,
  type PaymosProblemSource,
} from "./plugin.js";
import {
  MAX_JSON_DEPTH,
  PaymosPartitionConflictError,
  PaymosStateError,
} from "./problemDetails.js";
import { assertValidInvoiceId, sanitizePaymosInvoiceState } from "./reconcile.js";
import {
  isPaymosCheckoutElement,
  isPaymosInvoiceStatusElement,
  isSlateElement,
  type PaymosAssetBadgeElement,
  type PaymosCheckoutElement,
  type PaymosInvoiceStatusElement,
  type PaymosProblemElement,
  type SlateDescendant,
  type SlateEditorLike,
  type SlateElement,
  type SlateNodeEntry,
  type SlatePath,
} from "./slateTypes.js";
import type { PaymosInvoiceState, PaymosReconcileReason } from "./types.js";

export interface InsertPaymosNodeOptions {
  /** Explicit Slate target path; defaults to inserting after the current block or at end. */
  readonly at?: SlatePath | undefined;
  /** Optional explicit secrets to scrub from labels or problem text. */
  readonly extraSecrets?: readonly (string | null | undefined)[] | undefined;
}

export interface InsertPaymosNodeResult<TNode extends SlateElement> {
  readonly node: TNode;
  readonly path: SlatePath;
}

export interface PaymosInvoiceStatusUpdateInput {
  readonly status: PaymosInvoiceStatus;
  readonly isFinal?: boolean | undefined;
  readonly isTest: boolean;
  readonly amount?: string | undefined;
  readonly currency?: PaymosCurrency | undefined;
  readonly network?: PaymosDepositNetwork | undefined;
  readonly updatedAt?: number | undefined;
  readonly expiresAt?: number | undefined;
  readonly paidLateAt?: number | undefined;
}

export type PaymosInvoiceStatusSnapshot = PaymosInvoiceStatusUpdateInput | PaymosInvoiceState;

export interface UpdatePaymosInvoiceStatusOptions {
  /** Also update matching `paymos-checkout` nodes' status/network/amount. Default: `true`. */
  readonly syncCheckoutNodes?: boolean | undefined;
}

export interface PaymosNodeReconcileEntry {
  readonly path: SlatePath;
  readonly nodeType: "paymos-invoice-status" | "paymos-checkout";
  readonly applied: boolean;
  readonly reorgRewound: boolean;
  readonly reason: PaymosReconcileReason;
  readonly node: PaymosInvoiceStatusElement | PaymosCheckoutElement;
}

export interface UpdatePaymosInvoiceStatusResult {
  readonly invoiceId: string;
  readonly updatedCount: number;
  readonly checkoutUpdatedCount: number;
  readonly results: readonly PaymosNodeReconcileEntry[];
}

export interface SanitizeSlatePaymosValueOptions {
  /** How invalid/untrusted Paymos nodes are handled (`"remove"` default, or `"problem"`). */
  readonly invalidNodePolicy?: PaymosInvalidNodePolicy | undefined;
  /** Scrub Paymos credentials from ordinary `Text` nodes & string props. Default: `true`. */
  readonly scrubTextSecrets?: boolean | undefined;
  /** Optional explicit secrets to redact in addition to built-in Paymos patterns. */
  readonly extraSecrets?: readonly (string | null | undefined)[] | undefined;
  /** Maximum JSON byte size when parsing a raw string / `Uint8Array`. Default: 1 MiB. */
  readonly maxBytes?: number | undefined;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function isValidUnixSeconds(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 1 &&
    value <= MAX_UNIX_TIMESTAMP_SECONDS
  );
}

function assertValidPath(path: unknown): SlatePath {
  if (!Array.isArray(path) || path.length === 0) {
    throw new RangeError("Target Slate path must be a non-empty array of non-negative integers.");
  }
  for (const seg of path) {
    if (typeof seg !== "number" || !Number.isSafeInteger(seg) || seg < 0) {
      throw new RangeError("Target Slate path segments must be non-negative safe integers.");
    }
  }
  return [...path];
}

function resolveBlockInsertPath(editor: SlateEditorLike, explicitAt?: SlatePath): SlatePath {
  if (explicitAt !== undefined) {
    return assertValidPath(explicitAt);
  }
  const childCount = Array.isArray(editor.children) ? editor.children.length : 0;
  const focusTop = editor.selection?.focus?.path?.[0];
  if (typeof focusTop === "number" && Number.isSafeInteger(focusTop) && focusTop >= 0) {
    return [Math.min(focusTop + 1, childCount)];
  }
  return [childCount];
}

function walkSlateNodes(
  nodes: readonly SlateDescendant[],
  prefix: SlatePath,
  visitor: (entry: SlateNodeEntry<SlateDescendant>) => void,
  depth = 0,
): void {
  if (depth > MAX_JSON_DEPTH) return;
  for (let i = 0; i < nodes.length; i += 1) {
    const child = nodes[i];
    if (!child || typeof child !== "object") continue;
    const path = [...prefix, i];
    visitor([child, path]);
    if (isSlateElement(child) && Array.isArray(child.children)) {
      walkSlateNodes(child.children, path, visitor, depth + 1);
    }
  }
}

/**
 * Converts a sanitized Paymos wire `PaymosInvoiceState` into a validated
 * `PaymosCheckoutElement` ready for Slate insertion.
 */
export function createPaymosCheckoutFromInvoice(
  rawInvoice: PaymosInvoiceState,
  label?: string,
  extraSecrets?: readonly (string | null | undefined)[],
): PaymosCheckoutElement {
  const invoice = sanitizePaymosInvoiceState(rawInvoice);
  const paymentUrl = invoice.payment_url ?? invoice.hosted_checkout_url;
  if (paymentUrl === undefined) {
    throw new PaymosStateError(
      "Invoice snapshot does not contain a Paymos Hosted Checkout payment_url.",
    );
  }
  if (invoice.amount === undefined || invoice.currency === undefined) {
    throw new PaymosStateError(
      "Invoice snapshot must include a same-domain (amount, currency) pair.",
    );
  }
  const paymentNetwork =
    invoice.payment?.network !== undefined && isPaymosDepositNetwork(invoice.payment.network)
      ? invoice.payment.network
      : invoice.network ?? invoice.order?.network;

  return createPaymosCheckoutElement(
    {
      invoiceId: invoice.invoice_id,
      paymentUrl,
      amount: invoice.amount,
      currency: invoice.currency,
      ...(paymentNetwork !== undefined ? { network: paymentNetwork } : {}),
      status: invoice.status,
      isTest: invoice.is_test,
      ...(label !== undefined ? { label } : {}),
    },
    extraSecrets,
  );
}

/**
 * Converts a sanitized Paymos wire `PaymosInvoiceState` into a validated
 * `PaymosInvoiceStatusElement` ready for Slate insertion.
 */
export function createPaymosInvoiceStatusFromInvoice(
  rawInvoice: PaymosInvoiceState,
): PaymosInvoiceStatusElement {
  const invoice = sanitizePaymosInvoiceState(rawInvoice);
  if (invoice.amount === undefined || invoice.currency === undefined) {
    throw new PaymosStateError(
      "Invoice snapshot must include a same-domain (amount, currency) pair.",
    );
  }
  const paymentNetwork =
    invoice.payment?.network !== undefined && isPaymosDepositNetwork(invoice.payment.network)
      ? invoice.payment.network
      : invoice.network ?? invoice.order?.network;

  return createPaymosInvoiceStatusElement({
    invoiceId: invoice.invoice_id,
    status: invoice.status,
    isFinal: invoice.is_final,
    isTest: invoice.is_test,
    amount: invoice.amount,
    currency: invoice.currency,
    ...(paymentNetwork !== undefined ? { network: paymentNetwork } : {}),
    ...(invoice.updated_at !== undefined ? { updatedAt: invoice.updated_at } : {}),
    ...(invoice.expires_at !== undefined ? { expiresAt: invoice.expires_at } : {}),
    ...(invoice.paid_late_at !== undefined ? { paidLateAt: invoice.paid_late_at } : {}),
  });
}

/**
 * Validates and inserts a `paymos-checkout` void block node into a Slate editor.
 */
export function insertPaymosCheckout(
  editor: SlateEditorLike,
  input: PaymosCheckoutNodeInput,
  options?: InsertPaymosNodeOptions,
): InsertPaymosNodeResult<PaymosCheckoutElement> {
  if (!editor || typeof editor !== "object" || typeof editor.apply !== "function") {
    throw new RangeError("insertPaymosCheckout requires a valid Slate editor instance.");
  }
  const node = createPaymosCheckoutElement(input, options?.extraSecrets);
  const path = resolveBlockInsertPath(editor, options?.at);
  editor.apply({ type: "insert_node", path, node });
  return Object.freeze({ node, path });
}

/**
 * Validates and inserts a `paymos-invoice-status` void block node into a Slate editor.
 */
export function insertPaymosInvoiceStatus(
  editor: SlateEditorLike,
  input: PaymosInvoiceStatusNodeInput,
  options?: InsertPaymosNodeOptions,
): InsertPaymosNodeResult<PaymosInvoiceStatusElement> {
  if (!editor || typeof editor !== "object" || typeof editor.apply !== "function") {
    throw new RangeError("insertPaymosInvoiceStatus requires a valid Slate editor instance.");
  }
  const node = createPaymosInvoiceStatusElement(input);
  const path = resolveBlockInsertPath(editor, options?.at);
  editor.apply({ type: "insert_node", path, node });
  return Object.freeze({ node, path });
}

/**
 * Validates and inserts an inline void `paymos-asset-badge` node into a Slate editor.
 */
export function insertPaymosAssetBadge(
  editor: SlateEditorLike,
  input: PaymosAssetBadgeNodeInput,
  options?: InsertPaymosNodeOptions,
): InsertPaymosNodeResult<PaymosAssetBadgeElement> {
  if (!editor || typeof editor !== "object" || typeof editor.apply !== "function") {
    throw new RangeError("insertPaymosAssetBadge requires a valid Slate editor instance.");
  }
  const badge = createPaymosAssetBadgeElement(input);

  if (options?.at !== undefined) {
    const targetPath = assertValidPath(options.at);
    if (targetPath.length >= 2) {
      editor.apply({ type: "insert_node", path: targetPath, node: badge });
      return Object.freeze({ node: badge, path: targetPath });
    }
    const paragraph: SlateElement = {
      type: "paragraph",
      children: [{ text: "" }, badge, { text: "" }],
    } as SlateElement;
    editor.apply({ type: "insert_node", path: targetPath, node: paragraph });
    return Object.freeze({ node: badge, path: [...targetPath, 1] });
  }

  const focusPath = editor.selection?.focus?.path;
  if (Array.isArray(focusPath) && focusPath.length >= 2) {
    const parentIdx = focusPath[0]!;
    const childIdx = focusPath[1]!;
    const parentBlock = editor.children[parentIdx];
    if (isSlateElement(parentBlock) && !editor.isVoid(parentBlock)) {
      const insertIdx = Math.min(childIdx + 1, parentBlock.children.length);
      const inlinePath: SlatePath = [parentIdx, insertIdx];
      editor.apply({ type: "insert_node", path: inlinePath, node: badge });
      return Object.freeze({ node: badge, path: inlinePath });
    }
  }

  if (editor.children.length > 0) {
    const lastIdx = editor.children.length - 1;
    const lastNode = editor.children[lastIdx];
    if (isSlateElement(lastNode) && !editor.isVoid(lastNode)) {
      const inlinePath: SlatePath = [lastIdx, lastNode.children.length];
      editor.apply({ type: "insert_node", path: inlinePath, node: badge });
      return Object.freeze({ node: badge, path: inlinePath });
    }
  }

  const blockPath: SlatePath = [editor.children.length];
  const paragraph: SlateElement = {
    type: "paragraph",
    children: [{ text: "" }, badge, { text: "" }],
  } as SlateElement;
  editor.apply({ type: "insert_node", path: blockPath, node: paragraph });
  return Object.freeze({ node: badge, path: [...blockPath, 1] });
}

/**
 * Scrubs and inserts a `paymos-problem` RFC 9457 void block callout node into a Slate editor.
 */
export function insertPaymosProblem(
  editor: SlateEditorLike,
  problem: PaymosProblemSource,
  options?: InsertPaymosNodeOptions,
): InsertPaymosNodeResult<PaymosProblemElement> {
  if (!editor || typeof editor !== "object" || typeof editor.apply !== "function") {
    throw new RangeError("insertPaymosProblem requires a valid Slate editor instance.");
  }
  const node = createPaymosProblemElement(problem, options?.extraSecrets);
  const path = resolveBlockInsertPath(editor, options?.at);
  editor.apply({ type: "insert_node", path, node });
  return Object.freeze({ node, path });
}

interface NormalizedStatusUpdate {
  readonly status: PaymosInvoiceStatus;
  readonly isFinal: boolean;
  readonly isTest: boolean;
  readonly amount?: string | undefined;
  readonly currency?: PaymosCurrency | undefined;
  readonly network?: PaymosDepositNetwork | undefined;
  readonly updatedAt?: number | undefined;
  readonly expiresAt?: number | undefined;
  readonly paidLateAt?: number | undefined;
}

function normalizeStatusSnapshotInput(
  expectedInvoiceId: string,
  rawSnapshot: PaymosInvoiceStatusSnapshot,
): NormalizedStatusUpdate {
  if (!isPlainRecord(rawSnapshot) || hasOwnForbiddenProtoKey(rawSnapshot)) {
    throw new PaymosStateError("nextSnapshot must be a plain object.");
  }
  const rec = rawSnapshot as unknown as Record<string, unknown>;

  // Wire PaymosInvoiceState form (`is_test` / `invoice_id` present)
  if ("is_test" in rec || "invoice_id" in rec || "order" in rec || "payment" in rec) {
    const wire = sanitizePaymosInvoiceState({
      ...rec,
      invoice_id: rec.invoice_id ?? expectedInvoiceId,
    });
    if (wire.invoice_id !== expectedInvoiceId) {
      throw new RangeError(
        `Snapshot invoice_id "${wire.invoice_id}" does not match target invoiceId "${expectedInvoiceId}".`,
      );
    }
    const wireNetwork =
      wire.payment?.network !== undefined && isPaymosDepositNetwork(wire.payment.network)
        ? wire.payment.network
        : wire.order?.network;
    return {
      status: wire.status,
      isFinal: wire.is_final,
      isTest: wire.is_test,
      ...(wire.amount !== undefined ? { amount: wire.amount } : {}),
      ...(wire.currency !== undefined ? { currency: wire.currency } : {}),
      ...(wireNetwork !== undefined ? { network: wireNetwork } : {}),
      ...(wire.updated_at !== undefined ? { updatedAt: wire.updated_at } : {}),
      ...(wire.expires_at !== undefined ? { expiresAt: wire.expires_at } : {}),
      ...(wire.paid_late_at !== undefined ? { paidLateAt: wire.paid_late_at } : {}),
    };
  }

  // CamelCase PaymosInvoiceStatusUpdateInput form
  if (!isPaymosInvoiceStatus(rec.status)) {
    throw new PaymosStateError("nextSnapshot.status must be one of the 9 canonical Paymos invoice statuses.");
  }
  const status: PaymosInvoiceStatus = rec.status;
  const expectedFinal = isPaymosTerminalInvoiceStatus(status);
  if (rec.isFinal !== undefined) {
    if (typeof rec.isFinal !== "boolean" || rec.isFinal !== expectedFinal) {
      throw new PaymosStateError(
        `nextSnapshot.isFinal (${String(rec.isFinal)}) contradicts status "${status}".`,
      );
    }
  }
  if (typeof rec.isTest !== "boolean") {
    throw new PaymosStateError("nextSnapshot requires strict boolean isTest.");
  }

  let amount: string | undefined;
  let currency: PaymosCurrency | undefined;
  if (rec.amount !== undefined || rec.currency !== undefined) {
    if (rec.amount === undefined || rec.currency === undefined) {
      throw new PaymosStateError(
        "Atomic same-domain pairing required: amount and currency must be provided together.",
      );
    }
    if (typeof rec.currency !== "string" || !isPaymosCurrency(rec.currency)) {
      throw new PaymosStateError("nextSnapshot.currency must be a canonical Paymos currency.");
    }
    const amtCheck = parseDecimalAmount(rec.amount, rec.currency);
    if (!amtCheck.valid) {
      throw new PaymosStateError(amtCheck.message);
    }
    amount = amtCheck.amount;
    currency = rec.currency;
  }

  let network: PaymosDepositNetwork | undefined;
  if (rec.network !== undefined) {
    if (typeof rec.network !== "string" || !isPaymosDepositNetwork(rec.network)) {
      throw new PaymosStateError("nextSnapshot.network must be a canonical Paymos deposit network.");
    }
    if (currency !== undefined && isPaymosCryptoAsset(currency)) {
      if (!isAssetCompatibleWithNetwork(currency, rec.network, "deposit")) {
        throw new PaymosStateError(
          `Network "${rec.network}" is not supported for ${currency} deposits.`,
        );
      }
    }
    network = rec.network;
  }

  let updatedAt: number | undefined;
  if (rec.updatedAt !== undefined) {
    if (!isValidUnixSeconds(rec.updatedAt)) {
      throw new PaymosStateError("nextSnapshot.updatedAt must be a positive Unix timestamp.");
    }
    updatedAt = rec.updatedAt;
  }

  let expiresAt: number | undefined;
  if (rec.expiresAt !== undefined) {
    if (!isValidUnixSeconds(rec.expiresAt)) {
      throw new PaymosStateError("nextSnapshot.expiresAt must be a positive Unix timestamp.");
    }
    expiresAt = rec.expiresAt;
  }

  let paidLateAt: number | undefined;
  if (rec.paidLateAt !== undefined) {
    if (!isValidUnixSeconds(rec.paidLateAt)) {
      throw new PaymosStateError("nextSnapshot.paidLateAt must be a positive Unix timestamp.");
    }
    if (status !== "expired" && status !== "underpaid") {
      throw new PaymosStateError(
        'paidLateAt is only valid on terminal "expired" or "underpaid" statuses.',
      );
    }
    if (expiresAt !== undefined && rec.paidLateAt < expiresAt) {
      throw new PaymosStateError("paidLateAt must be greater than or equal to expiresAt.");
    }
    paidLateAt = rec.paidLateAt;
  }

  return {
    status,
    isFinal: expectedFinal,
    isTest: rec.isTest,
    ...(amount !== undefined ? { amount } : {}),
    ...(currency !== undefined ? { currency } : {}),
    ...(network !== undefined ? { network } : {}),
    ...(updatedAt !== undefined ? { updatedAt } : {}),
    ...(expiresAt !== undefined ? { expiresAt } : {}),
    ...(paidLateAt !== undefined ? { paidLateAt } : {}),
  };
}

/**
 * Monotonically reconciles all `paymos-invoice-status` (and optionally linked
 * `paymos-checkout`) Slate nodes matching `invoiceId` inside `editor`:
 * - Enforces immutable `isTest` live/sandbox partition (throws `PaymosPartitionConflictError`)
 * - Permits canonical reorg rewinds (`confirming`/`underpaid_waiting -> awaiting_payment`)
 * - Guards stale `updatedAt < existing.updatedAt` on BOTH non-terminal AND same-terminal snapshots
 * - Preserves terminal immutability (`paid`, `paid_over`, `underpaid`, `expired`, `cancelled`)
 * - Enforces write-once `paidLateAt >= expiresAt` preserving `"expired"`/`"underpaid"`
 * - Enforces atomic same-domain `(amount, currency)` updates
 */
export function updatePaymosInvoiceStatus(
  editor: SlateEditorLike,
  invoiceId: string,
  nextSnapshot: PaymosInvoiceStatusSnapshot,
  options?: UpdatePaymosInvoiceStatusOptions,
): UpdatePaymosInvoiceStatusResult {
  if (!editor || typeof editor !== "object" || typeof editor.apply !== "function") {
    throw new RangeError("updatePaymosInvoiceStatus requires a valid Slate editor instance.");
  }
  const validId = assertValidInvoiceId(invoiceId);
  const incoming = normalizeStatusSnapshotInput(validId, nextSnapshot);
  const syncCheckoutNodes = options?.syncCheckoutNodes !== false;

  const statusTargets: SlateNodeEntry<PaymosInvoiceStatusElement>[] = [];
  const checkoutTargets: SlateNodeEntry<PaymosCheckoutElement>[] = [];

  walkSlateNodes(editor.children, [], ([node, path]) => {
    if (isPaymosInvoiceStatusElement(node) && node.invoiceId === validId) {
      statusTargets.push([node, path]);
    } else if (syncCheckoutNodes && isPaymosCheckoutElement(node) && node.invoiceId === validId) {
      checkoutTargets.push([node, path]);
    }
  });

  const results: PaymosNodeReconcileEntry[] = [];
  let updatedCount = 0;
  let checkoutUpdatedCount = 0;
  let authoritativeStatusStale = false;

  for (const [existing, path] of statusTargets) {
    if (existing.isTest !== incoming.isTest) {
      throw new PaymosPartitionConflictError(validId, existing.isTest, incoming.isTest);
    }

    const existingFinal = isPaymosTerminalInvoiceStatus(existing.status);
    if (existing.isFinal !== existingFinal) {
      throw new PaymosStateError(
        `Existing paymos-invoice-status isFinal (${String(existing.isFinal)}) contradicts status "${existing.status}".`,
      );
    }

    if (!canTransitionInvoiceStatus(existing.status, incoming.status)) {
      results.push(
        Object.freeze({
          path,
          nodeType: "paymos-invoice-status",
          applied: false,
          reorgRewound: false,
          reason: "monotonic_status_preserved",
          node: existing,
        }),
      );
      continue;
    }

    // Stale updatedAt < existing.updatedAt guard on BOTH non-terminal AND same-terminal snapshots!
    const isNonTerminalPair = !existingFinal && !incoming.isFinal;
    const isSameTerminalPair = existingFinal && incoming.isFinal && existing.status === incoming.status;
    if (
      (isNonTerminalPair || isSameTerminalPair) &&
      existing.updatedAt !== undefined &&
      incoming.updatedAt !== undefined &&
      incoming.updatedAt < existing.updatedAt
    ) {
      authoritativeStatusStale = true;
      results.push(
        Object.freeze({
          path,
          nodeType: "paymos-invoice-status",
          applied: false,
          reorgRewound: false,
          reason: "stale_event_ignored",
          node: existing,
        }),
      );
      continue;
    }

    const reorgRewound = isReorgRewindTransition(existing.status, incoming.status);
    const resolvedExpiresAt = incoming.expiresAt ?? existing.expiresAt;
    const mergedPaidLateAt =
      existing.paidLateAt !== undefined ? existing.paidLateAt : incoming.paidLateAt;
    if (
      mergedPaidLateAt !== undefined &&
      resolvedExpiresAt !== undefined &&
      mergedPaidLateAt < resolvedExpiresAt
    ) {
      throw new PaymosStateError("paidLateAt must be greater than or equal to expiresAt.");
    }

    const mergedAmount = incoming.amount ?? existing.amount;
    const mergedCurrency = incoming.currency ?? existing.currency;
    const mergedNetwork = incoming.network ?? existing.network;
    if (
      mergedNetwork !== undefined &&
      isPaymosCryptoAsset(mergedCurrency) &&
      !isAssetCompatibleWithNetwork(mergedCurrency, mergedNetwork, "deposit")
    ) {
      throw new PaymosStateError(
        `Network "${mergedNetwork}" is not supported for ${mergedCurrency} deposits.`,
      );
    }

    const mergedUpdatedAt =
      existing.updatedAt !== undefined && incoming.updatedAt !== undefined
        ? Math.max(existing.updatedAt, incoming.updatedAt)
        : incoming.updatedAt ?? existing.updatedAt;

    const nextNode: PaymosInvoiceStatusElement = {
      type: "paymos-invoice-status",
      invoiceId: existing.invoiceId,
      status: incoming.status,
      isFinal: incoming.isFinal,
      isTest: existing.isTest,
      amount: mergedAmount,
      currency: mergedCurrency,
      ...(mergedNetwork !== undefined ? { network: mergedNetwork } : {}),
      ...(mergedUpdatedAt !== undefined ? { updatedAt: mergedUpdatedAt } : {}),
      ...(resolvedExpiresAt !== undefined ? { expiresAt: resolvedExpiresAt } : {}),
      ...(mergedPaidLateAt !== undefined ? { paidLateAt: mergedPaidLateAt } : {}),
      children: [{ text: "" }],
    };

    const properties: Record<string, unknown> = {};
    const newProperties: Record<string, unknown> = {};
    let changed = false;
    const keys = [
      "status",
      "isFinal",
      "amount",
      "currency",
      "network",
      "updatedAt",
      "expiresAt",
      "paidLateAt",
    ] as const;
    for (const k of keys) {
      if (existing[k] !== nextNode[k]) {
        properties[k] = existing[k];
        newProperties[k] = nextNode[k];
        changed = true;
      }
    }

    if (!changed) {
      results.push(
        Object.freeze({
          path,
          nodeType: "paymos-invoice-status",
          applied: false,
          reorgRewound: false,
          reason: "unchanged",
          node: existing,
        }),
      );
      continue;
    }

    const paidLateRecorded = existing.paidLateAt === undefined && mergedPaidLateAt !== undefined;
    editor.apply({ type: "set_node", path, properties, newProperties });
    updatedCount += 1;

    const reason: PaymosReconcileReason = paidLateRecorded
      ? "paid_late_recorded"
      : reorgRewound
        ? "reorg_rewound"
        : "updated";

    results.push(
      Object.freeze({
        path,
        nodeType: "paymos-invoice-status",
        applied: true,
        reorgRewound,
        reason,
        node: nextNode,
      }),
    );
  }

  // Optionally keep linked `paymos-checkout` cards synchronized with monotonic status
  for (const [existing, path] of checkoutTargets) {
    if (existing.isTest !== incoming.isTest) {
      throw new PaymosPartitionConflictError(validId, existing.isTest, incoming.isTest);
    }
    if (statusTargets.length > 0 && updatedCount === 0 && authoritativeStatusStale) {
      results.push(
        Object.freeze({
          path,
          nodeType: "paymos-checkout",
          applied: false,
          reorgRewound: false,
          reason: "stale_event_ignored",
          node: existing,
        }),
      );
      continue;
    }
    if (!canTransitionInvoiceStatus(existing.status, incoming.status)) {
      results.push(
        Object.freeze({
          path,
          nodeType: "paymos-checkout",
          applied: false,
          reorgRewound: false,
          reason: "monotonic_status_preserved",
          node: existing,
        }),
      );
      continue;
    }

    const reorgRewound = isReorgRewindTransition(existing.status, incoming.status);
    const mergedAmount = incoming.amount ?? existing.amount;
    const mergedCurrency = incoming.currency ?? existing.currency;
    const mergedNetwork = incoming.network ?? existing.network;
    if (
      mergedNetwork !== undefined &&
      isPaymosCryptoAsset(mergedCurrency) &&
      !isAssetCompatibleWithNetwork(mergedCurrency, mergedNetwork, "deposit")
    ) {
      throw new PaymosStateError(
        `Network "${mergedNetwork}" is not supported for ${mergedCurrency} deposits.`,
      );
    }

    const nextNode: PaymosCheckoutElement = {
      type: "paymos-checkout",
      invoiceId: existing.invoiceId,
      paymentUrl: existing.paymentUrl,
      amount: mergedAmount,
      currency: mergedCurrency,
      ...(mergedNetwork !== undefined ? { network: mergedNetwork } : {}),
      status: incoming.status,
      isTest: existing.isTest,
      ...(existing.label !== undefined ? { label: existing.label } : {}),
      children: [{ text: "" }],
    };

    const properties: Record<string, unknown> = {};
    const newProperties: Record<string, unknown> = {};
    let changed = false;
    for (const k of ["status", "amount", "currency", "network"] as const) {
      if (existing[k] !== nextNode[k]) {
        properties[k] = existing[k];
        newProperties[k] = nextNode[k];
        changed = true;
      }
    }

    if (!changed) {
      results.push(
        Object.freeze({
          path,
          nodeType: "paymos-checkout",
          applied: false,
          reorgRewound: false,
          reason: "unchanged",
          node: existing,
        }),
      );
      continue;
    }

    editor.apply({ type: "set_node", path, properties, newProperties });
    checkoutUpdatedCount += 1;
    results.push(
      Object.freeze({
        path,
        nodeType: "paymos-checkout",
        applied: true,
        reorgRewound,
        reason: reorgRewound ? "reorg_rewound" : "updated",
        node: nextNode,
      }),
    );
  }

  return Object.freeze({
    invoiceId: validId,
    updatedCount,
    checkoutUpdatedCount,
    results: Object.freeze(results),
  });
}

/**
 * Deep-cloning, prototype-pollution-safe deserializer for untrusted saved Slate
 * JSON documents (accepts either a raw JSON string/`Uint8Array` or a node array).
 *
 * Enforces strict Checkout URL allowlisting, Paymos element invariants, void
 * single-empty-child normalization, parent-type-safe hoisting for invalid inline
 * nodes under `invalidNodePolicy: "problem"`, bounded nesting depth, and
 * recursive credential scrubbing across values and property keys.
 */
export function sanitizeSlatePaymosValue(
  nodesOrJson: unknown,
  options?: SanitizeSlatePaymosValueOptions,
): SlateDescendant[] {
  return sanitizeSlatePaymosNodesInternal(nodesOrJson, options);
}
