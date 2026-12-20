/**
 * Zero-dependency structural Slate types and canonical Paymos Slate element
 * definitions for `slate-paymos`.
 *
 * Designed for drop-in compatibility with real `slate` (`Editor`, `Element`,
 * `Text`, `Node`, `Path`, `Transforms`, `NodeEntry`) under
 * `tsc --strict --exactOptionalPropertyTypes --skipLibCheck false` WITHOUT
 * importing `slate` into runtime code or emitted `.d.ts` files.
 *
 * 100% browser-safe and Node.js-safe (zero Node built-ins, zero host globals).
 */

import type {
  PaymosAssetClass,
  PaymosCurrency,
  PaymosDepositNetwork,
  PaymosInvoiceStatus,
} from "./catalog.js";

/** Zero-dep structural equivalent of Slate's `Path`. */
export type SlatePath = number[];

/** Zero-dep structural equivalent of Slate's `Point`. */
export interface SlatePoint {
  path: SlatePath;
  offset: number;
}

/** Zero-dep structural equivalent of Slate's `Range`. */
export interface SlateRange {
  anchor: SlatePoint;
  focus: SlatePoint;
}

/** Zero-dep structural equivalent of Slate's `Selection`. */
export type SlateSelection = SlateRange | null;

/** Zero-dep structural equivalent of Slate's `BaseText`. */
export interface SlateText {
  text: string;
}

/** Void Slate element leaf child (`[{ text: "" }]`). */
export interface SlateEmptyText {
  text: "";
}

/** Zero-dep structural equivalent of Slate's `BaseElement`. */
export interface SlateElement {
  children: SlateDescendant[];
}

/** Zero-dep structural equivalent of Slate's `Descendant`. */
export type SlateDescendant = SlateElement | SlateText;

/** Zero-dep structural equivalent of Slate's `Node`. */
export type SlateNode = SlateEditorLike | SlateElement | SlateText;

/** Zero-dep structural equivalent of Slate's `NodeEntry<T>`. */
export type SlateNodeEntry<T extends SlateNode = SlateNode> = [T, SlatePath];

export interface SlateInsertNodeOperation {
  type: "insert_node";
  path: SlatePath;
  node: SlateNode;
}

export interface SlateRemoveNodeOperation {
  type: "remove_node";
  path: SlatePath;
  node: SlateNode;
}

export interface SlateSetNodeOperation {
  type: "set_node";
  path: SlatePath;
  properties: Record<string, unknown>;
  newProperties: Record<string, unknown>;
}

export interface SlateInsertTextOperation {
  type: "insert_text";
  path: SlatePath;
  offset: number;
  text: string;
}

export interface SlateRemoveTextOperation {
  type: "remove_text";
  path: SlatePath;
  offset: number;
  text: string;
}

export interface SlateOtherOperation {
  type: "merge_node" | "split_node" | "move_node" | "set_selection";
  [key: string]: unknown;
}

/** Zero-dep structural equivalent of Slate's `Operation` union. */
export type SlateOperation =
  | SlateInsertNodeOperation
  | SlateRemoveNodeOperation
  | SlateSetNodeOperation
  | SlateInsertTextOperation
  | SlateRemoveTextOperation
  | SlateOtherOperation;

export interface SlateNormalizeNodeOptions {
  operation?: SlateOperation | undefined;
}

/** Structural subset of `DataTransfer` used by Slate's `insertData` (e.g. `slate-react`). */
export interface SlateDataTransferLike {
  getData(format: string): string;
  readonly types?: readonly string[] | undefined;
}

/**
 * Zero-dep structural equivalent of Slate's `BaseEditor`.
 * Method syntax ensures bivariant compatibility with both default `createEditor()`
 * and user-augmented `CustomTypes` editors under strict TypeScript settings.
 */
export interface SlateEditorLike {
  children: SlateDescendant[];
  selection?: SlateSelection | undefined;
  operations?: unknown[] | undefined;
  isVoid(element: SlateElement): boolean;
  isInline(element: SlateElement): boolean;
  markableVoid?(element: SlateElement): boolean;
  normalizeNode(entry: SlateNodeEntry, options?: SlateNormalizeNodeOptions): void;
  apply(operation: SlateOperation): void;
  insertText?(text: string): void;
  insertNode?(node: SlateNode): void;
  insertFragment?(fragment: SlateNode[]): void;
  insertData?(data: SlateDataTransferLike): void;
  onChange?(options?: unknown): void;
}

/** All 4 canonical Paymos Slate element discriminators. */
export const PAYMOS_SLATE_ELEMENT_TYPES = Object.freeze([
  "paymos-checkout",
  "paymos-invoice-status",
  "paymos-asset-badge",
  "paymos-problem",
] as const);

export type PaymosSlateElementType = (typeof PAYMOS_SLATE_ELEMENT_TYPES)[number];

/**
 * Void block Slate element embedding a Paymos Hosted Checkout payment card.
 * `paymentUrl` is strictly bound to `invoiceId` on `checkout.paymos.io/invoice/{id}`
 * or `pay.paymos.io/i/{id}`.
 */
export interface PaymosCheckoutElement {
  type: "paymos-checkout";
  invoiceId: string;
  paymentUrl: string;
  amount: string;
  currency: PaymosCurrency;
  network?: PaymosDepositNetwork | undefined;
  status: PaymosInvoiceStatus;
  isTest: boolean;
  label?: string | undefined;
  children: [SlateEmptyText];
}

/**
 * Void block Slate element tracking live Paymos invoice lifecycle status with
 * monotonic reconciliation, reorg rewind support, and write-once `paidLateAt`.
 */
export interface PaymosInvoiceStatusElement {
  type: "paymos-invoice-status";
  invoiceId: string;
  status: PaymosInvoiceStatus;
  isFinal: boolean;
  isTest: boolean;
  amount: string;
  currency: PaymosCurrency;
  network?: PaymosDepositNetwork | undefined;
  updatedAt?: number | undefined;
  expiresAt?: number | undefined;
  paidLateAt?: number | undefined;
  children: [SlateEmptyText];
}

/**
 * Void inline Slate element displaying a Paymos asset/currency badge, strictly
 * separating 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`), gold-backed `XAUT`,
 * and 45 ISO 4217 fiat currencies, plus deposit vs withdrawal network eligibility.
 */
export interface PaymosAssetBadgeElement {
  type: "paymos-asset-badge";
  currency: PaymosCurrency;
  network?: PaymosDepositNetwork | undefined;
  assetClass: PaymosAssetClass;
  purpose?: "deposit" | "withdrawal" | undefined;
  children: [SlateEmptyText];
}

/**
 * Void block Slate element displaying a scrubbed RFC 9457 Problem Details callout.
 */
export interface PaymosProblemElement {
  type: "paymos-problem";
  status: number;
  code: string;
  title: string;
  detail?: string | undefined;
  fieldErrors?: Record<string, string> | undefined;
  children: [SlateEmptyText];
}

/** Discriminated union of all 4 Paymos custom Slate elements. */
export type PaymosSlateElement =
  | PaymosCheckoutElement
  | PaymosInvoiceStatusElement
  | PaymosAssetBadgeElement
  | PaymosProblemElement;

const PAYMOS_ELEMENT_TYPE_SET: ReadonlySet<string> = new Set(PAYMOS_SLATE_ELEMENT_TYPES);

export function isSlateText(node: unknown): node is SlateText {
  return (
    node !== null &&
    typeof node === "object" &&
    !Array.isArray(node) &&
    typeof (node as Record<string, unknown>).text === "string" &&
    !("children" in node)
  );
}

export function isSlateElement(node: unknown): node is SlateElement {
  return (
    node !== null &&
    typeof node === "object" &&
    !Array.isArray(node) &&
    Array.isArray((node as Record<string, unknown>).children)
  );
}

export function isPaymosSlateElementType(value: unknown): value is PaymosSlateElementType {
  return typeof value === "string" && PAYMOS_ELEMENT_TYPE_SET.has(value);
}

export function isPaymosCheckoutElement(node: unknown): node is PaymosCheckoutElement {
  return isSlateElement(node) && (node as unknown as Record<string, unknown>).type === "paymos-checkout";
}

export function isPaymosInvoiceStatusElement(node: unknown): node is PaymosInvoiceStatusElement {
  return (
    isSlateElement(node) && (node as unknown as Record<string, unknown>).type === "paymos-invoice-status"
  );
}

export function isPaymosAssetBadgeElement(node: unknown): node is PaymosAssetBadgeElement {
  return (
    isSlateElement(node) && (node as unknown as Record<string, unknown>).type === "paymos-asset-badge"
  );
}

export function isPaymosProblemElement(node: unknown): node is PaymosProblemElement {
  return isSlateElement(node) && (node as unknown as Record<string, unknown>).type === "paymos-problem";
}

export function isPaymosElement(node: unknown): node is PaymosSlateElement {
  return (
    isSlateElement(node) && isPaymosSlateElementType((node as unknown as Record<string, unknown>).type)
  );
}
