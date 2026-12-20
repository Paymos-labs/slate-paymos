/**
 * Strict XSS-safe HTML and Markdown serializers for Slate documents containing
 * Paymos custom elements (`paymos-checkout`, `paymos-invoice-status`,
 * `paymos-asset-badge`, `paymos-problem`).
 *
 * Security invariants:
 * - Escapes `&`, `<`, `>`, `"`, `'` on ALL text content and HTML attributes.
 * - Re-validates every `paymos-checkout` URL against the strict Paymos Hosted
 *   Checkout allowlist (`https://checkout.paymos.io/invoice/{id}` &
 *   `https://pay.paymos.io/i/{id}`) bound to `invoiceId` fail-closed.
 * - Emits `rel="noopener noreferrer"` on every checkout link.
 * - Applies `PaymosRedactor` across all text leaves and labels so secrets never
 *   leak into serialized HTML or Markdown.
 *
 * 100% browser-safe and Node.js-safe (zero Node built-ins, zero host globals).
 */

import { validateCheckoutUrl } from "./checkoutUrl.js";
import { MAX_JSON_DEPTH } from "./problemDetails.js";
import {
  validatePaymosAssetBadgeElement,
  validatePaymosCheckoutElement,
  validatePaymosInvoiceStatusElement,
  validatePaymosProblemElement,
} from "./plugin.js";
import { isWellFormedUtf8String, redactSecrets, sanitizeForDisplay } from "./redactor.js";
import {
  isPaymosAssetBadgeElement,
  isPaymosCheckoutElement,
  isPaymosInvoiceStatusElement,
  isPaymosProblemElement,
  isSlateElement,
  isSlateText,
  type SlateDescendant,
} from "./slateTypes.js";

export interface SerializePaymosNodesOptions {
  /** Optional explicit secrets to redact in addition to built-in Paymos patterns. */
  readonly extraSecrets?: readonly (string | null | undefined)[] | undefined;
  /** Whether to scrub credentials out of ordinary text nodes. Default: `true`. */
  readonly scrubSecrets?: boolean | undefined;
}

const HTML_ESCAPE_MAP: Readonly<Record<string, string>> = Object.freeze({
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
});

/** Strictly escapes HTML text and attribute metacharacters (`&`, `<`, `>`, `"`, `'`). */
export function escapeHtml(input: string): string {
  return input.replace(/[&<>"']/g, (ch) => HTML_ESCAPE_MAP[ch] ?? ch);
}

function escapeMarkdownText(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/[\\[\]()~`*_!#|]/g, (ch) => `\\${ch}`);
}

function maxBacktickRun(input: string): number {
  let maxRun = 0;
  let current = 0;
  for (let i = 0; i < input.length; i += 1) {
    if (input.charCodeAt(i) === 0x60) {
      current += 1;
      if (current > maxRun) maxRun = current;
    } else {
      current = 0;
    }
  }
  return maxRun;
}

/**
 * Formats an inline CommonMark code span using dynamic backtick fencing so
 * embedded backticks can never break out of the span into surrounding Markdown/HTML.
 */
function formatMarkdownCodeSpan(content: string): string {
  const singleLine = content.replace(/\r\n|\r|\n/g, " ");
  if (singleLine.length === 0) return "";
  const fence = "`".repeat(maxBacktickRun(singleLine) + 1);
  const needsSpacePadding =
    singleLine.startsWith("`") ||
    singleLine.endsWith("`") ||
    (singleLine.startsWith(" ") && singleLine.endsWith(" ") && singleLine.trim().length > 0);
  return needsSpacePadding ? `${fence} ${singleLine} ${fence}` : `${fence}${singleLine}${fence}`;
}

function collapseNewlinesToSpaces(input: string): string {
  return input.replace(/\r\n|\r|\n/g, " ");
}

function prefixMarkdownLines(input: string, prefix: string): string {
  return input
    .replace(/\r\n|\r/g, "\n")
    .split("\n")
    .map((line) => `${prefix}${line}`)
    .join("\n");
}

function indentContinuationLines(input: string, indent: string): string {
  return input.replace(/\r\n|\r|\n/g, `\n${indent}`);
}

function extractRawCodeBlockText(
  node: unknown,
  scrubSecrets: boolean,
  extraSecrets: readonly (string | null | undefined)[] | undefined,
  depth: number,
): string {
  if (depth > MAX_JSON_DEPTH || !node || typeof node !== "object") {
    return "";
  }
  if (isSlateText(node)) {
    const rawText = typeof node.text === "string" ? node.text : "";
    return cleanText(rawText, scrubSecrets, extraSecrets);
  }
  if (isSlateElement(node)) {
    return node.children
      .map((child) => extractRawCodeBlockText(child, scrubSecrets, extraSecrets, depth + 1))
      .join("");
  }
  return "";
}

function cleanText(
  raw: string,
  scrubSecrets: boolean,
  extraSecrets?: readonly (string | null | undefined)[],
): string {
  const safe = isWellFormedUtf8String(raw) ? raw : sanitizeForDisplay(raw, extraSecrets);
  return scrubSecrets ? redactSecrets(safe, extraSecrets) : safe;
}

function serializeTextLeafToHtml(
  node: Record<string, unknown>,
  scrubSecrets: boolean,
  extraSecrets?: readonly (string | null | undefined)[],
): string {
  const rawText = typeof node.text === "string" ? node.text : "";
  let html = escapeHtml(cleanText(rawText, scrubSecrets, extraSecrets));
  if (node.code === true) html = `<code>${html}</code>`;
  if (node.bold === true) html = `<strong>${html}</strong>`;
  if (node.italic === true) html = `<em>${html}</em>`;
  if (node.underline === true) html = `<u>${html}</u>`;
  if (node.strikethrough === true) html = `<s>${html}</s>`;
  return html;
}

function serializeNodeToHtml(
  node: unknown,
  scrubSecrets: boolean,
  extraSecrets: readonly (string | null | undefined)[] | undefined,
  depth: number,
): string {
  if (depth > MAX_JSON_DEPTH || !node || typeof node !== "object") {
    return "";
  }

  if (isSlateText(node)) {
    return serializeTextLeafToHtml(
      node as unknown as Record<string, unknown>,
      scrubSecrets,
      extraSecrets,
    );
  }

  if (isPaymosCheckoutElement(node)) {
    const validated = validatePaymosCheckoutElement(node, extraSecrets);
    if (!validated.ok) {
      return "";
    }
    const checkout = validated.node;
    const urlCheck = validateCheckoutUrl(checkout.paymentUrl, checkout.invoiceId);
    if (!urlCheck.valid) {
      return "";
    }
    const labelText = checkout.label ?? `Pay ${checkout.amount} ${checkout.currency}`;
    const networkAttr =
      checkout.network !== undefined
        ? ` data-paymos-network="${escapeHtml(checkout.network)}"`
        : "";
    const networkText = checkout.network !== undefined ? ` (${escapeHtml(checkout.network)})` : "";
    const envAttr = checkout.isTest ? "test" : "live";
    return (
      `<div data-paymos-node="checkout" data-paymos-invoice-id="${escapeHtml(checkout.invoiceId)}"` +
      ` data-paymos-status="${escapeHtml(checkout.status)}" data-paymos-environment="${envAttr}"${networkAttr}>` +
      `<a href="${escapeHtml(urlCheck.url)}" target="_blank" rel="noopener noreferrer">` +
      `${escapeHtml(labelText)} — ${escapeHtml(checkout.amount)} ${escapeHtml(checkout.currency)}${networkText}` +
      `</a>` +
      `</div>`
    );
  }

  if (isPaymosInvoiceStatusElement(node)) {
    const validated = validatePaymosInvoiceStatusElement(node);
    if (!validated.ok) {
      return "";
    }
    const st = validated.node;
    const envAttr = st.isTest ? "test" : "live";
    const networkAttr =
      st.network !== undefined ? ` data-paymos-network="${escapeHtml(st.network)}"` : "";
    const lateAttr =
      st.paidLateAt !== undefined
        ? ` data-paymos-paid-late-at="${escapeHtml(String(st.paidLateAt))}"`
        : "";
    const lateNote =
      st.paidLateAt !== undefined
        ? ` <span data-paymos-late-payment="true">(late payment recorded)</span>`
        : "";
    return (
      `<div data-paymos-node="invoice-status" data-paymos-invoice-id="${escapeHtml(st.invoiceId)}"` +
      ` data-paymos-status="${escapeHtml(st.status)}" data-paymos-final="${st.isFinal ? "true" : "false"}"` +
      ` data-paymos-environment="${envAttr}"${networkAttr}${lateAttr}>` +
      `<span>${escapeHtml(st.invoiceId)}</span>: ` +
      `<strong>${escapeHtml(st.status)}</strong> — ` +
      `<span>${escapeHtml(st.amount)} ${escapeHtml(st.currency)}</span>` +
      `${st.network !== undefined ? ` <span>(${escapeHtml(st.network)})</span>` : ""}` +
      `${lateNote}` +
      `</div>`
    );
  }

  if (isPaymosAssetBadgeElement(node)) {
    const validated = validatePaymosAssetBadgeElement(node);
    if (!validated.ok) {
      return "";
    }
    const badge = validated.node;
    const networkAttr =
      badge.network !== undefined ? ` data-paymos-network="${escapeHtml(badge.network)}"` : "";
    const purposeAttr =
      badge.purpose !== undefined ? ` data-paymos-purpose="${escapeHtml(badge.purpose)}"` : "";
    const classLabel = badge.assetClass === "gold_backed" ? " (gold-backed)" : "";
    const netLabel = badge.network !== undefined ? ` · ${escapeHtml(badge.network)}` : "";
    return (
      `<span data-paymos-node="asset-badge" data-paymos-currency="${escapeHtml(badge.currency)}"` +
      ` data-paymos-asset-class="${escapeHtml(badge.assetClass)}"${networkAttr}${purposeAttr}>` +
      `${escapeHtml(badge.currency)}${netLabel}${classLabel}` +
      `</span>`
    );
  }

  if (isPaymosProblemElement(node)) {
    const validated = validatePaymosProblemElement(node, extraSecrets);
    if (!validated.ok) {
      return "";
    }
    const prob = validated.node;
    const detailHtml =
      prob.detail !== undefined ? `<p>${escapeHtml(prob.detail)}</p>` : "";
    let fieldsHtml = "";
    if (prob.fieldErrors !== undefined) {
      const items = Object.entries(prob.fieldErrors)
        .map(
          ([field, msg]) =>
            `<li><code>${escapeHtml(field)}</code>: ${escapeHtml(msg)}</li>`,
        )
        .join("");
      if (items.length > 0) {
        fieldsHtml = `<ul>${items}</ul>`;
      }
    }
    return (
      `<div role="alert" data-paymos-node="problem" data-paymos-status="${escapeHtml(String(prob.status))}"` +
      ` data-paymos-code="${escapeHtml(prob.code)}">` +
      `<strong>${escapeHtml(prob.title)}</strong>` +
      `${detailHtml}${fieldsHtml}` +
      `</div>`
    );
  }

  if (isSlateElement(node)) {
    const inner = node.children
      .map((child) => serializeNodeToHtml(child, scrubSecrets, extraSecrets, depth + 1))
      .join("");
    const rec = node as unknown as Record<string, unknown>;
    const type = typeof rec.type === "string" ? rec.type : "paragraph";

    switch (type) {
      case "heading-one":
      case "h1":
        return `<h1>${inner}</h1>`;
      case "heading-two":
      case "h2":
        return `<h2>${inner}</h2>`;
      case "heading-three":
      case "h3":
        return `<h3>${inner}</h3>`;
      case "heading-four":
      case "h4":
        return `<h4>${inner}</h4>`;
      case "heading-five":
      case "h5":
        return `<h5>${inner}</h5>`;
      case "heading-six":
      case "h6":
        return `<h6>${inner}</h6>`;
      case "blockquote":
      case "block-quote":
        return `<blockquote>${inner}</blockquote>`;
      case "code-block":
      case "code":
        return `<pre><code>${inner}</code></pre>`;
      case "bulleted-list":
      case "ul":
        return `<ul>${inner}</ul>`;
      case "numbered-list":
      case "ol":
        return `<ol>${inner}</ol>`;
      case "list-item":
      case "li":
        return `<li>${inner}</li>`;
      default:
        return `<p>${inner}</p>`;
    }
  }

  return "";
}

/**
 * Serializes Slate nodes containing Paymos elements to strictly XSS-escaped,
 * secret-redacted HTML with fail-closed Hosted Checkout URL allowlisting and
 * `rel="noopener noreferrer"`.
 */
export function serializePaymosNodesToHtml(
  nodes: readonly SlateDescendant[],
  options?: SerializePaymosNodesOptions,
): string {
  if (!Array.isArray(nodes)) {
    throw new RangeError("serializePaymosNodesToHtml requires an array of Slate nodes.");
  }
  const scrubSecrets = options?.scrubSecrets !== false;
  const extraSecrets = options?.extraSecrets;

  const parts: string[] = [];
  for (const node of nodes) {
    const html = serializeNodeToHtml(node, scrubSecrets, extraSecrets, 0);
    if (html.length > 0) parts.push(html);
  }
  return parts.join("\n");
}

function serializeTextLeafToMarkdown(
  node: Record<string, unknown>,
  scrubSecrets: boolean,
  extraSecrets?: readonly (string | null | undefined)[],
): string {
  const rawText = typeof node.text === "string" ? node.text : "";
  const scrubbed = cleanText(rawText, scrubSecrets, extraSecrets);
  if (scrubbed.length === 0) return "";
  if (node.code === true) {
    return formatMarkdownCodeSpan(scrubbed);
  }
  let md = escapeMarkdownText(scrubbed);
  if (node.bold === true) md = `**${md}**`;
  if (node.italic === true) md = `*${md}*`;
  if (node.strikethrough === true) md = `~~${md}~~`;
  return md;
}

function serializeNodeToMarkdown(
  node: unknown,
  scrubSecrets: boolean,
  extraSecrets: readonly (string | null | undefined)[] | undefined,
  depth: number,
): string {
  if (depth > MAX_JSON_DEPTH || !node || typeof node !== "object") {
    return "";
  }

  if (isSlateText(node)) {
    return serializeTextLeafToMarkdown(
      node as unknown as Record<string, unknown>,
      scrubSecrets,
      extraSecrets,
    );
  }

  if (isPaymosCheckoutElement(node)) {
    const validated = validatePaymosCheckoutElement(node, extraSecrets);
    if (!validated.ok) return "";
    const checkout = validated.node;
    const urlCheck = validateCheckoutUrl(checkout.paymentUrl, checkout.invoiceId);
    if (!urlCheck.valid) return "";
    const label = escapeMarkdownText(
      collapseNewlinesToSpaces(checkout.label ?? `Pay ${checkout.amount} ${checkout.currency}`),
    );
    const netSuffix = checkout.network !== undefined ? ` on ${checkout.network}` : "";
    const envBadge = checkout.isTest ? " [sandbox]" : "";
    return `[${label} (${checkout.amount} ${checkout.currency}${netSuffix})](${urlCheck.url}) — status: ${formatMarkdownCodeSpan(checkout.status)}${envBadge}`;
  }

  if (isPaymosInvoiceStatusElement(node)) {
    const validated = validatePaymosInvoiceStatusElement(node);
    if (!validated.ok) return "";
    const st = validated.node;
    const netSuffix = st.network !== undefined ? ` (${st.network})` : "";
    const envBadge = st.isTest ? " [sandbox]" : "";
    const lateNote = st.paidLateAt !== undefined ? ` — late payment at ${st.paidLateAt}` : "";
    return `**Invoice ${formatMarkdownCodeSpan(st.invoiceId)}**: ${formatMarkdownCodeSpan(st.status)} (${st.amount} ${st.currency}${netSuffix})${envBadge}${lateNote}`;
  }

  if (isPaymosAssetBadgeElement(node)) {
    const validated = validatePaymosAssetBadgeElement(node);
    if (!validated.ok) return "";
    const badge = validated.node;
    const parts: string[] = [badge.currency];
    if (badge.network !== undefined) parts.push(badge.network);
    if (badge.assetClass === "gold_backed") parts.push("gold-backed");
    return formatMarkdownCodeSpan(parts.join(" · "));
  }

  if (isPaymosProblemElement(node)) {
    const validated = validatePaymosProblemElement(node, extraSecrets);
    if (!validated.ok) return "";
    const prob = validated.node;
    const safeTitle = escapeMarkdownText(collapseNewlinesToSpaces(prob.title));
    const lines = [
      `> **[${prob.status} ${formatMarkdownCodeSpan(prob.code)}] ${safeTitle}**`,
    ];
    if (prob.detail !== undefined) {
      lines.push(prefixMarkdownLines(escapeMarkdownText(prob.detail), "> "));
    }
    if (prob.fieldErrors !== undefined) {
      for (const [field, msg] of Object.entries(prob.fieldErrors)) {
        const safeMsg = escapeMarkdownText(collapseNewlinesToSpaces(msg));
        lines.push(`> - ${formatMarkdownCodeSpan(field)}: ${safeMsg}`);
      }
    }
    return lines.join("\n");
  }

  if (isSlateElement(node)) {
    const rec = node as unknown as Record<string, unknown>;
    const type = typeof rec.type === "string" ? rec.type : "paragraph";

    if (type === "code-block" || type === "code") {
      const codeBody = extractRawCodeBlockText(node, scrubSecrets, extraSecrets, depth).replace(
        /\r\n|\r/g,
        "\n",
      );
      const fence = "`".repeat(Math.max(3, maxBacktickRun(codeBody) + 1));
      return `${fence}\n${codeBody}\n${fence}`;
    }

    if (type === "bulleted-list" || type === "ul") {
      return node.children
        .map((child) => {
          const item = serializeNodeToMarkdown(child, scrubSecrets, extraSecrets, depth + 1);
          return item.length > 0 ? `- ${indentContinuationLines(item, "  ")}` : "";
        })
        .filter((line) => line.length > 0)
        .join("\n");
    }
    if (type === "numbered-list" || type === "ol") {
      let idx = 0;
      return node.children
        .map((child) => {
          const item = serializeNodeToMarkdown(child, scrubSecrets, extraSecrets, depth + 1);
          if (item.length === 0) return "";
          idx += 1;
          return `${idx}. ${indentContinuationLines(item, "   ")}`;
        })
        .filter((line) => line.length > 0)
        .join("\n");
    }

    const inner = node.children
      .map((child) => serializeNodeToMarkdown(child, scrubSecrets, extraSecrets, depth + 1))
      .join("");

    switch (type) {
      case "heading-one":
      case "h1":
        return `# ${collapseNewlinesToSpaces(inner)}`;
      case "heading-two":
      case "h2":
        return `## ${collapseNewlinesToSpaces(inner)}`;
      case "heading-three":
      case "h3":
        return `### ${collapseNewlinesToSpaces(inner)}`;
      case "heading-four":
      case "h4":
        return `#### ${collapseNewlinesToSpaces(inner)}`;
      case "heading-five":
      case "h5":
        return `##### ${collapseNewlinesToSpaces(inner)}`;
      case "heading-six":
      case "h6":
        return `###### ${collapseNewlinesToSpaces(inner)}`;
      case "blockquote":
      case "block-quote":
        return prefixMarkdownLines(inner, "> ");
      case "list-item":
      case "li":
        return inner;
      default:
        return inner;
    }
  }

  return "";
}

/**
 * Serializes Slate nodes containing Paymos elements to secret-redacted Markdown
 * with fail-closed Hosted Checkout URL allowlisting.
 */
export function serializePaymosNodesToMarkdown(
  nodes: readonly SlateDescendant[],
  options?: SerializePaymosNodesOptions,
): string {
  if (!Array.isArray(nodes)) {
    throw new RangeError("serializePaymosNodesToMarkdown requires an array of Slate nodes.");
  }
  const scrubSecrets = options?.scrubSecrets !== false;
  const extraSecrets = options?.extraSecrets;

  const blocks: string[] = [];
  for (const node of nodes) {
    const md = serializeNodeToMarkdown(node, scrubSecrets, extraSecrets, 0);
    if (md.length > 0) blocks.push(md);
  }
  return blocks.join("\n\n");
}
