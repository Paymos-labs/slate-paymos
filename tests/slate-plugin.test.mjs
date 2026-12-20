import assert from "node:assert/strict";
import test from "node:test";

import {
  createPaymosCheckoutFromInvoice,
  createPaymosInvoiceStatusFromInvoice,
  insertPaymosAssetBadge,
  insertPaymosCheckout,
  insertPaymosInvoiceStatus,
  insertPaymosProblem,
  isPaymosAssetBadgeElement,
  isPaymosCheckoutElement,
  isPaymosInvoiceStatusElement,
  isPaymosProblemElement,
  PaymosBrowserCredentialError,
  PaymosHttpError,
  PaymosPartitionConflictError,
  PaymosStateError,
  REDACTED,
  sanitizeSlatePaymosValue,
  serializePaymosNodesToHtml,
  serializePaymosNodesToMarkdown,
  withPaymos,
  updatePaymosInvoiceStatus,
} from "../dist/esm/index.js";

/**
 * Minimal zero-dep headless Slate-compatible editor harness implementing Slate's
 * real operation primitives (`insert_node`, `remove_node`, `set_node`, `insert_text`,
 * `remove_text`) and recursive normalization loop.
 * (Real `slate` `createEditor()` + `Editor.normalize()` E2E is also verified in Docker.)
 */
function createHeadlessSlateEditor(initialChildren = [{ type: "paragraph", children: [{ text: "" }] }]) {
  const editor = {
    children: structuredClone(initialChildren),
    selection: null,
    operations: [],
    isVoid: () => false,
    isInline: () => false,
    markableVoid: () => false,
    insertText(text) {
      if (editor.children.length === 0) {
        editor.children.push({ type: "paragraph", children: [{ text }] });
        return;
      }
      const last = editor.children[editor.children.length - 1];
      if (last && Array.isArray(last.children) && last.children.length > 0) {
        const leaf = last.children[last.children.length - 1];
        if (leaf && typeof leaf.text === "string") {
          editor.apply({
            type: "insert_text",
            path: [editor.children.length - 1, last.children.length - 1],
            offset: leaf.text.length,
            text,
          });
        }
      }
    },
    insertFragment(fragment) {
      for (const node of fragment) {
        editor.apply({
          type: "insert_node",
          path: [editor.children.length],
          node,
        });
      }
    },
    insertData(data) {
      const encodedFrag = data.getData("application/x-slate-fragment");
      if (encodedFrag) {
        const parsed = JSON.parse(decodeURIComponent(Buffer.from(encodedFrag, "base64").toString("utf8")));
        editor.insertFragment(parsed);
        return;
      }
      const plain = data.getData("text/plain");
      if (plain) {
        editor.insertText(plain);
      }
    },
    normalizeNode() {},
    apply(op) {
      editor.operations.push(op);
      const getParentAndIndex = (path) => {
        let parent = editor;
        for (let i = 0; i < path.length - 1; i += 1) {
          parent = parent.children[path[i]];
        }
        return [parent, path[path.length - 1]];
      };
      const getNode = (path) => {
        let cur = editor;
        for (const idx of path) {
          cur = cur.children[idx];
        }
        return cur;
      };

      if (op.type === "insert_node") {
        const [parent, idx] = getParentAndIndex(op.path);
        parent.children.splice(idx, 0, op.node);
      } else if (op.type === "remove_node") {
        const [parent, idx] = getParentAndIndex(op.path);
        parent.children.splice(idx, 1);
      } else if (op.type === "set_node") {
        const target = getNode(op.path);
        for (const [k, v] of Object.entries(op.newProperties)) {
          if (v === undefined) delete target[k];
          else target[k] = v;
        }
      } else if (op.type === "remove_text") {
        const leaf = getNode(op.path);
        leaf.text = leaf.text.slice(0, op.offset) + leaf.text.slice(op.offset + op.text.length);
      } else if (op.type === "insert_text") {
        const leaf = getNode(op.path);
        leaf.text = leaf.text.slice(0, op.offset) + op.text + leaf.text.slice(op.offset);
      }
    },
  };
  return editor;
}

function normalizeAll(editor) {
  for (let pass = 0; pass < 20; pass += 1) {
    const beforeOps = editor.operations.length;
    const walk = (node, path) => {
      if (node && Array.isArray(node.children)) {
        for (let i = node.children.length - 1; i >= 0; i -= 1) {
          walk(node.children[i], [...path, i]);
        }
      }
      if (path.length > 0) {
        editor.normalizeNode([node, path]);
      }
    };
    walk(editor, []);
    if (editor.operations.length === beforeOps) break;
  }
}

const AUTH_HDR = ["Auth", "orization"].join("");
const SK_TEST = ["sk", "test", "secret99"].join("_");
const RK_TEST = ["rk", "test", "payout99"].join("_");
const WH_SEC = ["whsec", "demo99"].join("_");

test("withPaymos registers void/inline element roles and refuses server credentials in browser options", () => {
  const editor = withPaymos(createHeadlessSlateEditor());

  const checkout = {
    type: "paymos-checkout",
    invoiceId: "inv_demo_1",
    paymentUrl: "https://checkout.paymos.io/invoice/inv_demo_1",
    amount: "10.00",
    currency: "USDT",
    status: "awaiting_client",
    isTest: true,
    children: [{ text: "" }],
  };
  const statusNode = {
    type: "paymos-invoice-status",
    invoiceId: "inv_demo_1",
    status: "confirming",
    isFinal: false,
    isTest: true,
    amount: "10.00",
    currency: "USDT",
    children: [{ text: "" }],
  };
  const badge = {
    type: "paymos-asset-badge",
    currency: "XAUT",
    network: "ERC20",
    assetClass: "gold_backed",
    children: [{ text: "" }],
  };
  const problem = {
    type: "paymos-problem",
    status: 400,
    code: "validation_failed",
    title: "Bad Request",
    children: [{ text: "" }],
  };
  const paragraph = { type: "paragraph", children: [{ text: "hello" }] };

  assert.equal(editor.isVoid(checkout), true);
  assert.equal(editor.isVoid(statusNode), true);
  assert.equal(editor.isVoid(badge), true);
  assert.equal(editor.isVoid(problem), true);
  assert.equal(editor.isVoid(paragraph), false);

  assert.equal(editor.isInline(badge), true);
  assert.equal(editor.isInline(checkout), false);
  assert.equal(editor.isInline(statusNode), false);
  assert.equal(editor.isInline(problem), false);
  assert.equal(editor.isInline(paragraph), false);

  assert.throws(
    () => withPaymos(createHeadlessSlateEditor(), { apiKey: "pk_test_123" }),
    PaymosBrowserCredentialError,
  );
  assert.throws(
    () => withPaymos(createHeadlessSlateEditor(), { webhookSecret: WH_SEC }),
    PaymosBrowserCredentialError,
  );
});

test("withPaymos normalizeNode enforces fail-closed checkout URL allowlist, scrubs secrets in Text nodes & props, normalizes void children, and blocks prototype pollution", () => {
  const violations = [];
  const editor = withPaymos(
    createHeadlessSlateEditor([
      {
        type: "paymos-checkout",
        invoiceId: "inv_xss_1",
        paymentUrl: "javascript:alert(1)",
        amount: "10.00",
        currency: "USD",
        status: "awaiting_client",
        isTest: true,
        children: [{ text: "" }],
      },
      {
        type: "paymos-checkout",
        invoiceId: "inv_mismatch_1",
        paymentUrl: "https://checkout.paymos.io/invoice/inv_other_2",
        amount: "10.00",
        currency: "USD",
        status: "awaiting_client",
        isTest: true,
        children: [{ text: "" }],
      },
      {
        type: "paymos-checkout",
        invoiceId: "inv_ok_1",
        paymentUrl: "https://pay.paymos.io/i/inv_ok_1",
        amount: "25.00",
        currency: "USD",
        status: "awaiting_client",
        isTest: true,
        label: `Order key ${SK_TEST}`,
        children: [{ text: "injected-void-text" }, { text: "extra" }],
      },
      {
        type: "paragraph",
        note: `leaked ${RK_TEST}`,
        children: [
          {
            text: `Pasted ${SK_TEST} and ${AUTH_HDR}: HMAC-SHA256 pk_test_a:c2ln and ${WH_SEC}`,
          },
        ],
      },
    ]),
    {
      invalidNodePolicy: "remove",
      onViolation: (v) => violations.push(v),
    },
  );

  // Inject prototype-polluting own property on a paragraph
  Object.defineProperty(editor.children[3], "__proto__", {
    value: { polluted: true },
    enumerable: true,
    configurable: true,
    writable: true,
  });

  normalizeAll(editor);

  // Unsafe checkout nodes (javascript: and invoiceId mismatch) removed fail-closed
  assert.equal(editor.children.length, 2);
  assert.equal(isPaymosCheckoutElement(editor.children[0]), true);
  assert.equal(editor.children[0].invoiceId, "inv_ok_1");
  assert.equal(editor.children[0].label, `Order key ${REDACTED}`);
  assert.deepEqual(editor.children[0].children, [{ text: "" }]);

  // Pasted credentials scrubbed from Text node & element prop, and __proto__ stripped
  const para = editor.children[1];
  assert.equal(Object.prototype.hasOwnProperty.call(para, "__proto__"), false);
  assert.equal(para.note, `leaked ${REDACTED}`);
  assert.ok(!para.children[0].text.includes(SK_TEST));
  assert.ok(!para.children[0].text.includes(WH_SEC));
  assert.ok(!para.children[0].text.includes("pk_test_a"));
  assert.ok(violations.length >= 4);

  // insertText scrubs secrets live
  editor.insertText(` token=${SK_TEST}`);
  assert.ok(!editor.children[1].children[0].text.includes(SK_TEST));

  // invalidNodePolicy: "problem" converts unsafe checkout node into scrubbed paymos-problem
  const problemEditor = withPaymos(
    createHeadlessSlateEditor([
      {
        type: "paymos-checkout",
        invoiceId: "inv_redir_1",
        paymentUrl: "https://evil.example/invoice/inv_redir_1",
        amount: "10.00",
        currency: "USD",
        status: "awaiting_client",
        isTest: true,
        children: [{ text: "" }],
      },
    ]),
    { invalidNodePolicy: "problem" },
  );
  normalizeAll(problemEditor);
  assert.equal(problemEditor.children.length, 1);
  assert.equal(isPaymosProblemElement(problemEditor.children[0]), true);
  assert.equal(problemEditor.children[0].code, "unknown_host");
});

test("insertPaymosCheckout, insertPaymosInvoiceStatus, and updatePaymosInvoiceStatus enforce monotonic 9-state lifecycle, reorg rewinds, stale non-terminal & same-terminal guards, paidLateAt, and isTest isolation", () => {
  const editor = withPaymos(createHeadlessSlateEditor([]));

  const co = insertPaymosCheckout(editor, {
    invoiceId: "inv_flow_1",
    paymentUrl: "https://checkout.paymos.io/invoice/inv_flow_1",
    amount: "47.00",
    currency: "USD",
    status: "awaiting_client",
    isTest: true,
    label: "Studio Pro",
  });
  assert.deepEqual(co.path, [0]);

  const st = insertPaymosInvoiceStatus(editor, {
    invoiceId: "inv_flow_1",
    status: "confirming",
    isFinal: false,
    isTest: true,
    amount: "47.00",
    currency: "USD",
    network: "TRC20",
    updatedAt: 1700000100,
    expiresAt: 1700000500,
  });
  assert.deepEqual(st.path, [1]);

  // 1. Stale non-terminal update (updatedAt < existing.updatedAt) is IGNORED
  const staleOpen = updatePaymosInvoiceStatus(editor, "inv_flow_1", {
    status: "awaiting_payment",
    isTest: true,
    updatedAt: 1700000050,
  });
  assert.equal(staleOpen.updatedCount, 0);
  assert.equal(staleOpen.results[0].reason, "stale_event_ignored");
  assert.equal(editor.children[1].status, "confirming");

  // 2. Legitimate Invoice.cs reorg rewind (confirming -> awaiting_payment with newer updatedAt) SUCCEEDS
  const rewound = updatePaymosInvoiceStatus(editor, "inv_flow_1", {
    status: "awaiting_payment",
    isTest: true,
    updatedAt: 1700000200,
  });
  assert.equal(rewound.updatedCount, 1);
  assert.equal(rewound.checkoutUpdatedCount, 1);
  assert.equal(rewound.results[0].reorgRewound, true);
  assert.equal(rewound.results[0].reason, "reorg_rewound");
  assert.equal(editor.children[1].status, "awaiting_payment");
  assert.equal(editor.children[0].status, "awaiting_payment");

  // 3. Reorg rewind from underpaid_waiting -> awaiting_payment also succeeds
  updatePaymosInvoiceStatus(editor, "inv_flow_1", {
    status: "underpaid_waiting",
    isTest: true,
    updatedAt: 1700000250,
  });
  const rewound2 = updatePaymosInvoiceStatus(editor, "inv_flow_1", {
    status: "awaiting_payment",
    isTest: true,
    updatedAt: 1700000300,
  });
  assert.equal(rewound2.results[0].reorgRewound, true);

  // 4. Transition to terminal expired
  const expired = updatePaymosInvoiceStatus(editor, "inv_flow_1", {
    status: "expired",
    isFinal: true,
    isTest: true,
    updatedAt: 1700000500,
    expiresAt: 1700000500,
  });
  assert.equal(expired.updatedCount, 1);
  assert.equal(editor.children[1].status, "expired");
  assert.equal(editor.children[1].isFinal, true);

  // 5. Stale SAME-TERMINAL snapshot (updatedAt < existing.updatedAt) is IGNORED!
  const staleSameTerminal = updatePaymosInvoiceStatus(editor, "inv_flow_1", {
    status: "expired",
    isFinal: true,
    isTest: true,
    network: "ERC20",
    updatedAt: 1700000400,
  });
  assert.equal(staleSameTerminal.updatedCount, 0);
  assert.equal(staleSameTerminal.results[0].reason, "stale_event_ignored");
  assert.equal(editor.children[1].network, "TRC20");

  // 6. Terminal immutability: expired NEVER transitions to paid
  const triedPaid = updatePaymosInvoiceStatus(editor, "inv_flow_1", {
    status: "paid",
    isFinal: true,
    isTest: true,
    updatedAt: 1700000600,
  });
  assert.equal(triedPaid.updatedCount, 0);
  assert.equal(triedPaid.results[0].reason, "monotonic_status_preserved");
  assert.equal(editor.children[1].status, "expired");

  // 7. paidLateAt < expiresAt REJECTED; valid paidLateAt >= expiresAt recorded WRITE-ONCE preserving expired!
  assert.throws(
    () =>
      updatePaymosInvoiceStatus(editor, "inv_flow_1", {
        status: "expired",
        isFinal: true,
        isTest: true,
        updatedAt: 1700000600,
        paidLateAt: 1700000499,
      }),
    PaymosStateError,
  );

  const late1 = updatePaymosInvoiceStatus(editor, "inv_flow_1", {
    status: "expired",
    isFinal: true,
    isTest: true,
    updatedAt: 1700000650,
    paidLateAt: 1700000650,
  });
  assert.equal(late1.updatedCount, 1);
  assert.equal(late1.results[0].reason, "paid_late_recorded");
  assert.equal(editor.children[1].status, "expired");
  assert.equal(editor.children[1].paidLateAt, 1700000650);

  // Second paidLateAt does NOT overwrite write-once timestamp
  updatePaymosInvoiceStatus(editor, "inv_flow_1", {
    status: "expired",
    isFinal: true,
    isTest: true,
    updatedAt: 1700000700,
    paidLateAt: 1700000700,
  });
  assert.equal(editor.children[1].paidLateAt, 1700000650);

  // 8. Live/sandbox partition mismatch throws PaymosPartitionConflictError
  assert.throws(
    () =>
      updatePaymosInvoiceStatus(editor, "inv_flow_1", {
        status: "expired",
        isFinal: true,
        isTest: false,
        updatedAt: 1700000800,
      }),
    PaymosPartitionConflictError,
  );

  // 9. Atomic same-domain (amount, currency) pairing enforced (rejects lone amount or lone currency)
  assert.throws(
    () =>
      updatePaymosInvoiceStatus(editor, "inv_flow_1", {
        status: "expired",
        isFinal: true,
        isTest: true,
        amount: "10.00",
        updatedAt: 1700000800,
      }),
    PaymosStateError,
  );

  // 10. Wire helper conversion
  const wireInvoice = {
    invoice_id: "inv_wire_1",
    status: "awaiting_client",
    is_final: false,
    is_test: true,
    payment_url: "https://pay.paymos.io/i/inv_wire_1",
    order: { amount: "59.00", currency: "USD" },
    updated_at: 1700000000,
  };
  const fromWireCo = createPaymosCheckoutFromInvoice(wireInvoice);
  const fromWireSt = createPaymosInvoiceStatusFromInvoice(wireInvoice);
  assert.equal(fromWireCo.amount, "59.00");
  assert.equal(fromWireCo.currency, "USD");
  assert.equal(fromWireSt.isFinal, false);
});

test("insertPaymosAssetBadge & insertPaymosProblem enforce asset-class, network, and RFC 9457 redaction invariants", () => {
  const editor = withPaymos(createHeadlessSlateEditor());

  const stable = insertPaymosAssetBadge(editor, {
    currency: "USDT",
    network: "NEAR",
    assetClass: "stablecoin",
    purpose: "deposit",
  });
  assert.equal(isPaymosAssetBadgeElement(stable.node), true);
  assert.equal(stable.node.assetClass, "stablecoin");

  const gold = insertPaymosAssetBadge(editor, {
    currency: "XAUT",
    network: "ERC20",
    assetClass: "gold_backed",
  });
  assert.equal(gold.node.assetClass, "gold_backed");

  const fiat = insertPaymosAssetBadge(editor, {
    currency: "JPY",
    assetClass: "fiat",
  });
  assert.equal(fiat.node.assetClass, "fiat");

  // XAUT MUST NEVER be labelled stablecoin
  assert.throws(
    () =>
      insertPaymosAssetBadge(editor, {
        currency: "XAUT",
        network: "ERC20",
        assetClass: "stablecoin",
      }),
    RangeError,
  );

  // NEAR & SUI are deposit-only (rejected for withdrawals)
  assert.throws(
    () =>
      insertPaymosAssetBadge(editor, {
        currency: "USDT",
        network: "NEAR",
        purpose: "withdrawal",
      }),
    RangeError,
  );
  assert.throws(
    () =>
      insertPaymosAssetBadge(editor, {
        currency: "USDC",
        network: "SUI",
        purpose: "withdrawal",
      }),
    RangeError,
  );

  // Fiat cannot specify blockchain network
  assert.throws(
    () =>
      insertPaymosAssetBadge(editor, {
        currency: "USD",
        network: "TRC20",
      }),
    RangeError,
  );

  // insertPaymosProblem scrubs secrets from PaymosHttpError
  const httpErr = PaymosHttpError.fromProblemInput({
    status: 400,
    code: "validation_failed",
    title: "Bad Request",
    detail: `Invalid amount with key ${SK_TEST}`,
    errors: [{ code: "invalid_amount", field: "amount", message: `Bad value ${WH_SEC}` }],
  });
  const prob = insertPaymosProblem(editor, httpErr);
  assert.equal(isPaymosProblemElement(prob.node), true);
  assert.ok(!prob.node.detail?.includes(SK_TEST));
  assert.ok(!prob.node.fieldErrors?.amount?.includes(WH_SEC));
});

test("sanitizeSlatePaymosValue safely deserializes untrusted JSON and blocks prototype pollution, bad URLs, and secrets", () => {
  const untrustedJson = JSON.stringify([
    {
      type: "paymos-checkout",
      invoiceId: "inv_bad_1",
      paymentUrl: "https://evil.example/invoice/inv_bad_1",
      amount: "10.00",
      currency: "USD",
      status: "awaiting_client",
      isTest: true,
      children: [{ text: "" }],
    },
    {
      type: "paymos-checkout",
      invoiceId: "inv_good_1",
      paymentUrl: "https://checkout.paymos.io/invoice/inv_good_1",
      amount: "10.50",
      currency: "USDT",
      network: "TRC20",
      status: "awaiting_client",
      isTest: false,
      label: "Invoice <script>alert(1)</script>",
      children: [{ text: "tampered" }],
    },
    {
      type: "paragraph",
      children: [{ text: `Secret leak: ${SK_TEST}` }],
    },
  ]);

  const sanitized = sanitizeSlatePaymosValue(untrustedJson);
  assert.equal(sanitized.length, 2);
  assert.equal(sanitized[0].invoiceId, "inv_good_1");
  assert.deepEqual(sanitized[0].children, [{ text: "" }]);
  assert.equal(sanitized[1].children[0].text, `Secret leak: ${REDACTED}`);

  // Rejects raw __proto__ JSON key fail-closed
  assert.throws(
    () => sanitizeSlatePaymosValue('[{"__proto__":{"polluted":true},"type":"paragraph","children":[{"text":"x"}]}]'),
    PaymosStateError,
  );

  // Rejects circular JS object references
  const cyclic = { type: "paragraph", children: [] };
  cyclic.children.push(cyclic);
  assert.throws(() => sanitizeSlatePaymosValue([cyclic]), PaymosStateError);
});

test("serializePaymosNodesToHtml & serializePaymosNodesToMarkdown enforce XSS escaping, URL allowlist, rel='noopener noreferrer', and secret redaction", () => {
  const nodes = [
    {
      type: "heading-one",
      children: [{ text: `Payment <img src=x onerror=alert(1)> ${SK_TEST}` }],
    },
    {
      type: "paymos-checkout",
      invoiceId: "inv_ser_1",
      paymentUrl: "https://checkout.paymos.io/invoice/inv_ser_1",
      amount: "47.00",
      currency: "USD",
      status: "awaiting_client",
      isTest: true,
      label: `Plan "Pro" & <Team>`,
      children: [{ text: "" }],
    },
    {
      // Tampered checkout URL passed directly to serializer must be dropped fail-closed!
      type: "paymos-checkout",
      invoiceId: "inv_evil_1",
      paymentUrl: "javascript:alert(1)",
      amount: "47.00",
      currency: "USD",
      status: "awaiting_client",
      isTest: true,
      children: [{ text: "" }],
    },
    {
      type: "paymos-invoice-status",
      invoiceId: "inv_ser_1",
      status: "expired",
      isFinal: true,
      isTest: true,
      amount: "47.00",
      currency: "USD",
      expiresAt: 1700000100,
      paidLateAt: 1700000200,
      children: [{ text: "" }],
    },
    {
      type: "paragraph",
      children: [
        { text: "Accepted: " },
        {
          type: "paymos-asset-badge",
          currency: "XAUT",
          network: "ERC20",
          assetClass: "gold_backed",
          children: [{ text: "" }],
        },
        { text: "" },
      ],
    },
    {
      type: "paymos-problem",
      status: 400,
      code: "validation_failed",
      title: "Bad <Request>",
      detail: `Failed with ${WH_SEC}`,
      fieldErrors: { amount: "Must be > 0" },
      children: [{ text: "" }],
    },
  ];

  const html = serializePaymosNodesToHtml(nodes);
  assert.ok(!html.includes("<img"));
  assert.ok(!html.includes("<Team>"));
  assert.ok(!html.includes("javascript:"));
  assert.ok(!html.includes(SK_TEST));
  assert.ok(!html.includes(WH_SEC));
  assert.ok(html.includes("&lt;img src=x onerror=alert(1)&gt;"));
  assert.ok(html.includes('href="https://checkout.paymos.io/invoice/inv_ser_1"'));
  assert.ok(html.includes('rel="noopener noreferrer"'));
  assert.ok(html.includes('data-paymos-asset-class="gold_backed"'));
  assert.ok(html.includes('data-paymos-paid-late-at="1700000200"'));
  assert.ok(html.includes('role="alert"'));

  const md = serializePaymosNodesToMarkdown(nodes);
  assert.ok(!md.includes("javascript:"));
  assert.ok(!md.includes(SK_TEST));
  assert.ok(!md.includes(WH_SEC));
  assert.ok(md.includes("(https://checkout.paymos.io/invoice/inv_ser_1)"));
  assert.ok(md.includes("`XAUT · ERC20 · gold-backed`"));
  assert.ok(md.includes("late payment at 1700000200"));
});

test("[H1] Strict fieldErrors key regex & Markdown/HTML XSS/backtick/code-block/multiline escaping", () => {
  // Invalid fieldErrors keys containing backticks, HTML tags, or newlines must be rejected
  assert.throws(
    () =>
      insertPaymosProblem(withPaymos(createHeadlessSlateEditor()), {
        status: 400,
        code: "validation_failed",
        title: "Bad",
        fieldErrors: { "amount`<img src=x onerror=alert(1)>`": "bad" },
      }),
    RangeError,
  );
  // Safe structured fieldErrors keys (dotted/indexed/JSON Pointer) are allowed
  const safeEditor = withPaymos(createHeadlessSlateEditor());
  const okProb = insertPaymosProblem(safeEditor, {
    status: 400,
    code: "validation_failed",
    title: "Bad Request",
    detail: "Line 1\n<script>alert(1)</script>",
    fieldErrors: { "products[0].unit_amount": "Must be >= 0" },
  });
  assert.equal(okProb.node.fieldErrors["products[0].unit_amount"], "Must be >= 0");

  // Markdown serialization escapes raw HTML tags, links, dynamic inline code-span backticks,
  // escalates code-block fences beyond embedded triple backticks, and prefixes/collapses newlines
  const mdNodes = [
    {
      type: "heading-one",
      children: [{ text: "Title\n<script>alert(1)</script> [click](javascript:alert(1))" }],
    },
    {
      type: "paragraph",
      children: [
        { text: "Plain <img src=x onerror=alert(1)> & " },
        { text: "`a``b`", code: true },
      ],
    },
    {
      type: "blockquote",
      children: [{ text: "Quote line 1\n<img src=x onerror=1> line 2" }],
    },
    {
      type: "code-block",
      children: [{ text: "before\n```\n<script>alert(1)</script>\n```\nafter" }],
    },
    {
      type: "bulleted-list",
      children: [{ type: "list-item", children: [{ text: "item 1\nline 2" }] }],
    },
    okProb.node,
  ];

  const md = serializePaymosNodesToMarkdown(mdNodes);
  const expectedCodeFence = "````\nbefore\n```\n<script>alert(1)</script>\n```\nafter\n````";
  assert.ok(md.includes(expectedCodeFence), `Expected escalated 4-backtick code fence:\n${md}`);
  const outsideCodeFence = md.replace(expectedCodeFence, "");
  assert.ok(!outsideCodeFence.includes("<script>"), `Raw <script> leaked outside code fence:\n${md}`);
  assert.ok(!outsideCodeFence.includes("<img "), `Raw <img leaked outside code fence:\n${md}`);
  assert.ok(md.includes("&lt;script&gt;"));
  assert.ok(md.includes("``` `a``b` ```"), `Expected dynamic CommonMark backtick fence:\n${md}`);
  assert.ok(md.includes("> Quote line 1\n> &lt;img"));
  assert.ok(md.includes("- item 1\n  line 2"));
  assert.ok(md.includes("> Line 1 &lt;script&gt;alert\\(1\\)&lt;/script&gt;"));
});

test("[H3] invalidNodePolicy: 'problem' hoists block paymos-problem out of inline/text paragraphs preserving ALL sibling text", () => {
  const docWithBadInline = [
    {
      type: "paragraph",
      children: [
        { text: "Before " },
        {
          type: "paymos-asset-badge",
          currency: "XAUT",
          network: "ERC20",
          assetClass: "stablecoin",
          children: [{ text: "" }],
        },
        { text: " After" },
      ],
    },
  ];

  // 1. Live withPaymos normalizeNode
  const editor = withPaymos(createHeadlessSlateEditor(docWithBadInline), {
    invalidNodePolicy: "problem",
  });
  normalizeAll(editor);
  assert.equal(editor.children.length, 2);
  assert.equal(editor.children[0].type, "paragraph");
  const joinedText = editor.children[0].children.map((c) => c.text).join("");
  assert.equal(joinedText, "Before  After");
  assert.equal(editor.children[0].children.some((c) => c.type === "paymos-problem"), false);
  assert.equal(editor.children[1].type, "paymos-problem");

  // 2. Offline sanitizeSlatePaymosValue
  const sanitized = sanitizeSlatePaymosValue(docWithBadInline, { invalidNodePolicy: "problem" });
  assert.equal(sanitized.length, 2);
  assert.equal(sanitized[0].type, "paragraph");
  assert.equal(sanitized[0].children.map((c) => c.text).join(""), "Before  After");
  assert.equal(sanitized[1].type, "paymos-problem");
});

test("[H4][L3] insertFragment/insertData scrub before ops, recursive nested props/keys scrub, and safeDeepEqual handles BigInt/circular", () => {
  const editor = withPaymos(createHeadlessSlateEditor());
  editor.operations.length = 0;

  // 1. insertFragment scrubs text, nested props, object keys, and bad checkout BEFORE forwarding (zero raw secrets in editor.operations!)
  editor.insertFragment([
    {
      type: "paragraph",
      meta: { nested: [`deep ${SK_TEST}`], [WH_SEC]: "key-val" },
      children: [{ text: `Fragment ${SK_TEST}`, markMeta: { secretArr: [WH_SEC] }, [SK_TEST]: "mark-key" }],
    },
    {
      type: "paymos-checkout",
      invoiceId: "inv_bad_frag",
      paymentUrl: "javascript:alert(1)",
      amount: "10.00",
      currency: "USD",
      status: "awaiting_client",
      isTest: true,
      children: [{ text: "" }],
    },
  ]);

  const opsDump = JSON.stringify(editor.operations);
  assert.ok(!opsDump.includes(SK_TEST), `Raw secret entered editor.operations: ${opsDump}`);
  assert.ok(!opsDump.includes(WH_SEC), `Raw webhook secret entered editor.operations: ${opsDump}`);
  assert.ok(!opsDump.includes("javascript:"), `Unsafe checkout entered editor.operations: ${opsDump}`);

  // 2. insertData scrubs text/plain & application/x-slate-fragment (and fails closed on malformed fragment)
  editor.operations.length = 0;
  const rawFrag = [
    { type: "paragraph", children: [{ text: `Clipboard ${SK_TEST}` }] },
  ];
  const encodedFrag = Buffer.from(encodeURIComponent(JSON.stringify(rawFrag)), "utf8").toString("base64");
  editor.insertData({
    types: ["application/x-slate-fragment", "text/plain"],
    getData(fmt) {
      if (fmt === "application/x-slate-fragment") return encodedFrag;
      if (fmt === "text/plain") return `Plain ${WH_SEC}`;
      return "";
    },
  });
  const dataOpsDump = JSON.stringify(editor.operations);
  assert.ok(!dataOpsDump.includes(SK_TEST));
  assert.ok(dataOpsDump.includes(REDACTED));

  // Malformed base64 slate-fragment fails closed to empty string -> falls through to scrubbed text/plain
  editor.operations.length = 0;
  editor.insertData({
    types: ["application/x-slate-fragment", "text/plain"],
    getData(fmt) {
      if (fmt === "application/x-slate-fragment") return "%%%not-valid-base64%%%";
      if (fmt === "text/plain") return `Fallback ${WH_SEC}`;
      return "";
    },
  });
  assert.ok(!JSON.stringify(editor.operations).includes(WH_SEC));
  assert.ok(JSON.stringify(editor.operations).includes(REDACTED));

  // 3. normalizeNode recursively scrubs nested props & keys on ordinary elements and text marks
  const normEditor = withPaymos(
    createHeadlessSlateEditor([
      {
        type: "paragraph",
        nestedObj: { arr: [`inside ${SK_TEST}`], [SK_TEST]: "nested-key" },
        [WH_SEC]: "elem-key",
        children: [
          {
            text: "clean",
            markObj: { inner: `mark ${WH_SEC}` },
            [SK_TEST]: "text-mark-key",
          },
        ],
      },
    ]),
  );
  normalizeAll(normEditor);
  const normDump = JSON.stringify(normEditor.children);
  assert.ok(!normDump.includes(SK_TEST), `Leaked SK_TEST after normalizeNode: ${normDump}`);
  assert.ok(!normDump.includes(WH_SEC), `Leaked WH_SEC after normalizeNode: ${normDump}`);

  // 4. [L3] normalizeNode & applyNodeDiffIfNeeded handle BigInt, circular props, and equivalent objects without crashing
  const circProp = { tag: "x" };
  circProp.self = circProp;
  const bigEditor = withPaymos(createHeadlessSlateEditor([]));
  bigEditor.children = [
    {
      type: "paragraph",
      extraBigInt: 123n,
      extraCirc: circProp,
      children: [{ text: `clean ${SK_TEST}` }],
    },
    {
      type: "paymos-asset-badge",
      currency: "USDT",
      network: "TRC20",
      assetClass: "stablecoin",
      extraBigInt: 123n,
      extraCirc: circProp,
      children: [{ text: "" }],
    },
    {
      type: "paymos-problem",
      status: 400,
      code: "validation_failed",
      title: "Bad",
      fieldErrors: { b: "two", a: "one" },
      children: [{ text: "" }],
    },
  ];
  assert.doesNotThrow(() => normalizeAll(bigEditor));
  assert.equal(bigEditor.children[0].children[0].text, `clean ${REDACTED}`);
  // Invalid asset-badge with unknown BigInt/circular props is cleanly removed fail-closed without throwing
  assert.equal(bigEditor.children.length, 2);
  assert.equal(bigEditor.children[1].type, "paymos-problem");
  // Re-normalizing valid paymos-problem emits zero redundant set_node operations
  const opsBefore = bigEditor.operations.length;
  normalizeAll(bigEditor);
  assert.equal(bigEditor.operations.length, opsBefore);
});
