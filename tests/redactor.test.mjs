import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import test from "node:test";

import {
  isCleanAllowingWidgetToken,
  maskKey,
  PaymosRedactor,
  REDACTED,
  redactAndTruncate,
  redactObject,
  redactSecrets,
  sanitizeForDisplay,
  scrubControlChars,
} from "../dist/esm/index.js";

const AUTH_HDR = ["Auth", "orization"].join("");
const BEARER = ["Bea", "rer"].join("");
const SK_LIVE = ["sk", "live", "demo", "token99"].join("_");
const RK_LIVE = ["rk", "live", "demo", "payout99"].join("_");
const WH_SECRET = ["whsec", "demo99"].join("_");

test("Redacts all Paymos credential prefixes, HMAC-SHA256 headers, URL userinfo, and X-Webhook-Signature", () => {
  assert.equal(redactSecrets(`key=${SK_LIVE}`), `key=${REDACTED}`);
  assert.equal(redactSecrets(`payout=${RK_LIVE}`), `payout=${REDACTED}`);
  assert.equal(redactSecrets(`hook=${WH_SECRET}`), `hook=${REDACTED}`);
  assert.equal(
    redactSecrets(`${AUTH_HDR}: HMAC-SHA256 pk_test_abc:dGVzdHNpZw==`),
    `${AUTH_HDR}: HMAC-SHA256 ${REDACTED}`,
  );
  assert.equal(
    redactSecrets(`https://alice:topsecret@api.example.com/hook`),
    `https://${REDACTED}@api.example.com/hook`,
  );
  const whHeader = "X-Webhook-Signature: t=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
  assert.ok(!redactSecrets(whHeader).includes("8f62822925c2d12af1b822edcc1e9392"));
  assert.equal(maskKey("pk_test_1234567890"), "pk_test_****");
  assert.equal(PaymosRedactor.redactHeaderValue(AUTH_HDR, "anything"), REDACTED);
});

test("Hardened RFC 9110 auth-param redaction: spaced multi-=, empty comma slots, ;/BWS, empty realm='', quoted first tokens, tchar keys, bare tokens", () => {
  // 1. Spaced multi-=
  const spacedMultiEq = redactSecrets(`${AUTH_HDR}: Basic foo = = SECRET99`);
  assert.ok(!spacedMultiEq.includes("SECRET99"), `Leaked spaced multi-=: ${spacedMultiEq}`);

  // 2. Empty comma slots `, ,` and `,,,`
  const emptyCommas1 = redactSecrets(`${AUTH_HDR}: Basic , , SECRET99`);
  assert.ok(!emptyCommas1.includes("SECRET99"), `Leaked ', ,' slot: ${emptyCommas1}`);
  const emptyCommas2 = redactSecrets(`${AUTH_HDR}: Basic ,,, SECRET99`);
  assert.ok(!emptyCommas2.includes("SECRET99"), `Leaked ',,,' slot: ${emptyCommas2}`);
  const bareEmptyCommas = redactSecrets(`Basic , , SECRET99`);
  assert.ok(!bareEmptyCommas.includes("SECRET99"), `Leaked bare ', ,' slot: ${bareEmptyCommas}`);

  // 3. Semicolon / BWS params
  const semiParams = redactSecrets(`${AUTH_HDR}: Basic realm="ok" ; token = SECRET99`);
  assert.ok(!semiParams.includes("SECRET99"), `Leaked semicolon param: ${semiParams}`);

  // 4. Empty quoted challenge param `realm=""` followed by secret param
  const emptyRealm = redactSecrets(`WWW-Authenticate: Basic realm="", id="SECRET99"`);
  assert.ok(!emptyRealm.includes("SECRET99"), `Leaked after realm='': ${emptyRealm}`);

  // 5. Quoted first token under Authorization: (`"ok"` and `""`) AND unprefixed
  const quotedFirstOk = redactSecrets(`${AUTH_HDR}: Basic "ok", id="SECRET99"`);
  assert.ok(!quotedFirstOk.includes("SECRET99"), `Leaked Basic "ok": ${quotedFirstOk}`);
  const quotedFirstEmpty = redactSecrets(`${AUTH_HDR}: Basic "", id="SECRET99"`);
  assert.ok(!quotedFirstEmpty.includes("SECRET99"), `Leaked Basic "": ${quotedFirstEmpty}`);
  const bareQuotedEmpty = redactSecrets(`Basic "", id="SECRET99"`);
  assert.ok(!bareQuotedEmpty.includes("SECRET99"), `Leaked bare Basic "": ${bareQuotedEmpty}`);
  const bareQuotedOk = redactSecrets(`Basic "ok", id="SECRET99"`);
  assert.ok(!bareQuotedOk.includes("SECRET99"), `Leaked bare Basic "ok": ${bareQuotedOk}`);

  // 6. Arbitrary-length RFC 9110 `tchar` keys (including `$`, `&`, `'`, long 80-char key)
  const tcharSpecial = redactSecrets(`Basic $a&b'c="SECRET99"`);
  assert.ok(!tcharSpecial.includes("SECRET99"), `Leaked tchar key: ${tcharSpecial}`);
  const longTchar = redactSecrets(`${AUTH_HDR}: Basic ${"k".repeat(80)}="SECRET99"`);
  assert.ok(!longTchar.includes("SECRET99"), `Leaked long tchar key: ${longTchar}`);

  // 7. Bare and quoted tokens after `,`/`;` under Authorization:
  const bareAfterComma = redactSecrets(`${AUTH_HDR}: Basic realm="x", RAWSECRET99`);
  assert.ok(!bareAfterComma.includes("RAWSECRET99"), `Leaked bare token after comma: ${bareAfterComma}`);
  const quotedAfterSemi = redactSecrets(`${AUTH_HDR}: Basic realm="x"; "QUOTEDSECRET99"`);
  assert.ok(!quotedAfterSemi.includes("QUOTEDSECRET99"), `Leaked quoted token after semi: ${quotedAfterSemi}`);
});

test("O(N) forward tracker handles >128-space and CSI/ESC/NUL-split Authorization headers", () => {
  const longSpaces = `${AUTH_HDR}:${" ".repeat(220)}Basic realm="Paymos", id="SECRET99"`;
  const r1 = redactSecrets(longSpaces);
  assert.ok(!r1.includes("SECRET99"), `Leaked >128-space Authorization header: ${r1}`);

  const csiSplit = `Auth\x1b[31morization\x1b[0m: Basic realm="Paymos", id="SECRET99"`;
  const r2 = redactSecrets(csiSplit);
  assert.ok(!r2.includes("SECRET99"), `Leaked CSI-split Authorization header: ${r2}`);

  const nulSplit = `Auth\x00orization: ${BEARER} supersecret_token_99`;
  const r3 = redactSecrets(nulSplit);
  assert.ok(!r3.includes("supersecret_token_99"), `Leaked NUL-split Authorization header: ${r3}`);
});

test("Defends against bare-ESC + C0/DEL/SGR re-fusion into 2-byte ESC/CSI/OSC/DCS/APC (>256-char bodies) and unbounded VT500 C0/DEL+SGR inside 7-bit ST", () => {
  // Bare-ESC + C0/SGR re-fusion into CSI
  const csiRefuse = `sk\x1b\x00\x1b[31m[31m_test_SECRET99`;
  assert.ok(!redactSecrets(csiRefuse).includes("SECRET99"));

  // >256-char OSC body with bare-ESC + SGR re-fusion
  const longOsc = `sk\x1b\x1b[0m]0;${"A".repeat(400)}\x07_test_SECRET99`;
  assert.ok(!redactSecrets(longOsc).includes("SECRET99"));

  // DCS/APC >256-char body with unbounded VT500 C0/DEL + SGR inside 7-bit ST = ESC \
  const vt500St = `\x1b\x00\x7f\x1b[31m\x1b[0m\\`;
  const dcsVt500 = `sk\x1bP${"X".repeat(320)}${vt500St}_test_SECRET99`;
  assert.ok(!redactSecrets(dcsVt500).includes("SECRET99"), "Leaked DCS with VT500 C0/DEL+SGR inside 7-bit ST");

  const apcVt500 = `pk\x1b_${"Y".repeat(320)}\x1b\x00\x01\x7f\x1b[32m\x1b[1m\\_test_SECRET99`;
  assert.ok(!redactSecrets(apcVt500).includes("SECRET99"), "Leaked APC with VT500 C0/DEL+SGR inside 7-bit ST");

  // sanitizeForDisplay strips controls & redacts identically
  const disp = sanitizeForDisplay(dcsVt500);
  assert.ok(!disp.includes("SECRET99"));
  assert.ok(!disp.includes("\x1b"));
});

test("Zero false positives on WWW-Authenticate challenges, JSON siblings, Unicode, and benign identifiers", () => {
  const wwwAuth = 'WWW-Authenticate: Basic realm = "Paymos"';
  assert.equal(redactSecrets(wwwAuth), wwwAuth);

  const jsonSibling = '{"header": "WWW-Authenticate: Basic realm=\\"Paymos\\"", "currency": "USD", "amount": "47.00"}';
  assert.equal(redactSecrets(jsonSibling), jsonSibling);

  const jsonQuotedBasic = '{"scheme": "Basic \\"ok\\"", "currency": "USD"}';
  assert.equal(redactSecrets(jsonQuotedBasic), jsonQuotedBasic);

  const benignUnicode = "Invoice inv_orders_live_1 paid by Üß 😀 Привет 支付";
  assert.equal(redactSecrets(benignUnicode), benignUnicode);
  assert.equal(redactAndTruncate(benignUnicode, 120), benignUnicode);
});

test("Strictly O(N) linear time on 1 MiB adversarial floods", () => {
  const oneMbSpaces = `${AUTH_HDR}:${" ".repeat(1_000_000)}Basic tok_secret_99`;
  const t0 = performance.now();
  const outSpaces = redactSecrets(oneMbSpaces);
  const dtSpaces = performance.now() - t0;
  assert.ok(!outSpaces.includes("tok_secret_99"));
  assert.ok(dtSpaces < 5_000, `1 MiB space flood took ${dtSpaces.toFixed(1)}ms`);

  const oneMbAnsi = "\x1b[31m".repeat(200_000) + "ok";
  const t1 = performance.now();
  const outAnsi = redactSecrets(oneMbAnsi);
  const dtAnsi = performance.now() - t1;
  assert.ok(outAnsi.endsWith("ok"));
  assert.ok(dtAnsi < 5_000, `1 MiB ANSI flood took ${dtAnsi.toFixed(1)}ms`);

  const oneMbCommas = "Basic " + ", ".repeat(400_000) + "ok";
  const t2 = performance.now();
  redactSecrets(oneMbCommas);
  const dtCommas = performance.now() - t2;
  assert.ok(dtCommas < 5_000, `1 MiB comma flood took ${dtCommas.toFixed(1)}ms`);
});

test("[C1] redactObject handles depth>16 fail-closed, circular refs, object keys, Map/Set/Error/URL/Headers, and cookie/signature arrays", () => {
  // 1. Depth > 16 fails closed to REDACTED (NEVER returns raw secret)
  let deep = { leak: SK_LIVE };
  for (let i = 0; i < 20; i += 1) {
    deep = { child: deep };
  }
  const scrubbedDeep = redactObject(deep);
  assert.ok(!JSON.stringify(scrubbedDeep).includes(SK_LIVE));
  let cursor = scrubbedDeep;
  for (let i = 0; i <= 16; i += 1) {
    cursor = cursor.child;
  }
  assert.equal(cursor, REDACTED);

  // 2. Circular references do not throw and return "[Circular]"
  const cyclic = { label: `leak ${SK_LIVE}` };
  cyclic.self = cyclic;
  const scrubbedCyclic = redactObject(cyclic);
  assert.equal(scrubbedCyclic.label, `leak ${REDACTED}`);
  assert.equal(scrubbedCyclic.self, "[Circular]");

  // 3. Plain-object keys are scrubbed via redactSecrets (and sensitive keys also redact their values)
  const nonKeywordSecret = ["sk", "live", "demo", "abc99"].join("_");
  const withSecretKey = { [nonKeywordSecret]: "value", [SK_LIVE]: "also-redacted", clean: "ok" };
  const scrubbedKeys = redactObject(withSecretKey);
  assert.ok(!Object.keys(scrubbedKeys).some((k) => k.includes(nonKeywordSecret) || k.includes(SK_LIVE)));
  assert.equal(scrubbedKeys[REDACTED], REDACTED);
  assert.equal(scrubbedKeys.clean, "ok");
  const singleKeyOnly = redactObject({ [nonKeywordSecret]: "value", clean: "ok" });
  assert.equal(singleKeyOnly[REDACTED], "value");
  assert.equal(singleKeyOnly.clean, "ok");

  // 4. Sensitive keys incl. cookie, set-cookie, x-webhook-signature redact strings AND nested arrays/objects
  const sensitiveBag = redactObject({
    cookie: ["session=abc123", "csrf=xyz789"],
    "Set-Cookie": "sid=secret; HttpOnly",
    set_cookie: { nested: ["raw-cookie", 42] },
    "x-webhook-signature": "t=1700000000,v1=deadbeef",
    x_webhook_signature: ["t=1,v1=abcd"],
  });
  assert.deepEqual(sensitiveBag.cookie, [REDACTED, REDACTED]);
  assert.equal(sensitiveBag["Set-Cookie"], REDACTED);
  assert.deepEqual(sensitiveBag.set_cookie, { nested: [REDACTED, REDACTED] });
  assert.equal(sensitiveBag["x-webhook-signature"], REDACTED);
  assert.deepEqual(sensitiveBag.x_webhook_signature, [REDACTED]);

  // 5. Map, Set, Error, URL, URLSearchParams, Headers
  const mapInput = new Map([
    [AUTH_HDR, `${BEARER} secretToken99`],
    [nonKeywordSecret, "mapped-val"],
    ["safe", `with ${RK_LIVE}`],
  ]);
  const scrubbedMap = redactObject(mapInput);
  assert.ok(scrubbedMap instanceof Map);
  assert.equal(scrubbedMap.get(AUTH_HDR), REDACTED);
  assert.equal(scrubbedMap.get(REDACTED), "mapped-val");
  assert.equal(scrubbedMap.get("safe"), `with ${REDACTED}`);

  const setInput = new Set([SK_LIVE, "plain"]);
  const scrubbedSet = redactObject(setInput);
  assert.ok(scrubbedSet instanceof Set);
  assert.equal(scrubbedSet.has(SK_LIVE), false);
  assert.equal(scrubbedSet.has(REDACTED), true);
  assert.equal(scrubbedSet.has("plain"), true);

  const innerErr = new Error(`Cause ${WH_SECRET}`);
  const outerErr = new Error(`Outer ${SK_LIVE}`, { cause: innerErr });
  outerErr.code = RK_LIVE;
  outerErr.cookie = "sid=raw";
  const scrubbedErr = redactObject(outerErr);
  assert.equal(scrubbedErr.name, "Error");
  assert.ok(!scrubbedErr.message.includes(SK_LIVE));
  assert.ok(!String(scrubbedErr.stack).includes(SK_LIVE));
  assert.ok(!scrubbedErr.cause.message.includes(WH_SECRET));
  assert.equal(scrubbedErr.code, REDACTED);
  assert.equal(scrubbedErr.cookie, REDACTED);

  const urlOut = redactObject(new URL(`https://alice:pw123@example.com/hook?token=rawtok&k=1`));
  assert.ok(!String(urlOut).includes("pw123"));
  assert.ok(!String(urlOut).includes("rawtok"));

  const paramsOut = redactObject(new URLSearchParams(`api_key=rawkey&note=${SK_LIVE}`));
  assert.ok(paramsOut instanceof URLSearchParams);
  assert.equal(paramsOut.get("api_key"), REDACTED);
  assert.equal(paramsOut.get("note"), REDACTED);

  const hdrs = new Headers({ [AUTH_HDR]: `${BEARER} hdrsecret99`, "x-note": `hi ${SK_LIVE}` });
  const hdrsOut = redactObject(hdrs);
  assert.ok(hdrsOut instanceof Headers);
  assert.equal(hdrsOut.get(AUTH_HDR), REDACTED);
  assert.equal(hdrsOut.get("x-note"), `hi ${REDACTED}`);
});

test("[H2] Redacts quoted credentials under Authorization, subsequent quoted/bare tokens, and Digest/OAuth schemes with Zero-FP", () => {
  // 1. Short quoted first token & embedded spaces under Authorization:, preserving closing quote for JSON Zero-FP
  const shortQuoted = redactSecrets(`${AUTH_HDR}: Basic "ok"`);
  assert.equal(shortQuoted, `${AUTH_HDR}: Basic "${REDACTED}"`);
  assert.equal(redactSecrets(shortQuoted), shortQuoted);

  const spacedQuoted = redactSecrets(`${AUTH_HDR}: Basic "ok SECRET2"`);
  assert.ok(!spacedQuoted.includes("SECRET2"), `Leaked spaced quoted auth: ${spacedQuoted}`);
  assert.equal(spacedQuoted, `${AUTH_HDR}: Basic "${REDACTED}"`);

  const jsonQuoted = `{"${AUTH_HDR}": "Basic \\"ok SECRET2\\"", "currency": "USD"}`;
  const scrubbedJsonQuoted = redactSecrets(jsonQuoted);
  assert.ok(!scrubbedJsonQuoted.includes("SECRET2"), `Leaked JSON quoted auth: ${scrubbedJsonQuoted}`);
  const parsedJson = JSON.parse(scrubbedJsonQuoted);
  assert.equal(parsedJson.currency, "USD");
  assert.equal(parsedJson[AUTH_HDR], `Basic "${REDACTED}"`);

  // 2. Subsequent quoted or bare credential tokens after `,`/`;` without Authorization:, preserving JSON siblings
  const b1 = redactSecrets(`${BEARER} "SECRET1", "SECRET2"`);
  assert.ok(!b1.includes("SECRET1") && !b1.includes("SECRET2"), `Leaked Bearer pair: ${b1}`);
  const b2 = redactSecrets(`Basic "SECRET1", "SECRET2"`);
  assert.ok(!b2.includes("SECRET1") && !b2.includes("SECRET2"), `Leaked Basic pair: ${b2}`);
  const b3 = redactSecrets(`${BEARER} "ok", "SECRET2"`);
  assert.ok(!b3.includes("SECRET2"), `Leaked Bearer ok+SECRET2: ${b3}`);
  const b4 = redactSecrets(`${BEARER} "ok", SECRET2`);
  assert.ok(!b4.includes("SECRET2"), `Leaked Bearer ok+bare SECRET2: ${b4}`);

  const jsonSiblingSafe = `{"auth": "${BEARER} \\"SECRET1\\"", "currency": "USD"}`;
  const scrubbedSibling = redactSecrets(jsonSiblingSafe);
  assert.ok(!scrubbedSibling.includes("SECRET1"));
  assert.equal(JSON.parse(scrubbedSibling).currency, "USD");

  // 3. Digest & OAuth redaction + WWW-Authenticate: Digest Zero-FP
  const wwwDigest =
    'WWW-Authenticate: Digest realm="Paymos", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", qop="auth", algorithm="SHA-256"';
  assert.equal(redactSecrets(wwwDigest), wwwDigest);

  const authDigest = `${AUTH_HDR}: Digest username="alice", realm="Paymos", nonce="abc123", response="SECRET_HASH99"`;
  const scrubbedDigest = redactSecrets(authDigest);
  assert.ok(!scrubbedDigest.includes("SECRET_HASH99"), `Leaked Digest response: ${scrubbedDigest}`);
  assert.ok(!scrubbedDigest.includes("alice"), `Leaked Digest username: ${scrubbedDigest}`);

  const bareDigestCred = `Digest username="alice", response="SECRET_HASH99"`;
  assert.ok(!redactSecrets(bareDigestCred).includes("SECRET_HASH99"));

  const authOauth = `${AUTH_HDR}: OAuth oauth_consumer_key="ck1", oauth_token="OAUTH_SECRET99", oauth_signature="SIG99"`;
  const scrubbedOauth = redactSecrets(authOauth);
  assert.ok(!scrubbedOauth.includes("OAUTH_SECRET99") && !scrubbedOauth.includes("SIG99"));

  const bareOauthParam = `OAuth oauth_token="OAUTH_SECRET99", oauth_signature="SIG99"`;
  assert.ok(!redactSecrets(bareOauthParam).includes("OAUTH_SECRET99"));

  // Zero-FP on normal prose mentioning digest or OAuth
  const prose = "SHA-256 digest verification and OAuth provider flow passed";
  assert.equal(redactSecrets(prose), prose);
});

test("[L1] isCleanAllowingWidgetToken allows WGT_.abc123 while still rejecting embedded real secrets", () => {
  assert.equal(isCleanAllowingWidgetToken("WGT_.abc123"), true);
  assert.equal(isCleanAllowingWidgetToken("WGT_order-1"), true);
  assert.equal(isCleanAllowingWidgetToken(`WGT_.${SK_LIVE}`), false);
});

test("[R2-H1] Embedded 2-byte ESC inside CSI collapses cleanly in redactSecrets, scrubControlChars, and sanitizeForDisplay in O(N)", () => {
  const cases = [
    "sk_te\x1b[3\x1bM1mst_SECRET99",
    "sk_te\x1b[3\x1b71mst_SECRET99",
    "sk_te\x1b[3\x1b\x1b[0mM1mst_SECRET99",
  ];
  for (const input of cases) {
    const scrubbed = scrubControlChars(input);
    assert.equal(scrubbed, "sk_test_SECRET99", `Expected clean collapse for ${JSON.stringify(input)}, got ${JSON.stringify(scrubbed)}`);
    assert.ok(!scrubbed.includes("[31m"));

    const redacted = redactSecrets(input);
    assert.ok(!redacted.includes("SECRET99"), `Leaked SECRET99 in redactSecrets: ${JSON.stringify(redacted)}`);
    assert.ok(!redacted.includes("[31m"), `Residue [31m in redactSecrets: ${JSON.stringify(redacted)}`);

    const disp = sanitizeForDisplay(input);
    assert.equal(disp, REDACTED, `Expected exact REDACTED in sanitizeForDisplay for ${JSON.stringify(input)}, got ${JSON.stringify(disp)}`);
  }

  // Strictly O(N) on 20k embedded-2-byte-ESC CSI floods
  const floods = [
    "\x1b[3;\x1bM".repeat(20_000) + "x",
    "\x1b[3;\x1bM".repeat(20_000) + "1m",
    "\x1b[3;\x1b\x1b[0mM".repeat(20_000) + "x",
  ];
  for (const flood of floods) {
    const t0 = performance.now();
    scrubControlChars(flood);
    redactSecrets(flood);
    const dt = performance.now() - t0;
    assert.ok(dt < 3_000, `20k embedded-ESC CSI flood took ${dt.toFixed(1)}ms`);
  }
});

test("[R2-H2] VT500-aborted Control Strings (DCS/OSC/APC) & aborted CSI redact cleanly while preserving inner secrets in O(N)", () => {
  const cases = [
    "sk_te\x1bPfoo\x1b[0mst_SECRET99",
    "sk_te\x1b]0;foo\x1b[0mst_SECRET99",
    "sk_te\x1b_foo\x1b[0mst_SECRET99",
    "sk_te\x1bPfoo\x1bMst_SECRET99",
    "sk_te\x1bPfoo\x18st_SECRET99",
    "sk_te\x1bPfoo\x1ast_SECRET99",
    "sk_te\x1b[3\x1b[0mst_SECRET99",
    "sk_te\x1b[3\x18st_SECRET99",
  ];
  for (const input of cases) {
    const scrubbed = scrubControlChars(input);
    assert.equal(scrubbed, "sk_test_SECRET99", `Expected clean VT500 abort for ${JSON.stringify(input)}, got ${JSON.stringify(scrubbed)}`);

    const redacted = redactSecrets(input);
    assert.ok(!redacted.includes("SECRET99"), `Leaked SECRET99 in redactSecrets for ${JSON.stringify(input)}: ${JSON.stringify(redacted)}`);

    const disp = sanitizeForDisplay(input);
    assert.equal(disp, REDACTED, `Expected exact REDACTED in sanitizeForDisplay for ${JSON.stringify(input)}, got ${JSON.stringify(disp)}`);
  }

  // Inner secrets inside VT500-aborted control strings are still redacted cleanly
  const innerSecret = `\x1b]0;${SK_LIVE}\x1b[0m`;
  const redInner = redactSecrets(innerSecret);
  assert.ok(!redInner.includes(SK_LIVE), `Leaked inner secret in redactSecrets: ${JSON.stringify(redInner)}`);
  assert.ok(redInner.includes(REDACTED));
  const dispInner = sanitizeForDisplay(innerSecret);
  assert.ok(!dispInner.includes(SK_LIVE));

  // Strictly O(N) monotonic watermarks on 20k VT500-aborted control-string floods
  const floods = [
    "\x1bPfoo\x1b[0m".repeat(20_000),
    "\x1b]0;foo\x1b[0m".repeat(20_000),
    "\x1bPfoo\x18".repeat(20_000),
    "\x1b[3\x1b[0m".repeat(20_000),
  ];
  for (const flood of floods) {
    const t0 = performance.now();
    scrubControlChars(flood);
    redactSecrets(flood);
    const dt = performance.now() - t0;
    assert.ok(dt < 3_000, `20k VT500-aborted flood took ${dt.toFixed(1)}ms`);
  }
});
