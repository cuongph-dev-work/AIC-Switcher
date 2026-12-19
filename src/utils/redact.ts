const WINDOWS_USERS_ANCHOR_REGEX = /users(?:\\{1,2}|\/)/gi;
const WINDOWS_USERS_BACK_STOP_CHARS = new Set([
  "\r",
  "\n",
  "\t",
  '"',
  "'",
  "`",
  ";",
  "<",
  ">",
  "|",
  "*",
  "=",
  ",",
]);
const WINDOWS_PATH_HARD_STOP_CHARS = new Set([
  '"',
  "`",
  ";",
  "<",
  ">",
  "|",
  "?",
  "*",
  ":",
  "[",
  "]",
  "{",
  "}",
]);

const PEM_BEGIN_MARKER = "-----BEGIN ";
const PEM_END_MARKER = "-----END ";
const PEM_DASHES = "-----";
const PEM_BEGIN_WORD = "begin ";
const PEM_DASH_CHAR = "-";
const NEWLINE_CHAR = "\n";
const BACKSLASH_CHAR = "\\";

const PEM_BEGIN_REGEX = new RegExp(PEM_BEGIN_MARKER, "gi");
const PEM_END_REGEX = new RegExp(PEM_END_MARKER, "gi");

const PROXY_KEY_PREFIX = "aisw_";
const AUTHORIZATION_SUFFIX = "authorization";

const REDACT_MARKER = "[REDACTED]";
const REDACT_PEM_MARKER = "[REDACTED_PEM]";
const REDACT_KEY_MARKER = "[REDACTED_KEY]";
const PRESERVED_MARKER_SET: ReadonlySet<string> = new Set([
  REDACT_PEM_MARKER,
  REDACT_KEY_MARKER,
  REDACT_MARKER,
]);

const STANDALONE_AUTH_SCHEMES = ["bearer", "basic"] as const;
const ASCII_UPPER_A = "A".charCodeAt(0);
const ASCII_UPPER_Z = "Z".charCodeAt(0);
const ASCII_CASE_OFFSET = "a".charCodeAt(0) - ASCII_UPPER_A;
const STANDALONE_AUTH_FIRST_CHARS = new Set(
  STANDALONE_AUTH_SCHEMES.flatMap((scheme) => [
    scheme[0],
    scheme[0].toUpperCase(),
  ]),
);
const DECODED_JSON_KEY_NAMESPACE_REGEX = /^[A-Za-z0-9_./:-]+$/;
const KEY_VALUE_SEPARATORS = new Set(["=", ":"]);
const HORIZONTAL_WS = new Set([" ", "\t"]);
const INLINE_WS_CHARS = new Set([" ", "\t", "\v", "\f"]);
const LINE_BREAK_CHARS = new Set(["\n", "\r"]);
const ALL_WS_CHARS = new Set([" ", "\t", "\n", "\r", "\v", "\f"]);
const PLAIN_QUOTE_CHARS = new Set(['"', "'", "`"]);
const ESCAPABLE_QUOTE_CHARS = new Set(['"', "'"]);
const TOKEN_STOP_CHARS = new Set(["&", ",", ";", '"', "'", "`", ")", "}", "]"]);
const STRUCTURAL_WS_CHARS: ReadonlySet<string> = new Set([
  " ",
  "\t",
  ",",
  "}",
  "]",
  ";",
]);
const ESCAPED_TAB_LETTERS: ReadonlySet<string> = new Set(["t"]);
const ESCAPED_LINE_BREAK_LETTERS: ReadonlySet<string> = new Set(["n", "r"]);
const ALL_ESCAPED_WS_LETTERS: ReadonlySet<string> = new Set(["n", "r", "t"]);
const CONTAINER_DELIM_CHARS: ReadonlySet<string> = new Set([
  ",",
  "]",
  "}",
  ":",
  ";",
  "\r",
  "\n",
]);
const STRICT_JSON_CONTAINER_DELIMS: ReadonlySet<string> = new Set([
  ",",
  "]",
  "}",
  ":",
]);
const NEXT_REDACTION_NAMESPACE_SEPS: ReadonlySet<string> = new Set([".", "/", ":"]);
const URI_AUTH_STOP_CHARS: ReadonlySet<string> = new Set([
  "/",
  "?",
  "#",
  '"',
  "'",
  "`",
  "<",
  ">",
  "\\",
  " ",
  "\t",
  "\r",
  "\n",
]);
const CLOSING_DOUBLE_QUOTE_BOUNDARY_CHARS = new Set([
  ",",
  "}",
  "]",
  ")",
  ";",
  ".",
  "!",
  "?",
  "&",
  "|",
  "+",
  "/",
  "'",
  ">",
]);
const OPENING_DOUBLE_QUOTE_DELIMS = new Set([
  ":",
  ",",
  "[",
  "=",
  "(",
  ";",
  "{",
  "}",
  "]",
  ")",
]);
const STRICT_JSON_STRING_START_DELIMS = new Set([":", ",", "[", "=", "("]);

const IDENT_CHAR_REGEX = /^[a-zA-Z0-9_]$/;
const ASCII_ALPHA_REGEX = /^[a-zA-Z]$/;
const AUTH_SCHEME_TCHAR_REGEX = /^[a-zA-Z0-9._+-]+$/;

const MAX_CUSTOM_AUTH_SCHEME_LEN = 24;
const MAX_ESCAPED_QUOTE_BS = 7;
const MAX_JSON_STRING_DEPTH = 12;
const MAX_ENCLOSING_QUOTE_DEPTH = 16;
const MAX_CONTAINER_STACK_DEPTH = 16;
const MAX_EMBEDDED_JSON_CONTAINER_BYTES = 512;
const MAX_JSON_ARRAY_TAIL_BYTES = 512;
const MAX_JSON_ARRAY_TAIL_ELEMS = 32;
const MAX_JSON_TAIL_STEPS = 16;
const MAX_JSON_KEY_SCAN_LEN = 128;
const MAX_JSON_NUMBER_LEN = 32;
const MAX_NEXT_REDACTION_WRAPPER_SKIP = 8;
const MAX_KEY_NAMESPACE_SCAN_LEN = 64;
const MAX_NEXT_REDACTION_WS_SKIP = 8;
const BARE_TOKEN_PREFIX_MIN_SUFFIX: ReadonlyArray<readonly [string, number, boolean]> = [
  ["github_pat_", 12, false],
  ["ghp_", 12, false],
  ["gho_", 12, false],
  ["ghu_", 12, false],
  ["ghs_", 12, false],
  ["sk-", 12, true],
  ["ya29.", 8, true],
];

const NON_SECRET_COMPACT = new Set<string>([
  "maxtoken",
  "tokencount",
  "nonsecret",
  "publickey",
  "cachekey",
  "promptcachekey",
  "idempotencykey",
  "keyid",
  "secrettype",
]);

const SECRET_EXACT_COMPACT = new Set<string>([
  "authorization",
  "proxyauthorization",
  "password",
  "passwd",
  "secret",
  "token",
  "apikey",
  "authkey",
  "secretkey",
  "privatekey",
  "accesskey",
  "clientsecret",
  "accesstoken",
  "refreshtoken",
  "idtoken",
  "authtoken",
  "xapikey",
  "xauthtoken",
  "xaccesstoken",
  "xsecretkey",
  "apisecret",
  "cookie",
  "setcookie",
]);

const SECRET_KEY_SUFFIXES = [
  "_token",
  "-token",
  "_secret",
  "-secret",
  "_password",
  "-password",
  "_passwd",
  "-passwd",
  "_api_key",
  "-api-key",
  "_apikey",
  "-apikey",
  "_auth_key",
  "-auth-key",
  "_authkey",
  "-authkey",
  "_secret_key",
  "-secret-key",
  "_secretkey",
  "-secretkey",
  "_private_key",
  "-private-key",
  "_privatekey",
  "-privatekey",
  "_access_key",
  "-access-key",
  "_accesskey",
  "-accesskey",
  "_authorization",
  "-authorization",
  "_cookie",
  "-cookie",
] as const;

const KNOWN_AUTH_SCHEMES = new Set<string>([
  "bearer",
  "basic",
  "token",
  "apikey",
  "api-key",
  "dpop",
  "digest",
  "oauth",
  "oauth2",
  "oauth2.0",
  "negotiate",
  "ntlm",
]);

type SensitiveKeyKind = "none" | "quoted_only" | "secret";

const CAMEL_SECRET_SUFFIXES = [
  "Token",
  "TOKEN",
  "Secret",
  "SECRET",
  "Password",
  "PASSWORD",
  "Passwd",
  "PASSWD",
  "ApiKey",
  "APIKey",
  "APIKEY",
  "AuthKey",
  "AUTHKey",
  "AUTHKEY",
  "SecretKey",
  "SECRETKey",
  "SECRETKEY",
  "PrivateKey",
  "PRIVATEKey",
  "PRIVATEKEY",
  "AccessKey",
  "ACCESSKey",
  "ACCESSKEY",
  "Authorization",
  "AUTHORIZATION",
  "Cookie",
  "COOKIE",
  "SetCookie",
  "SETCookie",
  "SETCOOKIE",
] as const;

interface QuoteState {
  q: string;
  escapeLen: number;
  stackDepth: number | null;
}

interface EnclosingQuote {
  q: string;
  depth: number;
}

interface ValueSpan {
  valStart: number;
  valEnd: number;
  nextI: number;
}

interface ScanStepResult {
  emitted: string;
  nextIndex: number;
  popKeyQuote?: boolean;
  preserveCtx?: boolean;
}

const SLOT_DQ_D0 = 0;
const SLOT_SQ_D0 = 1;
const SLOT_BT_D0 = 2;
const SLOT_DQ_D1 = 3;
const SLOT_SQ_D1 = 4;
const SLOT_DQ_D3 = 5;
const SLOT_SQ_D3 = 6;
const SLOT_DQ_D7 = 7;
const SLOT_SQ_D7 = 8;

const LINE_PARITY_SLOT_INDICES = [
  SLOT_DQ_D0,
  SLOT_SQ_D0,
  SLOT_BT_D0,
  SLOT_DQ_D1,
  SLOT_SQ_D1,
  SLOT_DQ_D3,
  SLOT_SQ_D3,
  SLOT_DQ_D7,
  SLOT_SQ_D7,
] as const;

type LineParitySlotIndex = (typeof LINE_PARITY_SLOT_INDICES)[number];

interface SqLineDecision {
  readonly pos: number;
  readonly suppress: boolean;
}

interface SqLineParityCache {
  readonly start: number;
  readonly lineEnd: number;
  readonly decisions: readonly SqLineDecision[];
}

type LineQuoteDecisionSlots = Record<
  LineParitySlotIndex,
  SqLineParityCache | null
>;

function createEmptyLineQuoteDecisionSlots(): LineQuoteDecisionSlots {
  return {
    [SLOT_DQ_D0]: null,
    [SLOT_SQ_D0]: null,
    [SLOT_BT_D0]: null,
    [SLOT_DQ_D1]: null,
    [SLOT_SQ_D1]: null,
    [SLOT_DQ_D3]: null,
    [SLOT_SQ_D3]: null,
    [SLOT_DQ_D7]: null,
    [SLOT_SQ_D7]: null,
  };
}

function copyLineQuoteDecisionSlots(
  dst: LineQuoteDecisionSlots,
  src: LineQuoteDecisionSlots,
): void {
  for (const idx of LINE_PARITY_SLOT_INDICES) {
    dst[idx] = src[idx];
  }
}

interface ScanContext {
  openQuote: QuoteState | null;
  lineQuoteDecisions: LineQuoteDecisionSlots;
  unclosedBeforeNlMask: number;
  quoteStack: EnclosingQuote[];
  containerStack: ContainerFrame[];
  trailingBackslashes: number;
  noUnescapedQuoteState: { start: number };
  multilineFailBudget: { remaining: number };
  multilineQuoteScanBudget: { remaining: number };
  multilineQuoteClosePos: (number | null)[];
  singleLineFailBudget: { remaining: number };
}

function createScanContext(len: number): ScanContext {
  return {
    openQuote: null,
    lineQuoteDecisions: createEmptyLineQuoteDecisionSlots(),
    unclosedBeforeNlMask: 0,
    quoteStack: [],
    containerStack: [],
    trailingBackslashes: 0,
    noUnescapedQuoteState: { start: -1 },
    multilineFailBudget: { remaining: len * 2 },
    multilineQuoteScanBudget: { remaining: len * 4 },
    multilineQuoteClosePos: new Array<number | null>(
      MAX_ENCLOSING_QUOTE_DEPTH,
    ).fill(null),
    singleLineFailBudget: { remaining: len * 2 },
  };
}

function clearQuoteCloseCacheFrom(
  cache: (number | null)[],
  from: number,
): void {
  const start = Math.max(0, Math.min(from, cache.length));
  for (let idx = start; idx < cache.length; idx += 1) {
    cache[idx] = null;
  }
}

function isIdentChar(ch: string | undefined): boolean {
  return ch !== undefined && IDENT_CHAR_REGEX.test(ch);
}

function isAsciiAlnumChar(ch: string | undefined): boolean {
  if (ch === undefined) return false;
  const code = ch.charCodeAt(0);
  return (
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    (code >= 48 && code <= 57)
  );
}

function countTrailingBackslashes(
  input: string,
  i: number,
  minStart = 0,
): number {
  const floor = Math.max(0, minStart);
  let bs = 0;
  let k = i;
  while (k > floor && input[k - 1] === BACKSLASH_CHAR) {
    bs += 1;
    k -= 1;
  }
  return bs;
}

function hasAnyEscapedWsBefore(input: string, i: number): boolean {
  if (i < 2) return false;
  return (
    ALL_ESCAPED_WS_LETTERS.has(input[i - 1]) &&
    countTrailingBackslashes(input, i - 1) >= 1
  );
}

function hasDoubleEscapedWsBefore(input: string, i: number): boolean {
  if (i < 3) return false;
  if (!ALL_ESCAPED_WS_LETTERS.has(input[i - 1])) return false;
  const bs = countTrailingBackslashes(input, i - 1);
  return bs >= 2 && bs % 2 === 0;
}

function isKeyBoundaryChar(ch: string | undefined): boolean {
  return !isIdentChar(ch) && ch !== PEM_DASH_CHAR;
}

function skipHorizontalWs(input: string, pos: number): number {
  let cursor = pos;
  while (cursor < input.length && HORIZONTAL_WS.has(input[cursor])) {
    cursor += 1;
  }
  return cursor;
}

function isInlineWsChar(ch: string): boolean {
  return INLINE_WS_CHARS.has(ch);
}

function skipInlineWs(input: string, pos: number): number {
  let cursor = pos;
  while (cursor < input.length && isInlineWsChar(input[cursor])) {
    cursor += 1;
  }
  return cursor;
}

function countLeadingBackslashes(
  input: string,
  pos: number,
  limit = input.length,
): number {
  let runEnd = pos;
  while (runEnd < limit && input[runEnd] === BACKSLASH_CHAR) {
    runEnd += 1;
  }
  return runEnd - pos;
}

function escapedWsSeqLenAt(
  input: string,
  pos: number,
  letters: ReadonlySet<string>,
  limit = input.length,
): number {
  if (pos >= limit || input[pos] !== BACKSLASH_CHAR) {
    return 0;
  }
  const k = countLeadingBackslashes(input, pos, limit);
  if (pos + k >= limit || !letters.has(input[pos + k])) {
    return 0;
  }
  return k + 1;
}

function escapedTabLenAt(input: string, pos: number): number {
  return escapedWsSeqLenAt(input, pos, ESCAPED_TAB_LETTERS);
}

function escapedLineBreakLenAt(input: string, pos: number): number {
  return escapedWsSeqLenAt(input, pos, ESCAPED_LINE_BREAK_LETTERS);
}

function skipWsAndEscapedTabs(
  input: string,
  pos: number,
  allowNewlines: boolean,
  allowEvenTab: boolean,
  maxSteps = input.length,
): number {
  let cursor = pos;
  let steps = 0;
  while (cursor < input.length && steps < maxSteps) {
    const ch = input[cursor];
    if (allowNewlines ? ALL_WS_CHARS.has(ch) : isInlineWsChar(ch)) {
      cursor += 1;
      steps += 1;
      continue;
    }
    const tabLen = escapedTabLenAt(input, cursor);
    if (tabLen > 0 && (allowEvenTab || (tabLen - 1) % 2 === 1)) {
      cursor += tabLen;
      steps += 1;
      continue;
    }
    break;
  }
  return cursor;
}

function escapedQuoteDepth(k: number): number {
  let ones = 0;
  let n = k;
  while ((n & 1) === 1 && ones < 4) {
    ones += 1;
    n >>>= 1;
  }
  return (1 << ones) - 1;
}

function quoteDepthFromBackslashes(q: string, bs: number): number | null {
  if (!PLAIN_QUOTE_CHARS.has(q)) {
    return null;
  }
  if (q === "`") {
    return bs % 2 === 0 ? 0 : null;
  }
  const d = escapedQuoteDepth(bs);
  return d <= MAX_ESCAPED_QUOTE_BS ? d : null;
}

function skipAllWs(input: string, pos: number): number {
  let cursor = pos;
  while (cursor < input.length && ALL_WS_CHARS.has(input[cursor])) {
    cursor += 1;
  }
  return cursor;
}

function isBase64UrlChar(ch: string | undefined): boolean {
  if (ch === undefined) return false;
  const code = ch.charCodeAt(0);
  return (
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    (code >= 48 && code <= 57) ||
    ch === "-" ||
    ch === "_"
  );
}

function isAsciiWhitespace(ch: string | undefined): boolean {
  return ch !== undefined && (HORIZONTAL_WS.has(ch) || LINE_BREAK_CHARS.has(ch));
}

function isClosingDoubleQuoteBoundary(input: string, index: number): boolean {
  if (index >= input.length) return true;
  const ch = input[index];
  return isAsciiWhitespace(ch) || CLOSING_DOUBLE_QUOTE_BOUNDARY_CHARS.has(ch);
}

function getLineIndent(input: string, pos: number): number {
  let lineStart = pos;
  while (lineStart > 0 && !LINE_BREAK_CHARS.has(input[lineStart - 1])) {
    lineStart -= 1;
  }
  const contentStart = skipHorizontalWs(input, lineStart);
  return contentStart - lineStart;
}

function advanceSingleLineBreak(input: string, pos: number): number {
  if (pos >= input.length) return pos;
  if (input[pos] === "\r" && pos + 1 < input.length && input[pos + 1] === "\n") {
    return pos + 2;
  }
  return LINE_BREAK_CHARS.has(input[pos]) ? pos + 1 : pos;
}

function scanHeaderNameEnd(input: string, pos: number): number {
  if (pos >= input.length || !ASCII_ALPHA_REGEX.test(input[pos])) {
    return -1;
  }
  let end = pos + 1;
  while (
    end < input.length &&
    (isIdentChar(input[end]) || input[end] === PEM_DASH_CHAR)
  ) {
    end += 1;
  }
  return end < input.length && input[end] === ":" ? end : -1;
}

function looksLikeUnquotedHeaderLine(input: string, pos: number): boolean {
  const end = scanHeaderNameEnd(input, pos);
  if (end < 0) {
    return false;
  }
  const after = end + 1;
  return (
    after >= input.length ||
    HORIZONTAL_WS.has(input[after]) ||
    LINE_BREAK_CHARS.has(input[after])
  );
}

function isDanglingEmptySensitiveHeader(input: string, pos: number): boolean {
  const end = scanHeaderNameEnd(input, pos);
  if (end < 0) {
    return false;
  }
  const afterWs = skipInlineWs(input, end + 1);
  return (
    classifySensitiveKey(input.slice(pos, end)) !== "none" &&
    (afterWs >= input.length || LINE_BREAK_CHARS.has(input[afterWs]))
  );
}

function isCookieContinuationLine(
  input: string,
  lineStart: number,
  cookieLineIndent: number,
): boolean {
  if (lineStart >= input.length) return false;
  const contentStart = skipHorizontalWs(input, lineStart);
  if (
    contentStart <= lineStart ||
    contentStart >= input.length ||
    LINE_BREAK_CHARS.has(input[contentStart]) ||
    isDanglingEmptySensitiveHeader(input, contentStart)
  ) {
    return false;
  }
  return (
    contentStart - lineStart > cookieLineIndent ||
    !looksLikeUnquotedHeaderLine(input, contentStart)
  );
}

function findCookieValueStart(
  input: string,
  afterSepPos: number,
  indentAnchor: number,
): number {
  const inlineWsPos = skipHorizontalWs(input, afterSepPos);
  if (inlineWsPos < input.length && !LINE_BREAK_CHARS.has(input[inlineWsPos])) {
    return inlineWsPos;
  }
  if (inlineWsPos < input.length && LINE_BREAK_CHARS.has(input[inlineWsPos])) {
    const nextLine = advanceSingleLineBreak(input, inlineWsPos);
    if (
      isCookieContinuationLine(input, nextLine, getLineIndent(input, indentAnchor))
    ) {
      return skipHorizontalWs(input, nextLine);
    }
  }
  return -1;
}

function hasEnclosingQuote(
  enclosingQuotes: readonly EnclosingQuote[],
  q: string,
  depth: number,
): boolean {
  return enclosingQuotes.some(
    (item) => item.q === q && item.depth === depth,
  );
}

function stepCookieBackslash(
  input: string,
  pos: number,
  enclosingQuotes: readonly EnclosingQuote[],
): number | null {
  const k = countLeadingBackslashes(input, pos);
  const afterBs = pos + k;
  if (afterBs >= input.length) {
    return afterBs;
  }
  const nextCh = input[afterBs];
  if (nextCh === "n" || nextCh === "r") {
    return null;
  }
  if (k % 2 === 1 && ESCAPABLE_QUOTE_CHARS.has(nextCh)) {
    const depth = quoteDepthFromBackslashes(nextCh, k);
    if (depth !== null && hasEnclosingQuote(enclosingQuotes, nextCh, depth)) {
      return null;
    }
    return afterBs + 1;
  }
  return afterBs;
}

function scanCookieSingleLineEnd(
  input: string,
  start: number,
  enclosingQuotes: readonly EnclosingQuote[],
): number {
  let end = start;
  while (end < input.length && !LINE_BREAK_CHARS.has(input[end])) {
    const ch = input[end];
    if (ch !== BACKSLASH_CHAR) {
      if (
        PLAIN_QUOTE_CHARS.has(ch) &&
        hasEnclosingQuote(enclosingQuotes, ch, 0)
      ) {
        return end;
      }
      end += 1;
      continue;
    }
    const next = stepCookieBackslash(input, end, enclosingQuotes);
    if (next === null) {
      return end;
    }
    end = next;
  }
  return end;
}

function scanCookieHeaderSpanEnd(
  input: string,
  start: number,
  indentAnchor: number,
  enclosingQuotes: readonly EnclosingQuote[],
): number {
  let end = scanCookieSingleLineEnd(input, start, enclosingQuotes);
  let cookieLineIndent: number | undefined;
  while (end < input.length && LINE_BREAK_CHARS.has(input[end])) {
    const indent = (cookieLineIndent ??= getLineIndent(input, indentAnchor));
    const nextLine = advanceSingleLineBreak(input, end);
    if (!isCookieContinuationLine(input, nextLine, indent)) {
      break;
    }
    end = scanCookieSingleLineEnd(
      input,
      skipHorizontalWs(input, nextLine),
      [],
    );
  }
  while (end > start && isInlineWsChar(input[end - 1])) {
    end -= 1;
  }
  return end;
}

interface ContainerFrame {
  ch: string;
  quoteDepth: number;
}

function skipJsonWs(
  input: string,
  pos: number,
  allowNewlines = true,
  limit = input.length,
): number {
  let cursor = pos;
  while (cursor < limit) {
    const ch = input[cursor];
    if (isInlineWsChar(ch) || (allowNewlines && LINE_BREAK_CHARS.has(ch))) {
      cursor += 1;
      continue;
    }
    const seqLen = escapedWsSeqLenAt(
      input,
      cursor,
      ALL_ESCAPED_WS_LETTERS,
      limit,
    );
    if (seqLen > 0 && cursor + seqLen <= limit) {
      cursor += seqLen;
      continue;
    }
    break;
  }
  return cursor;
}

function skipJsonInlineWs(input: string, pos: number): number {
  return skipJsonWs(input, pos, false);
}

function skipStructuralWs(
  input: string,
  start: number,
  allowNewlines: boolean,
): number {
  let cursor = start;
  while (cursor < input.length) {
    if (
      STRUCTURAL_WS_CHARS.has(input[cursor]) ||
      (allowNewlines && LINE_BREAK_CHARS.has(input[cursor]))
    ) {
      cursor += 1;
      continue;
    }
    const seqLen = escapedWsSeqLenAt(input, cursor, ALL_ESCAPED_WS_LETTERS);
    if (seqLen > 0) {
      cursor += seqLen;
      continue;
    }
    break;
  }
  return cursor;
}

function nextQuotesContinueContainer(
  input: string,
  start: number,
  opener: QuoteOpener,
  allowNewlines: boolean,
): boolean {
  const limit = Math.min(input.length, start + MAX_JSON_ARRAY_TAIL_BYTES);
  let p = start;
  for (let count = 0; count < MAX_JSON_ARRAY_TAIL_ELEMS; count += 1) {
    const next = skipJsonStringAt(input, p, opener.depth, opener.q, limit);
    if (next === null) {
      return false;
    }
    const afterWs = skipJsonWs(input, next, allowNewlines, limit);
    if (
      afterWs < limit &&
      (STRICT_JSON_CONTAINER_DELIMS.has(input[afterWs]) ||
        input[afterWs] === ";")
    ) {
      return true;
    }
    if (afterWs <= p || afterWs >= limit) {
      return false;
    }
    p = afterWs;
  }
  return false;
}

function matchStructuralQuotedStringAt(
  input: string,
  p: number,
  opener: QuoteOpener,
  sameInEnclosing: boolean,
  allowNewlines = false,
): number | null {
  const cursor = skipStructuralWs(
    input,
    p + opener.openLen,
    allowNewlines && !sameInEnclosing,
  );
  const closeOpener = detectQuoteOpenerAt(input, cursor);
  if (
    !closeOpener ||
    closeOpener.depth !== opener.depth ||
    closeOpener.q !== opener.q
  ) {
    return null;
  }
  const after = cursor + closeOpener.openLen;
  const nextNonWs = allowNewlines
    ? skipJsonWs(input, after)
    : skipJsonInlineWs(input, after);
  let semiContinuesContainer = false;
  if (nextNonWs < input.length && input[nextNonWs] === ";") {
    const afterSemi = skipJsonInlineWs(input, nextNonWs + 1);
    const semiQuote = detectQuoteOpenerAt(input, afterSemi);
    semiContinuesContainer =
      (afterSemi < input.length &&
        (input[afterSemi] === "]" || input[afterSemi] === "}")) ||
      (semiQuote !== null &&
        semiQuote.depth === opener.depth &&
        semiQuote.q === opener.q);
  }
  const hasValidDelim =
    semiContinuesContainer ||
    (sameInEnclosing
      ? (nextNonWs < input.length &&
          STRICT_JSON_CONTAINER_DELIMS.has(input[nextNonWs])) ||
        nextQuotesContinueContainer(input, nextNonWs, opener, allowNewlines)
      : nextNonWs >= input.length ||
        STRICT_JSON_CONTAINER_DELIMS.has(input[nextNonWs]) ||
        LINE_BREAK_CHARS.has(input[nextNonWs]));
  return hasValidDelim ? after : null;
}

type ContainerStep =
  | { kind: "next"; pos: number; unclosedQuote: boolean }
  | { kind: "cut"; cut: number };

function stepContainerQuoteOrBs(
  input: string,
  pos: number,
  enclosingQuotes: readonly EnclosingQuote[],
  allowNewlines = false,
): ContainerStep | null {
  const opener = detectQuoteOpenerAt(input, pos);
  if (opener) {
    const quoted = parseQuotedValueSpan(
      input,
      pos,
      enclosingQuotes,
      [],
      false,
      allowNewlines,
    );
    if (quoted) {
      return {
        kind: "next",
        pos: quoted.nextI > pos ? quoted.nextI : pos + 1,
        unclosedQuote: false,
      };
    }
    const sameInEnclosing = hasEnclosingQuote(
      enclosingQuotes,
      opener.q,
      opener.depth,
    );
    const emptyEnd = matchStructuralQuotedStringAt(
      input,
      pos,
      opener,
      sameInEnclosing,
      allowNewlines,
    );
    if (emptyEnd !== null) {
      return { kind: "next", pos: emptyEnd, unclosedQuote: false };
    }
    if (sameInEnclosing) {
      return {
        kind: "cut",
        cut: pos + Math.max(0, opener.openLen - 1 - opener.depth),
      };
    }
    return { kind: "next", pos: pos + opener.openLen, unclosedQuote: true };
  }
  if (input[pos] === BACKSLASH_CHAR) {
    return {
      kind: "next",
      pos: pos + countLeadingBackslashes(input, pos),
      unclosedQuote: false,
    };
  }
  return null;
}

interface ContainerScanState {
  stack: string[];
  overflowDepth: number;
  trackParens?: boolean;
  sawUnclosedQuote?: boolean;
}

function cloneContainerScanState(state: ContainerScanState): ContainerScanState {
  return {
    stack: state.stack.slice(),
    overflowDepth: state.overflowDepth,
    trackParens: state.trackParens,
    sawUnclosedQuote: state.sawUnclosedQuote,
  };
}

function pushContainerOpener(state: ContainerScanState, opener: string): void {
  if (state.stack.length < MAX_CONTAINER_STACK_DEPTH) {
    state.stack.push(opener);
  } else {
    state.overflowDepth += 1;
  }
}

function isContainerScanEmpty(state: ContainerScanState): boolean {
  return state.stack.length === 0 && state.overflowDepth === 0;
}

function closeContainerBracket(
  state: ContainerScanState,
  closing: string,
): { done: boolean; balanced: boolean } {
  if (state.overflowDepth > 0) {
    state.overflowDepth -= 1;
    return { done: false, balanced: false };
  }
  if (state.stack.length === 0) {
    return { done: true, balanced: false };
  }
  let openCh: string;
  if (closing === "]") {
    openCh = "[";
  } else if (closing === "}") {
    openCh = "{";
  } else if (closing === ")") {
    openCh = "(";
  } else {
    return { done: false, balanced: false };
  }
  if (state.stack[state.stack.length - 1] === openCh) {
    state.stack.pop();
    if (state.stack.length === 0) {
      return { done: true, balanced: true };
    }
  }
  return { done: false, balanced: false };
}

function continueContainerScan(
  input: string,
  startPos: number,
  enclosingQuotes: readonly EnclosingQuote[],
  allowNewlines: boolean,
  limit: number,
  state: ContainerScanState,
): { end: number; balanced: boolean } {
  const endLimit = Math.min(input.length, limit);
  const bounded = endLimit < input.length ? input.slice(0, endLimit) : input;
  let cursor = startPos;
  while (
    cursor < bounded.length &&
    (allowNewlines || !LINE_BREAK_CHARS.has(bounded[cursor]))
  ) {
    const step = stepContainerQuoteOrBs(
      bounded,
      cursor,
      enclosingQuotes,
      allowNewlines,
    );
    if (step) {
      if (step.kind === "cut") {
        state.sawUnclosedQuote = true;
        return { end: step.cut, balanced: false };
      }
      if (step.unclosedQuote) {
        state.sawUnclosedQuote = true;
      }
      cursor = step.pos;
      continue;
    }
    const ch = bounded[cursor];
    if (
      ch === "[" ||
      ch === "{" ||
      (state.trackParens === true && ch === "(")
    ) {
      pushContainerOpener(state, ch);
    } else if (
      ch === "]" ||
      ch === "}" ||
      (state.trackParens === true && ch === ")")
    ) {
      const closed = closeContainerBracket(state, ch);
      if (closed.done) {
        return {
          end: closed.balanced ? cursor + 1 : cursor,
          balanced: closed.balanced,
        };
      }
    }
    cursor += 1;
  }

  return {
    end: cursor,
    balanced: isContainerScanEmpty(state),
  };
}

function scanContainerEnd(
  input: string,
  startPos: number,
  enclosingQuotes: readonly EnclosingQuote[],
  allowNewlines = false,
  limit = input.length,
): { end: number; balanced: boolean } {
  const endLimit = Math.min(input.length, limit);
  if (
    startPos >= endLimit ||
    (input[startPos] !== "[" && input[startPos] !== "{") ||
    matchPreservedMarker(input, startPos)
  ) {
    return { end: startPos, balanced: false };
  }

  return continueContainerScan(
    input,
    startPos,
    enclosingQuotes,
    allowNewlines,
    endLimit,
    { stack: [], overflowDepth: 0 },
  );
}

function scanStructuredContainerEnd(
  input: string,
  startPos: number,
  enclosingQuotes: readonly EnclosingQuote[],
  allowNewlines: boolean,
  multilineFailBudget?: { remaining: number },
): { end: number; balanced: boolean } {
  if (allowNewlines) {
    return scanContainerEnd(
      input,
      startPos,
      enclosingQuotes,
      true,
    );
  }
  if (multilineFailBudget && multilineFailBudget.remaining > 0) {
    // Speculatively scan across newlines within a strict linear budget so balanced pretty JSON
    // redacts completely while unclosed logs fall back cleanly to single-line mode.
    const mlContainer = scanContainerEnd(
      input,
      startPos,
      enclosingQuotes,
      true,
      startPos + multilineFailBudget.remaining,
    );
    if (mlContainer.balanced) {
      return mlContainer;
    }
    multilineFailBudget.remaining = Math.max(
      0,
      multilineFailBudget.remaining - Math.max(0, mlContainer.end - startPos),
    );
  }
  return scanContainerEnd(
    input,
    startPos,
    enclosingQuotes,
    false,
  );
}

function scanStructuredValueEnd(
  input: string,
  startPos: number,
  enclosingQuotes: readonly EnclosingQuote[] = [],
  allowNewlines = false,
  multilineFailBudget?: { remaining: number },
): number | null {
  const container = scanStructuredContainerEnd(
    input,
    startPos,
    enclosingQuotes,
    allowNewlines,
    multilineFailBudget,
  );
  if (container.end <= startPos) {
    return null;
  }
  let end = container.end;
  if (container.balanced && !isUnquotedTokenDelimiter(input, end)) {
    end = scanUnquotedTokenEnd(input, end, enclosingQuotes);
  }
  return end;
}

function tryRedactStructuredValue(
  input: string,
  startPos: number,
  emitStart: number,
  enclosingQuotes: readonly EnclosingQuote[] = [],
  allowNewlines = false,
  multilineFailBudget?: { remaining: number },
): ScanStepResult | null {
  const end = scanStructuredValueEnd(
    input,
    startPos,
    enclosingQuotes,
    allowNewlines,
    multilineFailBudget,
  );
  if (end === null) {
    return null;
  }
  return {
    emitted: `${input.slice(emitStart, startPos)}${REDACT_MARKER}`,
    nextIndex: end,
  };
}

function isOpeningDoubleQuoteAt(input: string, i: number): boolean {
  return (
    i === 0 ||
    ALL_WS_CHARS.has(input[i - 1]) ||
    OPENING_DOUBLE_QUOTE_DELIMS.has(input[i - 1]) ||
    hasAnyEscapedWsBefore(input, i)
  );
}

function prevHorizNonWsChar(input: string, i: number): string | null {
  let j = i;
  while (j > 0 && HORIZONTAL_WS.has(input[j - 1])) {
    j -= 1;
  }
  return j === 0 ? null : input[j - 1];
}

function prevAllWsNonWsChar(input: string, i: number): string | null {
  let j = i;
  while (j > 0 && ALL_WS_CHARS.has(input[j - 1])) {
    j -= 1;
  }
  return j === 0 ? null : input[j - 1];
}

function isStrictJsonStringStart(input: string, i: number): boolean {
  const prev = prevHorizNonWsChar(input, i);
  return (
    prev === null ||
    STRICT_JSON_STRING_START_DELIMS.has(prev) ||
    LINE_BREAK_CHARS.has(prev)
  );
}

function findDoubleQuotedJsonSpan(
  input: string,
  i: number,
): { cursor: number; needsJsonIsolation: boolean } | null {
  let cursor = i + 1;
  let escaped = false;
  let needsJsonIsolation = false;
  while (cursor < input.length) {
    const ch = input[cursor];
    if (escaped) {
      if (
        ch === '"' ||
        ch === "u" ||
        ch === "n" ||
        ch === "r" ||
        ch === "/" ||
        ch === "f"
      ) {
        needsJsonIsolation = true;
      }
      escaped = false;
      cursor += 1;
      continue;
    }
    if (ch === BACKSLASH_CHAR) {
      escaped = true;
      cursor += 1;
      continue;
    }
    if (isAsciiControlChar(ch)) {
      needsJsonIsolation = true;
    }
    if (ch === '"') {
      return { cursor, needsJsonIsolation };
    }
    cursor += 1;
  }
  return null;
}

interface JsonSpanCandidate {
  start: number;
  cursor: number;
}

function parseJsonString(rawSlice: string): string | null {
  try {
    const parsed: unknown = JSON.parse(rawSlice);
    return typeof parsed === "string" ? parsed : null;
  } catch {
    return null;
  }
}

function mapOuterStepsToParsedSpans(
  rawInner: string,
  parsedLen: number,
  rawSteps: readonly RedactSpan[],
  maps: JsonOffsetMap,
): RedactSpan[] {
  if (rawSteps.length === 0) {
    return [];
  }
  const outerSpans: RedactSpan[] = [];
  for (const rs of rawSteps) {
    const pStart = maps.startMap[rs.start];
    const pEnd = mapRawEndToParsed(rs.end, rawInner.length, parsedLen, maps);
    if (pStart >= pEnd) {
      continue;
    }
    const repl = parseJsonString(`"${rs.replacement}"`) ?? REDACT_MARKER;
    outerSpans.push({ start: pStart, end: pEnd, replacement: repl });
  }
  return outerSpans;
}

function absorbLookaheadState(dst: ScanContext, src: ScanContext): void {
  dst.multilineFailBudget.remaining = src.multilineFailBudget.remaining;
  dst.multilineQuoteScanBudget.remaining =
    src.multilineQuoteScanBudget.remaining;
  dst.singleLineFailBudget.remaining = src.singleLineFailBudget.remaining;
  copyLineQuoteDecisionSlots(dst.lineQuoteDecisions, src.lineQuoteDecisions);
}

function copyScanContext(dst: ScanContext, src: ScanContext): void {
  dst.openQuote = src.openQuote;
  copyLineQuoteDecisionSlots(dst.lineQuoteDecisions, src.lineQuoteDecisions);
  dst.unclosedBeforeNlMask = src.unclosedBeforeNlMask;
  dst.quoteStack.splice(0, dst.quoteStack.length, ...src.quoteStack);
  dst.containerStack.splice(0, dst.containerStack.length, ...src.containerStack);
  dst.trailingBackslashes = src.trailingBackslashes;
  dst.noUnescapedQuoteState.start = src.noUnescapedQuoteState.start;
  dst.multilineFailBudget.remaining = src.multilineFailBudget.remaining;
  dst.multilineQuoteScanBudget.remaining =
    src.multilineQuoteScanBudget.remaining;
  for (let idx = 0; idx < dst.multilineQuoteClosePos.length; idx += 1) {
    dst.multilineQuoteClosePos[idx] = src.multilineQuoteClosePos[idx];
  }
  dst.singleLineFailBudget.remaining = src.singleLineFailBudget.remaining;
}

function cloneScanContext(ctx: ScanContext): ScanContext {
  const cloned = createScanContext(0);
  copyScanContext(cloned, ctx);
  return cloned;
}

function hasLineBreakInRange(input: string, from: number, to: number): boolean {
  for (let idx = from; idx < to; idx += 1) {
    if (LINE_BREAK_CHARS.has(input[idx])) {
      return true;
    }
  }
  return false;
}

function outerEnclosingLenForDanglingDoubleQuote(
  quoteStack: readonly EnclosingQuote[],
): number {
  for (let idx = quoteStack.length - 1; idx >= 0; idx -= 1) {
    if (quoteStack[idx].q === '"' && quoteStack[idx].depth === 0) {
      return idx;
    }
  }
  return quoteStack.length;
}

function advanceClosingWrappers(
  input: string,
  start: number,
): { pos: number; sawCloser: boolean } {
  let pos = start;
  let sawCloser = false;
  while (true) {
    const wsEnd = skipInlineWs(input, pos);
    if (
      wsEnd < input.length &&
      (input[wsEnd] === "}" || input[wsEnd] === "]" || input[wsEnd] === ")")
    ) {
      sawCloser = true;
      pos = wsEnd + 1;
    } else {
      break;
    }
  }
  return { pos, sawCloser };
}

function isClosingQuoteAfterWs(input: string, quoteEnd: number): boolean {
  if (quoteEnd >= input.length) return true;
  const ch = input[quoteEnd];
  return (
    ALL_WS_CHARS.has(ch) ||
    ch === "," ||
    ch === ";" ||
    ch === ")" ||
    ch === "]" ||
    ch === "}"
  );
}

function findMultilineClosingQuoteLen(
  input: string,
  nextIndex: number,
  baseLen: number,
  ctx: ScanContext,
): number {
  if (baseLen === 0) return 0;
  const matchEnclosingQuote = (
    pos: number,
    requireClosingBoundary: boolean,
  ): number => {
    const opener = detectQuoteOpenerAt(input, pos);
    if (!opener) return 0;
    if (
      requireClosingBoundary &&
      !isClosingQuoteAfterWs(input, pos + opener.openLen)
    ) {
      return 0;
    }
    for (let idx = baseLen - 1; idx >= 0; idx -= 1) {
      const entry = ctx.quoteStack[idx];
      if (entry.q === opener.q && entry.depth === opener.depth) {
        return idx + 1;
      }
    }
    return 0;
  };
  const direct = advanceClosingWrappers(input, nextIndex);
  if (direct.sawCloser) {
    const keep = matchEnclosingQuote(skipInlineWs(input, direct.pos), false);
    if (keep > 0) return keep;
  } else {
    const immediate = matchEnclosingQuote(nextIndex, false);
    if (immediate > 0) return immediate;
    const wsPos = skipInlineWs(input, nextIndex);
    if (wsPos > nextIndex) {
      const keep = matchEnclosingQuote(wsPos, true);
      if (keep > 0) return keep;
    }
  }
  const cachedClose =
    baseLen <= ctx.multilineQuoteClosePos.length
      ? ctx.multilineQuoteClosePos[baseLen - 1]
      : null;
  if (cachedClose !== null && nextIndex <= cachedClose) {
    return baseLen;
  }

  const bracketSeed: ContainerScanState = { stack: [], overflowDepth: 0 };
  let hasParen = false;
  for (const frame of ctx.containerStack) {
    if (frame.quoteDepth === baseLen) {
      if (frame.ch === "(") {
        hasParen = true;
      } else {
        pushContainerOpener(bracketSeed, frame.ch);
      }
    }
  }
  const enclosing =
    baseLen < ctx.quoteStack.length
      ? ctx.quoteStack.slice(0, baseLen)
      : ctx.quoteStack;
  const closeQuotePos = (end: number): number =>
    skipInlineWs(input, advanceClosingWrappers(input, end).pos);
  const scanSeed = (
    seed: ContainerScanState,
  ): { keepLen: number; closePos: number } | null => {
    if (isContainerScanEmpty(seed)) return null;
    const singleState = cloneContainerScanState(seed);
    const single = continueContainerScan(
      input,
      nextIndex,
      enclosing,
      false,
      input.length,
      singleState,
    );
    if (single.balanced) {
      const closePos = closeQuotePos(single.end);
      const keep = matchEnclosingQuote(closePos, false);
      if (keep > 0) return { keepLen: keep, closePos };
      if (!singleState.sawUnclosedQuote) return null;
    } else {
      if (single.end >= input.length) return null;
      if (
        !LINE_BREAK_CHARS.has(input[single.end]) &&
        !singleState.sawUnclosedQuote
      ) {
        return null;
      }
    }
    if (ctx.multilineQuoteScanBudget.remaining <= 0) return null;
    const mlState = cloneContainerScanState(seed);
    const limit = nextIndex + ctx.multilineQuoteScanBudget.remaining;
    const ml = continueContainerScan(
      input,
      nextIndex,
      enclosing,
      true,
      limit,
      mlState,
    );
    ctx.multilineQuoteScanBudget.remaining = Math.max(
      0,
      ctx.multilineQuoteScanBudget.remaining - Math.max(0, ml.end - nextIndex),
    );
    if (!ml.balanced) return null;
    const closePos = closeQuotePos(ml.end);
    const keep = matchEnclosingQuote(closePos, false);
    return keep > 0 ? { keepLen: keep, closePos } : null;
  };
  let found = scanSeed(bracketSeed);
  if (!found && hasParen) {
    const allSeed: ContainerScanState = {
      stack: [],
      overflowDepth: 0,
      trackParens: true,
    };
    for (const frame of ctx.containerStack) {
      if (frame.quoteDepth === baseLen) {
        pushContainerOpener(allSeed, frame.ch);
      }
    }
    found = scanSeed(allSeed);
  }
  if (found) {
    if (
      found.keepLen > 0 &&
      found.keepLen <= ctx.multilineQuoteClosePos.length
    ) {
      ctx.multilineQuoteClosePos[found.keepLen - 1] = found.closePos;
    }
    return found.keepLen;
  }
  return 0;
}

function syncCtxAfterRange(
  input: string,
  spanFrom: number,
  nextIndex: number,
  truncateLen: number | null,
  popKeyQuote: boolean,
  ctx: ScanContext,
): void {
  if (hasLineBreakInRange(input, spanFrom, nextIndex)) {
    const baseLen = Math.max(
      0,
      (truncateLen !== null
        ? Math.min(truncateLen, ctx.quoteStack.length)
        : ctx.quoteStack.length) - (popKeyQuote ? 1 : 0),
    );
    const keepLen = findMultilineClosingQuoteLen(
      input,
      nextIndex,
      baseLen,
      ctx,
    );
    if (keepLen > 0) {
      markUnclosedQuoteSlots(ctx.quoteStack, keepLen, baseLen, ctx);
      ctx.quoteStack.length = keepLen;
      pruneContainerStack(ctx.containerStack, keepLen);
    } else {
      markUnclosedQuoteSlots(ctx.quoteStack, 0, baseLen, ctx);
      ctx.quoteStack.length = 0;
      ctx.containerStack.length = 0;
    }
    clearQuoteCloseCacheFrom(ctx.multilineQuoteClosePos, ctx.quoteStack.length);
    applyRedactionStep(input, nextIndex, false, ctx);
  } else {
    if (truncateLen !== null) {
      ctx.quoteStack.length = truncateLen;
      clearQuoteCloseCacheFrom(
        ctx.multilineQuoteClosePos,
        ctx.quoteStack.length,
      );
    }
    applyRedactionStep(input, nextIndex, popKeyQuote, ctx);
  }
}

interface DecodedContainerTail {
  containerStart: number;
  scanStart: number;
  tailEnd: number;
  balanced: boolean;
}

function findOpenContainerInDecodedSpans(
  parsed: string,
  jsonSpans: readonly RedactSpan[],
): { containerStart: number; state: ContainerScanState } | null {
  let checkedUntil = 0;
  for (const s of jsonSpans) {
    const prevCh = s.start > 0 ? parsed[s.start - 1] : "";
    if (
      s.start < checkedUntil ||
      (s.end !== parsed.length && !LINE_BREAK_CHARS.has(parsed[s.end])) ||
      PLAIN_QUOTE_CHARS.has(prevCh)
    ) {
      continue;
    }
    let p = s.start;
    while (p < s.end) {
      const step = stepContainerQuoteOrBs(parsed, p, [], false);
      if (step) {
        if (step.kind === "cut") {
          break;
        }
        p = Math.max(step.pos, p + 1);
        continue;
      }
      const ch = parsed[p];
      if (ch === "[" || ch === "{") {
        const state: ContainerScanState = { stack: [], overflowDepth: 0 };
        const initial = continueContainerScan(
          parsed,
          p,
          [],
          true,
          parsed.length,
          state,
        );
        checkedUntil = Math.max(checkedUntil, initial.end);
        if (initial.end === parsed.length && !initial.balanced) {
          return { containerStart: s.start, state };
        }
        p = Math.max(initial.end, p + 1);
        continue;
      }
      p += 1;
    }
  }
  return null;
}

function canCloseTopContainer(state: ContainerScanState, ch: string): boolean {
  if (ch !== "]" && ch !== "}") {
    return false;
  }
  if (state.overflowDepth > 0) {
    return true;
  }
  if (state.stack.length === 0) {
    return false;
  }
  const top = state.stack[state.stack.length - 1];
  return (top === "[" && ch === "]") || (top === "{" && ch === "}");
}

function continueDecodedContainerTail(
  input: string,
  parsed: string,
  jsonSpans: readonly RedactSpan[],
  scanStart: number,
  requireCommaOrClose: boolean,
  requireBalanced: boolean,
  ctx: ScanContext,
): DecodedContainerTail | null {
  const open = findOpenContainerInDecodedSpans(parsed, jsonSpans);
  if (!open) {
    return null;
  }
  const { containerStart, state } = open;
  if (requireCommaOrClose) {
    const nextPos = skipJsonWs(input, scanStart, true);
    const nextCh = nextPos < input.length ? input[nextPos] : "";
    if (nextCh !== "," && !canCloseTopContainer(state, nextCh)) {
      return null;
    }
  }
  const enclosingLen = outerEnclosingLenForDanglingDoubleQuote(ctx.quoteStack);
  const enclosingQuotes = ctx.quoteStack.slice(0, enclosingLen);
  if (ctx.multilineFailBudget.remaining > 0) {
    const mlState = cloneContainerScanState(state);
    const limit = scanStart + ctx.multilineFailBudget.remaining;
    const ml = continueContainerScan(
      input,
      scanStart,
      enclosingQuotes,
      true,
      limit,
      mlState,
    );
    if (ml.balanced) {
      let mlEnd = ml.end;
      if (mlEnd < input.length && !isUnquotedTokenDelimiter(input, mlEnd)) {
        mlEnd = scanUnquotedTokenEnd(input, mlEnd, enclosingQuotes);
      }
      return mlEnd > scanStart
        ? { containerStart, scanStart, tailEnd: mlEnd, balanced: true }
        : null;
    }
    ctx.multilineFailBudget.remaining = Math.max(
      0,
      ctx.multilineFailBudget.remaining - Math.max(0, ml.end - scanStart),
    );
  }
  if (requireCommaOrClose) {
    const nextPos = skipJsonInlineWs(input, scanStart);
    const nextCh = nextPos < input.length ? input[nextPos] : "";
    if (nextCh !== "," && !canCloseTopContainer(state, nextCh)) {
      return null;
    }
  }
  if (requireBalanced && ctx.singleLineFailBudget.remaining <= 0) {
    return null;
  }
  const slLimit = requireBalanced
    ? scanStart + ctx.singleLineFailBudget.remaining
    : input.length;
  const singleLine = continueContainerScan(
    input,
    scanStart,
    enclosingQuotes,
    false,
    slLimit,
    state,
  );
  if (requireBalanced && !singleLine.balanced) {
    ctx.singleLineFailBudget.remaining = Math.max(
      0,
      ctx.singleLineFailBudget.remaining - Math.max(0, singleLine.end - scanStart),
    );
    return null;
  }
  let tailEnd = singleLine.end;
  if (
    singleLine.balanced &&
    tailEnd < input.length &&
    !isUnquotedTokenDelimiter(input, tailEnd)
  ) {
    tailEnd = scanUnquotedTokenEnd(input, tailEnd, enclosingQuotes);
  }
  return tailEnd > scanStart
    ? { containerStart, scanStart, tailEnd, balanced: singleLine.balanced }
    : null;
}

function buildDecodedContainerTailResult(
  input: string,
  span: JsonSpanCandidate,
  parsed: string,
  jsonSpans: readonly RedactSpan[],
  outerSpans: readonly RedactSpan[],
  tail: DecodedContainerTail,
  ctx: ScanContext,
): ScanStepResult | null {
  const expandedJsonSpans: RedactSpan[] = [
    ...jsonSpans,
    {
      start: tail.containerStart,
      end: parsed.length,
      replacement: REDACT_MARKER,
    },
  ];
  const redacted = mergeAndApplySpans(parsed, expandedJsonSpans, outerSpans);
  const encoded = JSON.stringify(redacted);
  if (!encoded.endsWith('"')) {
    return null;
  }
  const enclosingLen = outerEnclosingLenForDanglingDoubleQuote(ctx.quoteStack);
  let nextIndex = tail.tailEnd;
  let emitted =
    tail.scanStart === span.cursor
      ? encoded.slice(0, -1)
      : encoded + REDACT_MARKER;
  if (
    tail.balanced &&
    nextIndex < input.length &&
    input[nextIndex] === '"' &&
    isClosingDoubleQuoteBoundary(input, nextIndex + 1)
  ) {
    emitted += '"';
    nextIndex += 1;
  }
  syncCtxAfterRange(input, tail.scanStart, nextIndex, enclosingLen, false, ctx);
  return {
    emitted,
    nextIndex,
    preserveCtx: true,
  };
}

function buildDecodedDanglingBridgeTail(
  input: string,
  span: JsonSpanCandidate,
  parsed: string,
  ctx: ScanContext,
  buildRedacted: () => string,
): ScanStepResult | null {
  if (danglingSecretBridgeStart(parsed) === null) {
    return null;
  }
  const enclosingLen = outerEnclosingLenForDanglingDoubleQuote(ctx.quoteStack);
  const enclosingQuotes = ctx.quoteStack.slice(0, enclosingLen);
  const containerEnclosing = ctx.containerStack.filter(
    (frame) => frame.quoteDepth <= enclosingLen,
  );
  const quoted = parseQuotedOrEscapedOuterSpan(
    input,
    span.cursor,
    enclosingQuotes,
    containerEnclosing,
  );
  if (!quoted) {
    return null;
  }
  const slice = input.slice(quoted.valStart, quoted.valEnd);
  if (isOnlyStructuralWsOrEscapedWs(slice)) {
    return null;
  }
  const redactedParsed = buildRedacted();
  const encoded = JSON.stringify(redactedParsed);
  if (!encoded.endsWith('"')) {
    return null;
  }
  const prefix = encoded.slice(0, -1);
  syncCtxAfterRange(input, span.cursor, quoted.nextI, enclosingLen, false, ctx);
  return {
    emitted:
      prefix +
      input.slice(span.cursor, quoted.valStart) +
      replacementForText(slice) +
      input.slice(quoted.valEnd, quoted.nextI),
    nextIndex: quoted.nextI,
    preserveCtx: true,
  };
}

function locateQuotedSpanInner(
  parsed: string,
  s: RedactSpan,
): { innerStart: number; innerEnd: number; stripReplTail: number | null } | null {
  const opener = detectQuoteOpenerAt(parsed, s.start, s.end);
  if (opener) {
    const qLen = opener.openLen;
    if (s.end >= s.start + 2 * qLen && s.replacement.length >= 2 * qLen) {
      const quoteTok = parsed.slice(s.start, s.start + qLen);
      if (
        parsed.slice(s.end - qLen, s.end) === quoteTok &&
        s.replacement.startsWith(quoteTok) &&
        s.replacement.endsWith(quoteTok)
      ) {
        return {
          innerStart: s.start + qLen,
          innerEnd: s.end - qLen,
          stripReplTail: qLen,
        };
      }
    }
    return null;
  }
  if (s.replacement !== REDACT_MARKER) {
    return null;
  }
  let schemeEnd = s.start;
  while (schemeEnd < s.end && !HORIZONTAL_WS.has(parsed[schemeEnd])) {
    schemeEnd += 1;
  }
  const rawScheme = parsed.slice(s.start, schemeEnd);
  const scheme = rawScheme.endsWith(":") ? rawScheme.slice(0, -1) : rawScheme;
  if (
    schemeEnd <= s.start ||
    schemeEnd >= s.end ||
    !isAuthSchemeWord(scheme, true)
  ) {
    return null;
  }
  const quotePos = skipWsAndEscapedTabs(parsed, schemeEnd, false, false);
  if (quotePos <= schemeEnd || quotePos >= s.end) {
    return null;
  }
  const valOpener = detectQuoteOpenerAt(parsed, quotePos, s.end);
  if (!valOpener) {
    return null;
  }
  const qLen = valOpener.openLen;
  if (
    s.end < quotePos + 2 * qLen ||
    parsed.slice(s.end - qLen, s.end) !==
      parsed.slice(quotePos, quotePos + qLen)
  ) {
    return null;
  }
  return {
    innerStart: quotePos + qLen,
    innerEnd: s.end - qLen,
    stripReplTail: null,
  };
}

function trimCrossingDanglingBridgeSpan(
  parsed: string,
  s: RedactSpan,
  pStart: number,
): RedactSpan | null {
  if (!(s.start <= pStart && s.end > pStart)) {
    return s;
  }
  const inner = locateQuotedSpanInner(parsed, s);
  if (!inner) {
    return s;
  }
  const { innerStart, innerEnd, stripReplTail } = inner;
  if (pStart < innerStart || pStart >= innerEnd) {
    return s;
  }
  const bridgeRel = danglingSecretBridgeStart(parsed.slice(innerStart, innerEnd));
  if (bridgeRel === null || innerStart + bridgeRel !== pStart) {
    return s;
  }
  const bridgePrefix = parsed.slice(innerStart, pStart);
  if (isOnlyStructuralWsOrEscapedWs(bridgePrefix)) {
    return null;
  }
  const delimTrimmed = trimTrailingWithEscapedWs(
    bridgePrefix,
    (ch) => HORIZONTAL_WS.has(ch) || ch === "," || ch === ";",
  );
  if (
    delimTrimmed.length === 0 ||
    isOnlyStructuralWsOrEscapedWs(delimTrimmed)
  ) {
    return null;
  }
  return {
    start: s.start,
    end: innerStart + delimTrimmed.length,
    replacement:
      stripReplTail !== null
        ? s.replacement.slice(0, s.replacement.length - stripReplTail)
        : s.replacement,
  };
}

function redactNonStrictWithSpans(
  input: string,
  span: JsonSpanCandidate,
  parsed: string,
  jsonSpans: readonly RedactSpan[],
  depth: number,
  tryTailBridges: boolean,
  ctx: ScanContext,
): ScanStepResult | null {
  if (jsonSpans.length === 0) {
    return tryTailBridges
      ? buildDecodedDanglingBridgeTail(input, span, parsed, ctx, () => parsed)
      : null;
  }
  const sim = simulateNonStrictOuterSpans(input, span.start, span.cursor, ctx);
  // Always preserve consumed lookahead budgets and parity caches across retries so scans stay O(n).
  absorbLookaheadState(ctx, sim.simCtx);
  const rawInner = input.slice(span.start + 1, span.cursor);
  const maps = buildJsonRawToParsedMap(rawInner, parsed.length);
  const outerSpans = mapOuterStepsToParsedSpans(
    rawInner,
    parsed.length,
    sim.rawSteps,
    maps,
  );
  const afterEnd = span.cursor + 1;
  const cr = sim.crossing;
  if (!cr) {
    if (tryTailBridges) {
      const tail = continueDecodedContainerTail(
        input,
        parsed,
        jsonSpans,
        afterEnd,
        true,
        false,
        ctx,
      );
      if (tail) {
        return buildDecodedContainerTailResult(
          input,
          span,
          parsed,
          jsonSpans,
          outerSpans,
          tail,
          ctx,
        );
      }
      const bridgeRes = buildDecodedDanglingBridgeTail(
        input,
        span,
        parsed,
        ctx,
        () => mergeAndApplySpans(parsed, jsonSpans, outerSpans),
      );
      if (bridgeRes) {
        return bridgeRes;
      }
    }
    if (allSpansCoveredBy(jsonSpans, outerSpans)) {
      return null;
    }
    const redacted = mergeAndApplySpans(parsed, jsonSpans, outerSpans);
    return {
      emitted: JSON.stringify(redacted),
      nextIndex: afterEnd,
      preserveCtx: false,
    };
  }

  const crRel = Math.min(Math.max(0, cr.start - (span.start + 1)), rawInner.length);
  const pStart = maps.startMap[crRel];
  const trimRel = Math.min(
    Math.max(0, cr.trimStart - (span.start + 1)),
    rawInner.length,
  );
  const pTrim = maps.startMap[trimRel];

  const crSplitsEscape =
    crRel > 0 &&
    crRel < rawInner.length &&
    maps.startMap[crRel] === maps.startMap[crRel - 1];
  const adjustedJsonSpans: readonly RedactSpan[] = crSplitsEscape
    ? jsonSpans
    : jsonSpans
        .map((s) => trimCrossingDanglingBridgeSpan(parsed, s, pStart))
        .filter((s): s is RedactSpan => s !== null);
  let mustMergeCrossing =
    crSplitsEscape ||
    adjustedJsonSpans.some((s) => s.start <= pStart && s.end > pStart);
  if (
    !mustMergeCrossing &&
    adjustedJsonSpans.some((s) => s.start > pStart && s.start < pTrim)
  ) {
    const tailSpans = collectRedactAtDepthSpans(parsed.slice(pStart), depth + 1);
    mustMergeCrossing = adjustedJsonSpans.some(
      (s) =>
        s.start > pStart &&
        s.start < pTrim &&
        !tailSpans.some(
          (ts) => pStart + ts.start === s.start && pStart + ts.end === s.end,
        ),
    );
  }

  if (!mustMergeCrossing) {
    const prefixSpans = adjustedJsonSpans.filter((s) => s.end <= pStart);
    const prefixOuterSpans = outerSpans.filter((s) => s.end <= pStart);
    if (allSpansCoveredBy(prefixSpans, prefixOuterSpans)) {
      return null;
    }
    const prefixRedacted = mergeAndApplySpans(
      parsed.slice(0, pStart),
      prefixSpans,
      prefixOuterSpans,
    );
    const encodedPrefix = JSON.stringify(prefixRedacted).slice(0, -1);
    copyScanContext(ctx, sim.simCtx);
    return {
      emitted: encodedPrefix,
      nextIndex: cr.start,
      preserveCtx: true,
    };
  }

  const coverSpans =
    pTrim < parsed.length
      ? [
          ...outerSpans,
          { start: pTrim, end: parsed.length, replacement: REDACT_MARKER },
        ]
      : outerSpans;
  if (allSpansCoveredBy(adjustedJsonSpans, coverSpans)) {
    return null;
  }
  const redacted = mergeAndApplySpans(parsed, adjustedJsonSpans, coverSpans);
  let emitted = JSON.stringify(redacted);
  if (cr.trimStart >= afterEnd) {
    emitted +=
      input.slice(afterEnd, cr.trimStart) +
      cr.replacement +
      input.slice(cr.trimEnd, cr.end);
  } else if (cr.trimStart === span.cursor) {
    if (cr.trimEnd > afterEnd) {
      const tailRepl = cr.replacement.startsWith('"')
        ? cr.replacement.slice(1)
        : cr.replacement;
      emitted += tailRepl + input.slice(cr.trimEnd, cr.end);
    } else {
      emitted += input.slice(afterEnd, cr.end);
    }
  } else if (cr.trimEnd > afterEnd) {
    emitted += REDACT_MARKER + input.slice(cr.trimEnd, cr.end);
  } else {
    emitted += input.slice(afterEnd, cr.end);
  }
  copyScanContext(ctx, sim.simCtx);
  syncCtxAfterRange(input, cr.start, cr.end, null, cr.popKeyQuote, ctx);
  return {
    emitted,
    nextIndex: cr.end,
    preserveCtx: true,
  };
}

function redactNonStrictJsonStringValue(
  input: string,
  span: JsonSpanCandidate,
  parsed: string,
  depth: number,
  ctx: ScanContext,
): ScanStepResult | null {
  const jsonSpans = collectRedactAtDepthSpans(parsed, depth + 1);
  return redactNonStrictWithSpans(input, span, parsed, jsonSpans, depth, true, ctx);
}

function matchDecodedJsonSensitiveKey(
  parsed: string,
): { key: string; kind: SensitiveKeyKind } | null {
  if (parsed.length === 0 || !DECODED_JSON_KEY_NAMESPACE_REGEX.test(parsed)) {
    return null;
  }
  let pos = 0;
  while (pos < parsed.length) {
    while (pos < parsed.length && isKeyBoundaryChar(parsed[pos])) {
      pos += 1;
    }
    if (pos >= parsed.length) {
      break;
    }
    const segStart = pos;
    while (pos < parsed.length && !isKeyBoundaryChar(parsed[pos])) {
      pos += 1;
    }
    const segEnd = pos;
    const isFinalOrColonNs =
      segEnd === parsed.length ||
      (parsed[segEnd] === ":" &&
        parsed.length - (segEnd + 1) <= MAX_KEY_NAMESPACE_SCAN_LEN);
    if (!isFinalOrColonNs) {
      continue;
    }
    const seg = parsed.slice(segStart, segEnd);
    const kind = classifySensitiveKey(seg);
    if (kind !== "none") {
      return { key: seg, kind };
    }
  }
  return null;
}

function redactParsedJsonStringStep(
  input: string,
  span: JsonSpanCandidate,
  parsed: string,
  depth: number,
  emitUnchangedStrict: boolean,
  ctx: ScanContext,
): ScanStepResult | null {
  const afterEnd = span.cursor + 1;
  const strictStart =
    !hasEnclosingQuote(ctx.quoteStack, '"', 0) &&
    isStrictJsonStringStart(input, span.start);
  if (!strictStart) {
    return redactNonStrictJsonStringValue(input, span, parsed, depth, ctx);
  }
  const prev = prevHorizNonWsChar(input, span.start);
  const prevAll = prevAllWsNonWsChar(input, span.start);
  const allowStrictContainerTail =
    prev === "=" ||
    ((prev === null || LINE_BREAK_CHARS.has(prev)) &&
      prevAll !== "[" &&
      prevAll !== "{" &&
      prevAll !== "," &&
      prevAll !== ":");
  const hasContainerOpener =
    allowStrictContainerTail && (parsed.includes("[") || parsed.includes("{"));
  if (hasContainerOpener) {
    const jsonSpans = collectRedactAtDepthSpans(parsed, depth + 1);
    if (jsonSpans.length === 0) {
      if (!emitUnchangedStrict) {
        return null;
      }
      return { emitted: input.slice(span.start, afterEnd), nextIndex: afterEnd };
    }
    const tail = continueDecodedContainerTail(
      input,
      parsed,
      jsonSpans,
      afterEnd,
      true,
      true,
      ctx,
    );
    if (tail) {
      const tailRes = buildDecodedContainerTailResult(
        input,
        span,
        parsed,
        jsonSpans,
        [],
        tail,
        ctx,
      );
      if (tailRes) {
        return tailRes;
      }
    }
    return {
      emitted: JSON.stringify(applySpans(parsed, jsonSpans)),
      nextIndex: afterEnd,
    };
  }
  const redacted = redactAtDepth(parsed, depth + 1);
  if (redacted === parsed) {
    if (!emitUnchangedStrict) {
      return null;
    }
    return { emitted: input.slice(span.start, afterEnd), nextIndex: afterEnd };
  }
  return {
    emitted: JSON.stringify(redacted),
    nextIndex: afterEnd,
  };
}

function tryRedactEscapedJsonKeyBeforeColon(
  input: string,
  span: JsonSpanCandidate,
  afterWs: number,
  depth: number,
  ctx: ScanContext,
): ScanStepResult | null {
  const afterEnd = span.cursor + 1;
  const parsed = parseJsonString(input.slice(span.start, afterEnd));
  if (parsed === null) {
    return null;
  }
  const matched = matchDecodedJsonSensitiveKey(parsed);
  if (matched) {
    const allowDoubleTab = ctx.quoteStack.some((item) => item.depth > 0);
    const kvStep = tryRedactKeyValueBody(
      input,
      span.start,
      {
        pos: afterWs,
        fullKey: matched.key,
        keyKind: matched.kind,
        keyWasQuoted: true,
        allowDoubleTab,
      },
      ctx.quoteStack,
      ctx.containerStack,
      ctx.multilineFailBudget,
    );
    if (kvStep) {
      return kvStep;
    }
  }
  return redactParsedJsonStringStep(input, span, parsed, depth, false, ctx);
}

function tryRedactDoubleQuotedStringValue(
  input: string,
  i: number,
  depth: number,
  ctx: ScanContext,
): ScanStepResult | null {
  if (
    input[i] !== '"' ||
    depth >= MAX_JSON_STRING_DEPTH ||
    ctx.trailingBackslashes % 2 === 1 ||
    !isOpeningDoubleQuoteAt(input, i) ||
    (ctx.noUnescapedQuoteState.start !== -1 &&
      i >= ctx.noUnescapedQuoteState.start)
  ) {
    return null;
  }

  const span = findDoubleQuotedJsonSpan(input, i);
  if (!span) {
    ctx.noUnescapedQuoteState.start = i;
    return null;
  }

  const { cursor, needsJsonIsolation } = span;
  const afterEnd = cursor + 1;
  const spanCandidate: JsonSpanCandidate = { start: i, cursor };
  const allowDoubleTab = ctx.quoteStack.some((item) => item.depth > 0);
  const afterWs = skipWsAndEscapedTabs(input, afterEnd, true, allowDoubleTab);
  if (afterWs < input.length && input[afterWs] === ":") {
    if (!needsJsonIsolation) {
      return null;
    }
    return tryRedactEscapedJsonKeyBeforeColon(
      input,
      spanCandidate,
      afterWs,
      depth,
      ctx,
    );
  }
  const rawSlice = input.slice(i, afterEnd);
  if (!isClosingDoubleQuoteBoundary(input, afterEnd)) {
    if (!needsJsonIsolation) {
      return null;
    }
    const parsed = parseJsonString(rawSlice);
    if (parsed === null) {
      return null;
    }
    const jsonSpans = collectRedactAtDepthSpans(parsed, depth + 1);
    const tail = continueDecodedContainerTail(
      input,
      parsed,
      jsonSpans,
      cursor,
      false,
      false,
      ctx,
    );
    if (tail) {
      return buildDecodedContainerTailResult(
        input,
        spanCandidate,
        parsed,
        jsonSpans,
        [],
        tail,
        ctx,
      );
    }
    const bridgeRes = buildDecodedDanglingBridgeTail(
      input,
      spanCandidate,
      parsed,
      ctx,
      () => applySpans(parsed, jsonSpans),
    );
    if (bridgeRes) {
      return bridgeRes;
    }
    if (jsonSpans.length > 0) {
      return redactNonStrictWithSpans(
        input,
        spanCandidate,
        parsed,
        jsonSpans,
        depth,
        false,
        ctx,
      );
    }
    return null;
  }

  if (rawSlice === '""') {
    return { emitted: rawSlice, nextIndex: afterEnd };
  }
  if (!needsJsonIsolation) {
    return null;
  }

  const parsed = parseJsonString(rawSlice);
  if (parsed !== null) {
    return redactParsedJsonStringStep(
      input,
      spanCandidate,
      parsed,
      depth,
      true,
      ctx,
    );
  }
  if (
    hasEnclosingQuote(ctx.quoteStack, '"', 0) ||
    !isStrictJsonStringStart(input, i)
  ) {
    return null;
  }
  // Malformed literal (e.g. unescaped newline/control char): isolate inner scan at depth + 1.
  const rawInner = input.slice(i + 1, cursor);
  const innerRedacted = redactAtDepth(rawInner, depth + 1);
  return {
    emitted: innerRedacted === rawInner ? rawSlice : `"${innerRedacted}"`,
    nextIndex: afterEnd,
  };
}

function isCamelSensitiveKey(fullKey: string): boolean {
  for (const suffix of CAMEL_SECRET_SUFFIXES) {
    if (
      fullKey.length > suffix.length &&
      fullKey.endsWith(suffix) &&
      isAsciiAlnumChar(fullKey[fullKey.length - suffix.length - 1])
    ) {
      return true;
    }
  }
  return false;
}

function compactLowerKey(lowerKey: string): string {
  return lowerKey.replace(/[-_]/g, "");
}

function isNonSecretKey(key: string): boolean {
  return NON_SECRET_COMPACT.has(compactLowerKey(key.toLowerCase()));
}

function isEscapedWsNonSecretKey(
  input: string,
  keyStart: number,
  keyEnd: number,
): boolean {
  if (keyStart === 0 || keyStart >= keyEnd) {
    return false;
  }
  if (
    !isKeyBoundaryChar(input[keyStart - 1]) &&
    hasAnyEscapedWsBefore(input, keyStart) &&
    isNonSecretKey(input.slice(keyStart - 1, keyEnd))
  ) {
    return true;
  }
  return (
    input[keyStart - 1] === BACKSLASH_CHAR &&
    ALL_ESCAPED_WS_LETTERS.has(input[keyStart]) &&
    isNonSecretKey(input.slice(keyStart + 1, keyEnd))
  );
}

function isExactSensitiveKey(fullKey: string): boolean {
  const lower = fullKey.toLowerCase();
  return lower === "key" || SECRET_EXACT_COMPACT.has(compactLowerKey(lower));
}

function classifySensitiveKey(fullKey: string): SensitiveKeyKind {
  if (fullKey.length < 3) {
    return "none";
  }
  const lower = fullKey.toLowerCase();
  const compact = compactLowerKey(lower);
  if (NON_SECRET_COMPACT.has(compact)) {
    return "none";
  }
  if (lower === "key") {
    return "quoted_only";
  }
  if (
    SECRET_EXACT_COMPACT.has(compact) ||
    SECRET_KEY_SUFFIXES.some((suffix) => lower.endsWith(suffix)) ||
    isCamelSensitiveKey(fullKey)
  ) {
    return "secret";
  }
  return "none";
}

function isAuthSchemeWord(tok: string, isAuthHeader: boolean): boolean {
  const lower = tok.toLowerCase();
  if (KNOWN_AUTH_SCHEMES.has(lower)) {
    return true;
  }
  if (
    !isAuthHeader ||
    tok.length < 1 ||
    tok.length > MAX_CUSTOM_AUTH_SCHEME_LEN
  ) {
    return false;
  }
  return ASCII_ALPHA_REGEX.test(tok[0]) && AUTH_SCHEME_TCHAR_REGEX.test(tok);
}

function matchPreservedMarker(input: string, start: number): string | null {
  for (const marker of PRESERVED_MARKER_SET) {
    if (input.startsWith(marker, start)) {
      return marker;
    }
  }
  return null;
}

function replacementForText(rawValue: string): string {
  const trimmed = rawValue.trim();
  return PRESERVED_MARKER_SET.has(trimmed) ? trimmed : REDACT_MARKER;
}

interface QuoteOpener {
  depth: number;
  q: string;
  openLen: number;
}

function detectQuoteOpenerAt(
  input: string,
  pos: number,
  limit = input.length,
): QuoteOpener | null {
  const k = countLeadingBackslashes(input, pos, limit);
  const quotePos = pos + k;
  if (quotePos >= limit) {
    return null;
  }
  const q = input[quotePos];
  if (!PLAIN_QUOTE_CHARS.has(q) || (k > 0 && q === "`")) {
    return null;
  }
  const depth = quoteDepthFromBackslashes(q, k);
  return depth === null ? null : { depth, q, openLen: k + 1 };
}

type QuoteScanStep =
  | { kind: "found"; span: ValueSpan }
  | { kind: "abort" }
  | { kind: "continue"; nextPos: number };

function cutQuoteSpanAt(valStart: number, cut: number): QuoteScanStep {
  if (cut === valStart) {
    return { kind: "abort" };
  }
  return {
    kind: "found",
    span: { valStart, valEnd: cut, nextI: cut },
  };
}

function stepQuotedBackslash(
  input: string,
  valStart: number,
  valEnd: number,
  opener: QuoteOpener,
  allowsEscapes: boolean,
  enclosingQuotes: readonly EnclosingQuote[],
): QuoteScanStep {
  const run = countLeadingBackslashes(input, valEnd);
  const runEnd = valEnd + run;
  const nextCh = runEnd < input.length ? input[runEnd] : "";
  const runDepth = escapedQuoteDepth(run);

  if (opener.depth > 0 && nextCh === opener.q && runDepth === opener.depth) {
    return {
      kind: "found",
      span: { valStart, valEnd: runEnd - opener.depth, nextI: runEnd + 1 },
    };
  }
  if (
    runDepth > 0 &&
    ESCAPABLE_QUOTE_CHARS.has(nextCh) &&
    hasEnclosingQuote(enclosingQuotes, nextCh, runDepth) &&
    (nextCh !== opener.q || runDepth < opener.depth)
  ) {
    return cutQuoteSpanAt(valStart, runEnd - runDepth);
  }
  if (
    opener.depth > 1 &&
    nextCh === opener.q &&
    runDepth > 0 &&
    runDepth < opener.depth
  ) {
    return cutQuoteSpanAt(valStart, runEnd - runDepth);
  }
  if (opener.depth > 0 && nextCh === opener.q && runDepth === 0) {
    return cutQuoteSpanAt(valStart, runEnd);
  }
  const nextPos =
    allowsEscapes &&
    run % 2 === 1 &&
    runEnd < input.length &&
    !LINE_BREAK_CHARS.has(nextCh)
      ? runEnd + 1
      : runEnd;
  return { kind: "continue", nextPos };
}

function stripOneTrailingEscapedWsEnd(
  slice: string,
  end: number,
  escapedLetters: ReadonlySet<string> = ALL_ESCAPED_WS_LETTERS,
  minStart = 0,
): number | null {
  if (end - minStart < 2) {
    return null;
  }
  const last = slice[end - 1];
  if (!escapedLetters.has(last)) {
    return null;
  }
  const bs = countTrailingBackslashes(slice, end - 1, minStart);
  return bs >= 1 ? end - 1 - bs : null;
}

function trimTrailingWithEscapedWsEnd(
  s: string,
  endLimit: number,
  charPred: (ch: string) => boolean,
  escapedLetters: ReadonlySet<string> = ALL_ESCAPED_WS_LETTERS,
  minStart = 0,
): number {
  let end = endLimit;
  while (end > minStart) {
    if (charPred(s[end - 1])) {
      end -= 1;
      continue;
    }
    const nextEnd = stripOneTrailingEscapedWsEnd(
      s,
      end,
      escapedLetters,
      minStart,
    );
    if (nextEnd === null) {
      break;
    }
    end = nextEnd;
  }
  return end;
}

function trimTrailingWithEscapedWs(
  s: string,
  charPred: (ch: string) => boolean,
  escapedLetters: ReadonlySet<string> = ALL_ESCAPED_WS_LETTERS,
): string {
  return s.slice(
    0,
    trimTrailingWithEscapedWsEnd(s, s.length, charPred, escapedLetters),
  );
}

function trimHorizBridgeWsEnd(slice: string): string {
  return trimTrailingWithEscapedWs(slice, isInlineWsChar, ESCAPED_TAB_LETTERS);
}

function trimAllBridgeWsEnd(slice: string): string {
  return trimTrailingWithEscapedWs(slice, isInlineWsChar);
}

function isOnlyStructuralWsOrEscapedWs(slice: string): boolean {
  return (
    trimTrailingWithEscapedWs(slice, (ch) => STRUCTURAL_WS_CHARS.has(ch))
      .length === 0
  );
}

function skipEscapedWsPrefix(slice: string, segStart: number): number {
  if (
    segStart > 0 &&
    segStart < slice.length &&
    hasAnyEscapedWsBefore(slice, segStart + 1)
  ) {
    return segStart + 1;
  }
  return segStart;
}

function preferStrippedEscapedKey(
  keyPart: string,
  start: number,
  skipped: number,
  raw: string,
  stripped: string,
): boolean {
  if (classifySensitiveKey(stripped) === "none") {
    return false;
  }
  if (isOnlyStructuralWsOrEscapedWs(keyPart.slice(0, skipped))) {
    return true;
  }
  if (isExactSensitiveKey(raw)) {
    return false;
  }
  return keyPart[start] === "n" || stripped.includes("_") || stripped.includes("-");
}

function resolveEscapedKeySegment(
  keyPart: string,
  rawStart: number,
): { segStart: number; key: string } | null {
  const rawKey = keyPart.slice(rawStart);
  if (!rawKey) {
    return null;
  }
  const skipped = skipEscapedWsPrefix(keyPart, rawStart);
  const stripped = skipped > rawStart ? rawKey.slice(1) : null;
  if (isNonSecretKey(rawKey) || (stripped !== null && isNonSecretKey(stripped))) {
    return null;
  }
  if (
    stripped !== null &&
    preferStrippedEscapedKey(keyPart, rawStart, skipped, rawKey, stripped)
  ) {
    return { segStart: skipped, key: stripped };
  }
  if (classifySensitiveKey(rawKey) !== "none") {
    return { segStart: rawStart, key: rawKey };
  }
  if (stripped && classifySensitiveKey(stripped) !== "none") {
    return { segStart: skipped, key: stripped };
  }
  return null;
}

function resolveNamespaceStart(
  keyPart: string,
  fullStart: number,
  rawStart: number,
): number {
  const skipped = skipEscapedWsPrefix(keyPart, fullStart);
  let firstEnd = fullStart;
  while (firstEnd < rawStart && !isKeyBoundaryChar(keyPart[firstEnd])) {
    firstEnd += 1;
  }
  const lead = keyPart.slice(fullStart, firstEnd);
  if (skipped > fullStart) {
    if (isOnlyStructuralWsOrEscapedWs(keyPart.slice(0, skipped))) {
      return skipped;
    }
    if (
      !isNonSecretKey(lead) &&
      preferStrippedEscapedKey(keyPart, fullStart, skipped, lead, lead.slice(1))
    ) {
      return skipped;
    }
  }
  if (isNonSecretKey(lead) || classifySensitiveKey(lead) !== "none") {
    return fullStart;
  }
  return skipped;
}

function sensitiveKeyAssignmentSpan(
  slice: string,
): { start: number; key: string } | null {
  const trimmed = trimHorizBridgeWsEnd(slice);
  if (trimmed.length === 0) {
    return null;
  }
  const last = trimmed[trimmed.length - 1];
  if (!KEY_VALUE_SEPARATORS.has(last)) {
    return null;
  }
  const keyPart = trimHorizBridgeWsEnd(trimmed.slice(0, -1));
  let idx = keyPart.length - 1;
  while (idx >= 0 && !isKeyBoundaryChar(keyPart[idx])) {
    idx -= 1;
  }
  const rawStart = idx + 1;
  const resolved = resolveEscapedKeySegment(keyPart, rawStart);
  if (!resolved) {
    return null;
  }
  let fullStart = rawStart;
  while (fullStart > 0 && isKeyNamespaceChar(keyPart[fullStart - 1])) {
    fullStart -= 1;
  }
  return {
    start:
      fullStart === rawStart
        ? resolved.segStart
        : resolveNamespaceStart(keyPart, fullStart, rawStart),
    key: resolved.key,
  };
}

function standaloneAuthWordStart(trimmed: string): number | null {
  for (const kw of STANDALONE_AUTH_SCHEMES) {
    if (trimmed.length < kw.length) {
      continue;
    }
    const prefixLen = trimmed.length - kw.length;
    if (trimmed.slice(prefixLen).toLowerCase() !== kw) {
      continue;
    }
    if (
      prefixLen === 0 ||
      isKeyBoundaryChar(trimmed[prefixLen - 1]) ||
      hasAnyEscapedWsBefore(trimmed, prefixLen)
    ) {
      return prefixLen;
    }
  }
  return null;
}

function danglingSecretBridgeCoreStart(slice: string): number | null {
  const kvSpan = sensitiveKeyAssignmentSpan(slice);
  if (kvSpan) {
    return kvSpan.start;
  }
  const trimmed = trimHorizBridgeWsEnd(slice);
  if (trimmed.length === slice.length) {
    return null;
  }
  let idx = trimmed.length - 1;
  while (
    idx >= 0 &&
    !isInlineWsChar(trimmed[idx]) &&
    trimmed[idx] !== "=" &&
    trimmed[idx] !== ":" &&
    trimmed[idx] !== BACKSLASH_CHAR
  ) {
    idx -= 1;
  }
  const wordStart = skipEscapedWsPrefix(trimmed, idx + 1);
  if (wordStart > 0 && wordStart < trimmed.length) {
    const outerKv = sensitiveKeyAssignmentSpan(trimmed.slice(0, wordStart));
    if (outerKv) {
      const isAuthHeader = outerKv.key
        .toLowerCase()
        .endsWith(AUTHORIZATION_SUFFIX);
      if (isAuthSchemeWord(trimmed.slice(wordStart), isAuthHeader)) {
        return outerKv.start;
      }
    }
  }
  return standaloneAuthWordStart(trimmed);
}

function stripTrailingContainerOpeners(slice: string): string | null {
  let end = slice.length;
  let cutAt: number | null = null;
  while (true) {
    const trimmedEnd = trimTrailingWithEscapedWsEnd(slice, end, isInlineWsChar);
    if (
      trimmedEnd > 0 &&
      (slice[trimmedEnd - 1] === "[" || slice[trimmedEnd - 1] === "{")
    ) {
      end = trimmedEnd - 1;
      cutAt = end;
    } else {
      break;
    }
  }
  return cutAt === null ? null : slice.slice(0, cutAt);
}

function danglingSecretBridgeStart(slice: string): number | null {
  const core = danglingSecretBridgeCoreStart(slice);
  if (core !== null) {
    return core;
  }
  const stripped = stripTrailingContainerOpeners(slice);
  return stripped === null ? null : danglingSecretBridgeCoreStart(stripped);
}

function endsWithBridgeDelim(
  input: string,
  start: number,
  end: number,
): boolean {
  if (end <= start) {
    return false;
  }
  const prev = input[end - 1];
  return (
    HORIZONTAL_WS.has(prev) ||
    prev === "," ||
    prev === "{" ||
    prev === "[" ||
    prev === ";" ||
    hasAnyEscapedWsBefore(input, end)
  );
}

function skipJsonStringAt(
  input: string,
  pos: number,
  depth: number,
  q: string,
  limit: number,
): number | null {
  const opener = detectQuoteOpenerAt(input, pos, limit);
  if (!opener || opener.depth !== depth || opener.q !== q) {
    return null;
  }
  let k = pos + opener.openLen;
  while (k < limit && !LINE_BREAK_CHARS.has(input[k])) {
    if (
      depth === 0 &&
      input[k] === BACKSLASH_CHAR &&
      k + 1 < limit &&
      !LINE_BREAK_CHARS.has(input[k + 1])
    ) {
      k += 2;
      continue;
    }
    const innerOpener = detectQuoteOpenerAt(input, k, limit);
    if (innerOpener) {
      if (innerOpener.depth === depth && innerOpener.q === q) {
        return k + innerOpener.openLen <= limit ? k + innerOpener.openLen : null;
      }
      if (
        innerOpener.depth < depth &&
        (innerOpener.q === q || innerOpener.q === '"')
      ) {
        return null;
      }
      k += innerOpener.openLen;
      continue;
    }
    if (input[k] === BACKSLASH_CHAR) {
      k += countLeadingBackslashes(input, k, limit);
      continue;
    }
    k += 1;
  }
  return null;
}

function startsSameDepthJsonKeyAt(
  input: string,
  pos: number,
  bsDepth: number,
  q: string,
): boolean {
  const opener = detectQuoteOpenerAt(input, pos);
  if (!opener || opener.depth !== bsDepth || opener.q !== q) {
    return false;
  }
  const limit = Math.min(
    input.length,
    pos + opener.openLen + MAX_JSON_KEY_SCAN_LEN,
  );
  const end = skipJsonStringAt(input, pos, bsDepth, q, limit);
  if (end === null || end <= pos + opener.openLen * 2) {
    return false;
  }
  const delimPos = skipJsonInlineWs(input, end);
  return delimPos < input.length && input[delimPos] === ":";
}

function scanJsonNumberEnd(input: string, pos: number): number | null {
  const limit = Math.min(input.length, pos + MAX_JSON_NUMBER_LEN);
  let p = pos;
  if (p < limit && input[p] === "-") {
    p += 1;
  }
  const intStart = p;
  while (p < limit && input[p] >= "0" && input[p] <= "9") {
    p += 1;
  }
  if (p === intStart) {
    return null;
  }
  if (p < limit && input[p] === ".") {
    p += 1;
    const fracStart = p;
    while (p < limit && input[p] >= "0" && input[p] <= "9") {
      p += 1;
    }
    if (p === fracStart) {
      return null;
    }
  }
  if (p < limit && (input[p] === "e" || input[p] === "E")) {
    p += 1;
    if (p < limit && (input[p] === "+" || input[p] === "-")) {
      p += 1;
    }
    const expStart = p;
    while (p < limit && input[p] >= "0" && input[p] <= "9") {
      p += 1;
    }
    if (p === expStart) {
      return null;
    }
  }
  return p;
}

function skipJsonContainerAt(
  input: string,
  pos: number,
  depth: number,
  q: string,
  limit: number,
): number | null {
  const stack: string[] = [];
  let k = pos;
  while (k < limit) {
    const opener = detectQuoteOpenerAt(input, k, limit);
    if (opener) {
      if (opener.depth === depth && opener.q === q) {
        const strEnd = skipJsonStringAt(input, k, depth, q, limit);
        if (strEnd === null) return null;
        k = strEnd;
        continue;
      }
      if (opener.depth < depth && (opener.q === q || opener.q === '"')) {
        return null;
      }
      k += opener.openLen;
      continue;
    }
    const ch = input[k];
    if (ch === BACKSLASH_CHAR) {
      k += countLeadingBackslashes(input, k, limit);
      continue;
    }
    if (ch === "{" || ch === "[") {
      if (stack.length >= MAX_CONTAINER_STACK_DEPTH) return null;
      stack.push(ch === "{" ? "}" : "]");
    } else if (ch === "}" || ch === "]") {
      if (stack.length === 0 || stack[stack.length - 1] !== ch) return null;
      stack.pop();
      if (stack.length === 0) return k + 1;
    }
    k += 1;
  }
  return null;
}

function skipJsonValueAt(
  input: string,
  pos: number,
  depth: number,
  q: string,
  limit: number,
): number | null {
  if (pos >= limit) {
    return null;
  }
  if (input[pos] === "{" || input[pos] === "[") {
    return skipJsonContainerAt(input, pos, depth, q, limit);
  }
  const opener = detectQuoteOpenerAt(input, pos, limit);
  if (opener && opener.depth === depth && opener.q === q) {
    return skipJsonStringAt(input, pos, depth, q, limit);
  }
  for (const kw of ["true", "false", "null"]) {
    if (pos + kw.length <= limit && input.startsWith(kw, pos)) {
      return pos + kw.length;
    }
  }
  const numEnd = scanJsonNumberEnd(input, pos);
  return numEnd !== null && numEnd <= limit ? numEnd : null;
}

function findJsonArrayCloseAfterComma(
  input: string,
  pos: number,
  depth: number,
  q: string,
  allowNewlines: boolean,
): number | null {
  const limit = Math.min(input.length, pos + MAX_JSON_ARRAY_TAIL_BYTES);
  let p = pos;
  for (let i = 0; i < MAX_JSON_ARRAY_TAIL_ELEMS; i += 1) {
    const valEnd = skipJsonValueAt(input, p, depth, q, limit);
    if (valEnd === null) {
      return null;
    }
    const next = skipJsonWs(input, valEnd, allowNewlines, limit);
    if (next >= limit) {
      return null;
    }
    if (input[next] === "]") {
      return next;
    }
    if (input[next] !== ",") {
      return null;
    }
    p = skipJsonWs(input, next + 1, allowNewlines, limit);
  }
  return null;
}

function isClosedJsonValueTail(
  input: string,
  nextI: number,
  bsDepth: number,
  q: string,
  allowDirectArrayComma: boolean,
): boolean {
  let depth = bsDepth;
  let curQ = q;
  let allowArrayComma = allowDirectArrayComma;
  let p = skipJsonInlineWs(input, nextI);
  for (let step = 0; step < MAX_JSON_TAIL_STEPS; step += 1) {
    if (p >= input.length || LINE_BREAK_CHARS.has(input[p])) {
      return true;
    }
    if (input[p] === "}" || input[p] === "]") {
      allowArrayComma = true;
      p = skipJsonInlineWs(input, p + 1);
      continue;
    }
    if (depth > 0) {
      const opener = detectQuoteOpenerAt(input, p);
      if (opener && opener.depth < depth && (opener.q === curQ || opener.q === '"')) {
        depth = opener.depth;
        curQ = opener.q;
        allowArrayComma = true;
        p = skipJsonInlineWs(input, p + opener.openLen);
        continue;
      }
    }
    if (input[p] === ",") {
      const afterComma = skipJsonWs(input, p + 1);
      if (startsSameDepthJsonKeyAt(input, afterComma, depth, curQ)) {
        return true;
      }
      if (allowArrayComma) {
        const closeBracket = findJsonArrayCloseAfterComma(
          input,
          afterComma,
          depth,
          curQ,
          true,
        );
        if (closeBracket !== null) {
          p = closeBracket;
          continue;
        }
      }
    }
    return false;
  }
  return false;
}

function skipTrailingJsonContainerAt(
  input: string,
  valStart: number,
  valEnd: number,
  opener: QuoteOpener,
): { before: string; containerEnd: number } | null {
  const slice = input.slice(valStart, valEnd);
  const trimmed = trimAllBridgeWsEnd(slice);
  if (!trimmed.endsWith("{") && !trimmed.endsWith("[")) {
    return null;
  }
  const bracePos = valStart + trimmed.length - 1;
  const limit = Math.min(input.length, bracePos + MAX_EMBEDDED_JSON_CONTAINER_BYTES);
  const containerEnd = skipJsonContainerAt(
    input,
    bracePos,
    opener.depth,
    opener.q,
    limit,
  );
  if (containerEnd === null) {
    return null;
  }
  return {
    before: slice.slice(0, trimmed.length - 1),
    containerEnd,
  };
}

function startsClosingContainer(input: string, pos: number): boolean {
  const first = skipJsonWs(input, pos);
  return first < input.length && (input[first] === "}" || input[first] === "]");
}

function isClosedWsContainerPrefix(
  input: string,
  before: string,
  containerEnd: number,
  opener: QuoteOpener,
  inOpenArray: boolean,
): boolean {
  const effectiveInArray = inOpenArray || startsClosingContainer(before, 0);
  return (
    before.length > 0 &&
    isOnlyStructuralWsOrEscapedWs(before) &&
    (!before.includes(",") || effectiveInArray) &&
    isClosedJsonValueTail(
      input,
      containerEnd,
      opener.depth,
      opener.q,
      effectiveInArray,
    )
  );
}

function trimPreservedMarkerTail(span: ValueSpan, slice: string): ValueSpan | null {
  if (span.nextI !== span.valEnd) {
    return null;
  }
  const trimmed = trimAllBridgeWsEnd(slice);
  if (!PRESERVED_MARKER_SET.has(trimmed)) {
    return null;
  }
  const cut = span.valStart + trimmed.length;
  return { valStart: span.valStart, valEnd: cut, nextI: cut };
}

function startsWithSensitiveQuotedKey(
  input: string,
  nextI: number,
  opener: QuoteOpener,
): boolean {
  const limit = Math.min(input.length, nextI + MAX_KEY_NAMESPACE_SCAN_LEN);
  let k = nextI;
  while (k < limit && isKeyNamespaceChar(input[k])) {
    k += 1;
  }
  if (k === nextI) {
    return false;
  }
  const closeOpener = detectQuoteOpenerAt(input, k);
  if (
    !closeOpener ||
    closeOpener.depth !== opener.depth ||
    closeOpener.q !== opener.q
  ) {
    return false;
  }
  const delimPos = skipWsAndEscapedTabs(
    input,
    k + closeOpener.openLen,
    false,
    false,
  );
  if (delimPos >= input.length || !KEY_VALUE_SEPARATORS.has(input[delimPos])) {
    return false;
  }
  let pos = nextI;
  while (pos < k) {
    if (isKeyBoundaryChar(input[pos])) {
      pos += 1;
      continue;
    }
    const segStart = pos;
    while (pos < k && !isKeyBoundaryChar(input[pos])) {
      pos += 1;
    }
    if (classifySensitiveKey(input.slice(segStart, pos)) !== "none") {
      return true;
    }
  }
  return false;
}

function isInOpenArray(
  enclosingQuotes: readonly EnclosingQuote[],
  containerStack: readonly ContainerFrame[],
  q: string,
  depth: number,
): boolean {
  let parentDepth = -1;
  for (let idx = enclosingQuotes.length - 1; idx >= 0; idx -= 1) {
    if (enclosingQuotes[idx].q === q && enclosingQuotes[idx].depth === depth) {
      parentDepth = idx;
      break;
    }
  }
  if (parentDepth < 0) {
    return false;
  }
  for (let idx = containerStack.length - 1; idx >= 0; idx -= 1) {
    if (
      containerStack[idx].quoteDepth <= parentDepth &&
      containerStack[idx].ch !== "("
    ) {
      return (
        containerStack[idx].ch === "[" &&
        containerStack[idx].quoteDepth === parentDepth
      );
    }
  }
  return false;
}

function resolveContainerSpanBridge(
  input: string,
  span: ValueSpan,
  opener: QuoteOpener,
  sameInEnclosing: boolean,
): ValueSpan | null {
  if (!sameInEnclosing) {
    return span;
  }
  const slice = input.slice(span.valStart, span.valEnd);
  if (isOnlyStructuralWsOrEscapedWs(slice)) {
    return null;
  }
  const preservedTail = trimPreservedMarkerTail(span, slice);
  if (preservedTail) {
    return preservedTail;
  }
  const afterWs = skipJsonInlineWs(input, span.nextI);
  const atContainerDelim =
    afterWs >= input.length || CONTAINER_DELIM_CHARS.has(input[afterWs]);
  if (
    atContainerDelim ||
    span.nextI <= span.valEnd ||
    span.nextI >= input.length
  ) {
    return span;
  }
  const nextOpener = detectQuoteOpenerAt(input, afterWs);
  const nextIsSameQuote =
    nextOpener !== null &&
    nextOpener.depth === opener.depth &&
    nextOpener.q === opener.q;
  if (!nextIsSameQuote) {
    return null;
  }
  const bridgeRel = danglingSecretBridgeStart(slice);
  if (bridgeRel !== null) {
    const bp = slice.slice(0, bridgeRel);
    const hasContainerPunct =
      bp.includes("}") || bp.includes("]") || bp.includes(",") || bp.includes(";");
    if (isOnlyStructuralWsOrEscapedWs(bp) && hasContainerPunct) {
      return null;
    }
  }
  return span;
}

function hasDanglingBridgeContinuation(
  input: string,
  nextI: number,
  opener: QuoteOpener,
): boolean {
  const p = skipStructuralWs(input, nextI, false);
  const hitLineBreak = p < input.length && LINE_BREAK_CHARS.has(input[p]);
  if (trimAllBridgeWsEnd(input.slice(nextI, p)).endsWith(",")) {
    const tailStart = hitLineBreak ? skipJsonWs(input, p) : p;
    if (
      findJsonArrayCloseAfterComma(
        input,
        tailStart,
        opener.depth,
        opener.q,
        hitLineBreak,
      ) !== null
    ) {
      return true;
    }
  }
  if (p >= input.length || hitLineBreak) {
    return false;
  }
  const nextOpener = detectQuoteOpenerAt(input, p);
  return !(
    nextOpener !== null &&
    nextOpener.depth === opener.depth &&
    nextOpener.q === opener.q
  );
}

type BridgeCutResult =
  | { kind: "none" }
  | { kind: "abort" }
  | { kind: "cut"; span: ValueSpan };

function tryCutDanglingBridge(
  input: string,
  span: ValueSpan,
  opener: QuoteOpener,
): BridgeCutResult {
  if (!hasDanglingBridgeContinuation(input, span.nextI, opener)) {
    return { kind: "none" };
  }
  const slice = input.slice(span.valStart, span.valEnd);
  const bridgeRel = danglingSecretBridgeStart(slice);
  if (bridgeRel === null) {
    return { kind: "none" };
  }
  const bridgePrefix = slice.slice(0, bridgeRel);
  if (isOnlyStructuralWsOrEscapedWs(bridgePrefix)) {
    return { kind: "abort" };
  }
  const delimTrimmed = trimTrailingWithEscapedWs(
    bridgePrefix,
    (ch) => HORIZONTAL_WS.has(ch) || ch === "," || ch === ";",
  );
  const cut = span.valStart + delimTrimmed.length;
  return {
    kind: "cut",
    span: { valStart: span.valStart, valEnd: cut, nextI: cut },
  };
}

function resolveQuotedSpanBridge(
  input: string,
  span: ValueSpan,
  opener: QuoteOpener,
  sameInEnclosing: boolean,
  inContainer: boolean,
  inOpenArray: boolean,
): ValueSpan | null {
  if (inContainer) {
    return resolveContainerSpanBridge(input, span, opener, sameInEnclosing);
  }
  const slice = input.slice(span.valStart, span.valEnd);
  if (sameInEnclosing && isOnlyStructuralWsOrEscapedWs(slice)) {
    return null;
  }
  if (sameInEnclosing) {
    const containerPrefix = skipTrailingJsonContainerAt(
      input,
      span.valStart,
      span.valEnd,
      opener,
    );
    if (
      containerPrefix &&
      isClosedWsContainerPrefix(
        input,
        containerPrefix.before,
        containerPrefix.containerEnd,
        opener,
        inOpenArray,
      )
    ) {
      return null;
    }
  }
  const preservedTail = trimPreservedMarkerTail(span, slice);
  if (preservedTail) {
    return preservedTail;
  }
  const trimmedSlice = trimHorizBridgeWsEnd(slice);
  for (const marker of PRESERVED_MARKER_SET) {
    if (!trimmedSlice.endsWith(marker)) {
      continue;
    }
    const before = trimmedSlice.slice(0, trimmedSlice.length - marker.length);
    const rel = danglingSecretBridgeCoreStart(before);
    if (rel !== null && isOnlyStructuralWsOrEscapedWs(before.slice(0, rel))) {
      return null;
    }
  }
  if (
    span.nextI > span.valEnd &&
    span.nextI < input.length &&
    !isClosedJsonValueTail(input, span.nextI, opener.depth, opener.q, false)
  ) {
    const bridgeCut = tryCutDanglingBridge(input, span, opener);
    if (bridgeCut.kind === "abort") {
      return null;
    }
    if (bridgeCut.kind === "cut") {
      return bridgeCut.span;
    }
    if (
      endsWithBridgeDelim(input, span.valStart, span.valEnd) &&
      startsWithSensitiveQuotedKey(input, span.nextI, opener)
    ) {
      return null;
    }
  }
  return span;
}

type SpanCloseAction =
  | { kind: "accept"; span: ValueSpan }
  | { kind: "resume"; nextPos: number };

function trySkipEmbeddedJsonContainer(
  input: string,
  span: ValueSpan,
  opener: QuoteOpener,
  sameInEnclosing: boolean,
  allowBridgeSplit: boolean,
  inOpenArray: boolean,
): number | null {
  if (
    !allowBridgeSplit ||
    (opener.q !== '"' && opener.q !== "'") ||
    span.valEnd <= span.valStart
  ) {
    return null;
  }
  const hitLineBreak =
    span.nextI === span.valEnd &&
    span.valEnd < input.length &&
    LINE_BREAK_CHARS.has(input[span.valEnd]);
  if (span.nextI <= span.valEnd && !hitLineBreak) {
    return null;
  }
  const slice = input.slice(span.valStart, span.valEnd);
  if (danglingSecretBridgeStart(slice) !== null) {
    return null;
  }
  const trailing = skipTrailingJsonContainerAt(
    input,
    span.valStart,
    span.valEnd,
    opener,
  );
  if (!trailing) {
    return null;
  }
  if (
    !hitLineBreak &&
    isClosedJsonValueTail(input, span.nextI, opener.depth, opener.q, false)
  ) {
    return null;
  }
  if (
    sameInEnclosing &&
    isClosedWsContainerPrefix(
      input,
      trailing.before,
      trailing.containerEnd,
      opener,
      inOpenArray,
    )
  ) {
    return null;
  }
  return trailing.containerEnd;
}

function tryExtendArrayCommaQuotedSpan(
  input: string,
  span: ValueSpan,
  opener: QuoteOpener,
  allowBridgeSplit: boolean,
  inOpenArray: boolean,
): number | null {
  if (!allowBridgeSplit || inOpenArray || span.valEnd <= span.valStart) {
    return null;
  }
  const hitLineBreak =
    span.nextI === span.valEnd &&
    span.valEnd < input.length &&
    LINE_BREAK_CHARS.has(input[span.valEnd]);
  if (span.nextI <= span.valEnd && !hitLineBreak) {
    return null;
  }
  if (startsClosingContainer(input, span.valStart)) {
    return null;
  }
  if (!trimAllBridgeWsEnd(input.slice(span.valStart, span.valEnd)).endsWith(",")) {
    return null;
  }
  if (
    !hitLineBreak &&
    isClosedJsonValueTail(input, span.nextI, opener.depth, opener.q, false)
  ) {
    return null;
  }
  const tailStart = hitLineBreak ? skipJsonWs(input, span.valEnd) : span.valEnd;
  const closeBracket = findJsonArrayCloseAfterComma(
    input,
    tailStart,
    opener.depth,
    opener.q,
    hitLineBreak,
  );
  return closeBracket !== null ? closeBracket + 1 : null;
}

function resolveSpanCloseCandidate(
  input: string,
  span: ValueSpan,
  opener: QuoteOpener,
  sameInEnclosing: boolean,
  allowBridgeSplit: boolean,
  inOpenArray: boolean,
): SpanCloseAction {
  const containerEnd = trySkipEmbeddedJsonContainer(
    input,
    span,
    opener,
    sameInEnclosing,
    allowBridgeSplit,
    inOpenArray,
  );
  if (containerEnd !== null && containerEnd > span.valEnd) {
    return { kind: "resume", nextPos: containerEnd };
  }
  const arrayEnd = tryExtendArrayCommaQuotedSpan(
    input,
    span,
    opener,
    allowBridgeSplit,
    inOpenArray,
  );
  if (arrayEnd !== null) {
    return {
      kind: "accept",
      span: { valStart: span.valStart, valEnd: arrayEnd, nextI: arrayEnd },
    };
  }
  return { kind: "accept", span };
}

function scanRawQuotedSpan(
  input: string,
  valStart: number,
  scanFrom: number,
  opener: QuoteOpener,
  enclosingQuotes: readonly EnclosingQuote[],
  allowNewlines = false,
): ValueSpan | null {
  const allowsEscapes = ESCAPABLE_QUOTE_CHARS.has(opener.q);
  let valEnd = scanFrom;
  let fallbackEnclosing: number | null = null;

  while (
    valEnd < input.length &&
    (allowNewlines || !LINE_BREAK_CHARS.has(input[valEnd]))
  ) {
    const ch = input[valEnd];
    if (ch === BACKSLASH_CHAR) {
      if (!allowsEscapes && enclosingQuotes.length === 0) {
        valEnd += countLeadingBackslashes(input, valEnd);
        continue;
      }
      const step = stepQuotedBackslash(
        input,
        valStart,
        valEnd,
        opener,
        allowsEscapes,
        enclosingQuotes,
      );
      if (step.kind === "found") return step.span;
      if (step.kind === "abort") return null;
      valEnd = step.nextPos;
      continue;
    }
    if (ch === opener.q) {
      if (opener.depth === 0) {
        return { valStart, valEnd, nextI: valEnd + 1 };
      }
      return valEnd === valStart ? null : { valStart, valEnd, nextI: valEnd };
    }
    if (ch === '"' && hasEnclosingQuote(enclosingQuotes, '"', 0)) {
      return valEnd === valStart ? null : { valStart, valEnd, nextI: valEnd };
    }
    if (PLAIN_QUOTE_CHARS.has(ch) && hasEnclosingQuote(enclosingQuotes, ch, 0)) {
      fallbackEnclosing ??= valEnd;
    }
    valEnd += 1;
  }

  const cut = fallbackEnclosing ?? valEnd;
  return cut === valStart ? null : { valStart, valEnd: cut, nextI: cut };
}

function parseQuotedValueSpan(
  input: string,
  pos: number,
  enclosingQuotes: readonly EnclosingQuote[] = [],
  containerStack: readonly ContainerFrame[] = [],
  allowBridgeSplit = true,
  allowNewlines = false,
): ValueSpan | null {
  const opener = detectQuoteOpenerAt(input, pos);
  if (!opener) {
    return null;
  }
  const valStart = pos + opener.openLen;
  const sameInEnclosing = hasEnclosingQuote(
    enclosingQuotes,
    opener.q,
    opener.depth,
  );
  const inOpenArray = isInOpenArray(
    enclosingQuotes,
    containerStack,
    opener.q,
    opener.depth,
  );
  let scanFrom = valStart;

  while (scanFrom <= input.length) {
    const span = scanRawQuotedSpan(
      input,
      valStart,
      scanFrom,
      opener,
      enclosingQuotes,
      allowNewlines,
    );
    if (!span) {
      return null;
    }
    const action = resolveSpanCloseCandidate(
      input,
      span,
      opener,
      sameInEnclosing,
      allowBridgeSplit,
      inOpenArray,
    );
    if (action.kind === "accept") {
      return resolveQuotedSpanBridge(
        input,
        action.span,
        opener,
        sameInEnclosing,
        !allowBridgeSplit,
        inOpenArray,
      );
    }
    if (action.nextPos <= scanFrom) {
      return null;
    }
    scanFrom = action.nextPos;
  }
  return null;
}

function parseEscapedThenOuterQuotedSpan(
  input: string,
  valPos: number,
  enclosingQuotes: readonly EnclosingQuote[],
  containerStack: readonly ContainerFrame[],
): ValueSpan | null {
  const inner = detectQuoteOpenerAt(input, valPos);
  if (!inner || inner.depth === 0) {
    return null;
  }
  const nextPos = valPos + inner.openLen;
  const outer = detectQuoteOpenerAt(input, nextPos);
  if (
    !outer ||
    outer.depth >= inner.depth ||
    (outer.q !== '"' && outer.q !== inner.q)
  ) {
    return null;
  }
  if (
    isClosedJsonValueTail(
      input,
      nextPos + outer.openLen,
      outer.depth,
      outer.q,
      true,
    )
  ) {
    return null;
  }
  // Preserve quoteStack indices 1:1 so containerStack.quoteDepth checks match outer positions;
  // mask eliminated same-type quotes instead of shifting array indices.
  const maskedEnclosing = enclosingQuotes.map((item) =>
    item.depth <= outer.depth || item.q !== outer.q
      ? item
      : { q: "", depth: -1 },
  );
  return parseQuotedValueSpan(input, nextPos, maskedEnclosing, containerStack);
}

function parseQuotedOrEscapedOuterSpan(
  input: string,
  pos: number,
  enclosingQuotes: readonly EnclosingQuote[] = [],
  containerStack: readonly ContainerFrame[] = [],
): ValueSpan | null {
  return (
    parseQuotedValueSpan(input, pos, enclosingQuotes, containerStack) ??
    parseEscapedThenOuterQuotedSpan(
      input,
      pos,
      enclosingQuotes,
      containerStack,
    )
  );
}

function isUnquotedAuthScheme(
  input: string,
  start: number,
  end: number,
  isAuthHeader: boolean,
): boolean {
  if (end <= start || end - start > MAX_CUSTOM_AUTH_SCHEME_LEN + 1) {
    return false;
  }
  const raw = input.slice(start, end);
  const candidate = raw.endsWith(":") ? raw.slice(0, -1) : raw;
  return isAuthSchemeWord(candidate, isAuthHeader);
}

function isKeyNamespaceChar(ch: string | undefined): boolean {
  return !isKeyBoundaryChar(ch) || NEXT_REDACTION_NAMESPACE_SEPS.has(ch ?? "");
}

type NextLineBsStep =
  | { kind: "redacted" }
  | { kind: "stop" }
  | { kind: "continue"; nextPos: number };

function startsNextRedactionTokenAt(input: string, pos: number): boolean {
  return (
    matchPreservedMarker(input, pos) !== null ||
    startsAiswTokenOrMarker(input, pos) ||
    bareTokenEndAt(input, pos) !== null ||
    findStandaloneAuthTokStart(input, pos) >= 0
  );
}

function stepNextLineBackslash(input: string, p: number): NextLineBsStep {
  const k = countLeadingBackslashes(input, p);
  const bsEnd = p + k;
  const nextCh = bsEnd < input.length ? input[bsEnd] : "";
  if (
    nextCh === "t" &&
    bsEnd + 1 < input.length &&
    startsNextRedactionTokenAt(input, bsEnd + 1)
  ) {
    return { kind: "redacted" };
  }
  if (
    (k % 2 === 1 && ESCAPABLE_QUOTE_CHARS.has(nextCh)) ||
    ALL_ESCAPED_WS_LETTERS.has(nextCh)
  ) {
    return { kind: "stop" };
  }
  return { kind: "continue", nextPos: bsEnd };
}

function isSensitiveKvAt(
  input: string,
  segStart: number,
  segEnd: number,
  opener: QuoteState | null,
): boolean {
  if (isEscapedWsNonSecretKey(input, segStart, segEnd)) {
    return false;
  }
  const seg = input.slice(segStart, segEnd);
  if (classifySensitiveKey(seg) === "none") {
    return false;
  }
  return resolveKeyQuoteAndDelimPos(input, segEnd, opener, true) !== null;
}

function hasNextLineRedactionBodyAt(input: string, start: number): boolean {
  const quoteOpener = start < input.length ? detectQuoteOpenerAt(input, start) : null;
  let opener: QuoteState | null = quoteOpener
    ? {
        q: quoteOpener.q,
        escapeLen: quoteOpener.openLen - 1,
        stackDepth: null,
      }
    : null;
  let p = quoteOpener ? start + quoteOpener.openLen : start;
  while (p < input.length) {
    if (startsNextRedactionTokenAt(input, p)) {
      return true;
    }
    if (isUnquotedTokenDelimiter(input, p)) {
      break;
    }
    if (input[p] === BACKSLASH_CHAR) {
      opener = null;
      const step = stepNextLineBackslash(input, p);
      if (step.kind === "redacted") {
        return true;
      }
      if (step.kind === "stop") {
        break;
      }
      p = step.nextPos;
      continue;
    }
    if (!isKeyBoundaryChar(input[p])) {
      const segStart = p;
      while (p < input.length && !isKeyBoundaryChar(input[p])) {
        p += 1;
      }
      if (isSensitiveKvAt(input, segStart, p, opener)) {
        return true;
      }
      continue;
    }
    if (!isKeyNamespaceChar(input[p])) {
      opener = null;
    }
    p += 1;
  }
  return false;
}

function startsAiswTokenOrMarker(input: string, pos: number): boolean {
  if (!input.startsWith(PROXY_KEY_PREFIX, pos)) {
    return false;
  }
  const bodyPos = pos + PROXY_KEY_PREFIX.length;
  return (
    bodyPos < input.length &&
    (input.startsWith(REDACT_MARKER, bodyPos) ||
      !isKeyBoundaryChar(input[bodyPos]))
  );
}

function startsNextRedactionAt(input: string, pos: number): boolean {
  let p = skipWsAndEscapedTabs(
    input,
    pos,
    false,
    true,
    MAX_NEXT_REDACTION_WS_SKIP,
  );
  let wrappers = 0;
  while (
    p < input.length &&
    wrappers < MAX_NEXT_REDACTION_WRAPPER_SKIP &&
    matchPreservedMarker(input, p) === null &&
    (input[p] === "{" || input[p] === "[" || input[p] === "(")
  ) {
    wrappers += 1;
    p = skipWsAndEscapedTabs(
      input,
      p + 1,
      false,
      true,
      MAX_NEXT_REDACTION_WS_SKIP,
    );
  }
  if (p < input.length && input[p] === BACKSLASH_CHAR) {
    const k = countLeadingBackslashes(input, p);
    const afterBs = p + k;
    const nextCh = afterBs < input.length ? input[afterBs] : "";
    if (afterBs >= input.length || nextCh === "n" || nextCh === "r") {
      return false;
    }
    if (!(k % 2 === 1 && ESCAPABLE_QUOTE_CHARS.has(nextCh))) {
      p = afterBs;
    }
  }
  if (p >= input.length) {
    return false;
  }
  return hasNextLineRedactionBodyAt(input, p);
}

function isUnquotedTokenDelimiter(input: string, idx: number): boolean {
  if (idx >= input.length) return true;
  const ch = input[idx];
  return ALL_WS_CHARS.has(ch) || TOKEN_STOP_CHARS.has(ch);
}

function splitOrConsumeUnquotedQuote(
  input: string,
  bsEnd: number,
  k: number,
  q: string,
  enclosingQuotes: readonly EnclosingQuote[],
): { stop: boolean; pos: number } {
  const quoteBs = escapedQuoteDepth(k);
  if (quoteBs > MAX_ESCAPED_QUOTE_BS) {
    return { stop: false, pos: bsEnd + 1 };
  }
  const quoteStart = bsEnd - quoteBs;
  if (hasEnclosingQuote(enclosingQuotes, q, quoteBs)) {
    return { stop: true, pos: quoteStart };
  }
  if (k === quoteBs && !hasDoubleEscapedWsBefore(input, quoteStart)) {
    return { stop: true, pos: quoteStart };
  }
  const quoted = parseQuotedValueSpan(input, quoteStart, enclosingQuotes, []);
  if (quoted) {
    const inner = input.slice(quoted.valStart, quoted.valEnd);
    const afterWs = skipWsAndEscapedTabs(input, quoted.nextI, false, false);
    const hasKvSep = afterWs < input.length && KEY_VALUE_SEPARATORS.has(input[afterWs]);
    if (!isOnlyStructuralWsOrEscapedWs(inner) && !hasKvSep) {
      return quoted.nextI > quoted.valEnd
        ? { stop: false, pos: quoted.nextI }
        : { stop: true, pos: quoted.nextI };
    }
  }
  return { stop: true, pos: quoteStart };
}

function stepUnquotedBackslash(
  input: string,
  start: number,
  end: number,
  enclosingQuotes: readonly EnclosingQuote[],
  isAuthHeader: boolean,
): { stop: boolean; pos: number } {
  const k = countLeadingBackslashes(input, end);
  const runEnd = end + k;
  const nextCh = runEnd < input.length ? input[runEnd] : "";
  if (k % 2 === 1) {
    if (ESCAPABLE_QUOTE_CHARS.has(nextCh)) {
      return splitOrConsumeUnquotedQuote(
        input,
        runEnd,
        k,
        nextCh,
        enclosingQuotes,
      );
    }
    if (
      nextCh === "t" &&
      isUnquotedAuthScheme(input, start, end, isAuthHeader)
    ) {
      return { stop: true, pos: end };
    }
    if (ALL_ESCAPED_WS_LETTERS.has(nextCh)) {
      return { stop: true, pos: runEnd - 1 };
    }
    return { stop: false, pos: runEnd };
  }
  if (
    k >= 2 &&
    ALL_ESCAPED_WS_LETTERS.has(nextCh) &&
    runEnd + 1 < input.length &&
    (startsNextRedactionAt(input, runEnd + 1) ||
      (nextCh === "t" && isUnquotedAuthScheme(input, start, end, isAuthHeader)))
  ) {
    return { stop: true, pos: end };
  }
  return { stop: false, pos: runEnd };
}

function scanUnquotedTokenEnd(
  input: string,
  start: number,
  enclosingQuotes: readonly EnclosingQuote[] = [],
  isAuthHeader = false,
): number {
  let end = start;
  while (end < input.length) {
    const preserved = matchPreservedMarker(input, end);
    if (preserved) {
      end += preserved.length;
      if (end > start && startsNextRedactionAt(input, end)) {
        break;
      }
      continue;
    }
    if (input[end] === "{" || input[end] === "[") {
      const container = scanContainerEnd(
        input,
        end,
        enclosingQuotes,
        false,
      );
      if (container.end > end) {
        end = container.end;
        continue;
      }
    }
    if (input[end] === BACKSLASH_CHAR) {
      const step = stepUnquotedBackslash(
        input,
        start,
        end,
        enclosingQuotes,
        isAuthHeader,
      );
      if (step.stop) {
        return step.pos;
      }
      end = step.pos;
      continue;
    }
    if (isUnquotedTokenDelimiter(input, end)) {
      break;
    }
    end += 1;
  }
  return end;
}

function findPemTrailerEnd(input: string, afterEnd: number): number {
  let q = afterEnd;
  while (q < input.length) {
    if (input[q] === NEWLINE_CHAR) {
      return q + 1;
    }
    if (input.startsWith(PEM_DASHES, q)) {
      let dashEnd = q + PEM_DASHES.length;
      while (dashEnd < input.length && input[dashEnd] === PEM_DASH_CHAR) {
        dashEnd += 1;
      }
      const nextWord = input
        .slice(dashEnd, dashEnd + PEM_BEGIN_WORD.length)
        .toLowerCase();
      return nextWord === PEM_BEGIN_WORD ? dashEnd - PEM_DASHES.length : dashEnd;
    }
    q += 1;
  }
  return input.length;
}

interface RedactSpan {
  start: number;
  end: number;
  replacement: string;
}

function applySpans(input: string, spans: readonly RedactSpan[]): string {
  let out = "";
  let pos = 0;
  for (const span of spans) {
    if (pos < span.start) {
      out += input.slice(pos, span.start);
    }
    out += span.replacement;
    pos = span.end;
  }
  if (pos < input.length) {
    out += input.slice(pos);
  }
  return out;
}

function collectPemSpans(input: string): RedactSpan[] {
  const spans: RedactSpan[] = [];
  let cursor = 0;
  while (cursor < input.length) {
    PEM_BEGIN_REGEX.lastIndex = cursor;
    const beginMatch = PEM_BEGIN_REGEX.exec(input);
    if (!beginMatch) {
      break;
    }
    PEM_END_REGEX.lastIndex = beginMatch.index + PEM_BEGIN_MARKER.length;
    const endMatch = PEM_END_REGEX.exec(input);
    const end = endMatch
      ? findPemTrailerEnd(input, endMatch.index + PEM_END_MARKER.length)
      : input.length;
    spans.push({
      start: beginMatch.index,
      end,
      replacement: REDACT_PEM_MARKER,
    });
    cursor = end;
  }
  return spans;
}

// Linear O(n) two-marker scan on raw UTF-16 input (avoids full-string toLowerCase() index shifts).
function redactPemBlocks(input: string): string {
  const spans = collectPemSpans(input);
  return spans.length === 0 ? input : applySpans(input, spans);
}

function emitQuotedSpan(
  input: string,
  emitStart: number,
  quoted: ValueSpan,
): ScanStepResult {
  const inner = replacementForText(input.slice(quoted.valStart, quoted.valEnd));
  return {
    emitted: `${input.slice(emitStart, quoted.valStart)}${inner}${input.slice(quoted.valEnd, quoted.nextI)}`,
    nextIndex: quoted.nextI,
  };
}

function tryRedactQuotedValue(
  input: string,
  quotePos: number,
  emitStart: number,
  enclosingQuotes: readonly EnclosingQuote[] = [],
  containerStack: readonly ContainerFrame[] = [],
): ScanStepResult | null {
  const quoted = parseQuotedOrEscapedOuterSpan(
    input,
    quotePos,
    enclosingQuotes,
    containerStack,
  );
  return quoted ? emitQuotedSpan(input, emitStart, quoted) : null;
}

function isUriSchemeChar(ch: string | undefined): boolean {
  return isAsciiAlnumChar(ch) || ch === "+" || ch === "-" || ch === ".";
}

function tryRedactUriCredentials(
  input: string,
  i: number,
): ScanStepResult | null {
  if (!input.startsWith("://", i)) {
    return null;
  }
  // Scan back over RFC 3986 scheme chars, then advance to the first ASCII letter at a
  // non-alphanumeric boundary so `req_1-https://` or `1.https://` match while `1foo://` rejects.
  let runStart = i;
  while (runStart > 0 && isUriSchemeChar(input[runStart - 1])) {
    runStart -= 1;
  }
  let schemeStart = runStart;
  while (schemeStart < i) {
    if (
      ASCII_ALPHA_REGEX.test(input[schemeStart]) &&
      (schemeStart === 0 || !isAsciiAlnumChar(input[schemeStart - 1]))
    ) {
      break;
    }
    schemeStart += 1;
  }
  if (schemeStart >= i) {
    return null;
  }
  const authStart = i + 3;
  let authEnd = authStart;
  while (
    authEnd < input.length &&
    !URI_AUTH_STOP_CHARS.has(input[authEnd]) &&
    !input.startsWith("://", authEnd)
  ) {
    authEnd += 1;
  }
  const userinfoEnd = input.slice(authStart, authEnd).lastIndexOf("@");
  if (userinfoEnd <= 0) {
    return null;
  }
  const userinfo = input.slice(authStart, authStart + userinfoEnd);
  const colonIdx = userinfo.indexOf(":");
  const userPrefix = colonIdx >= 0 ? userinfo.slice(0, colonIdx + 1) : "";
  return {
    emitted: `://${userPrefix}${REDACT_MARKER}@`,
    nextIndex: authStart + userinfoEnd + 1,
  };
}

function tryRedactProxyKey(input: string, i: number): ScanStepResult | null {
  if (
    !input.startsWith(PROXY_KEY_PREFIX, i) ||
    (i > 0 && isIdentChar(input[i - 1]) && !hasAnyEscapedWsBefore(input, i))
  ) {
    return null;
  }

  const bodyStart = i + PROXY_KEY_PREFIX.length;
  let end = bodyStart;
  while (end < input.length) {
    const preserved = matchPreservedMarker(input, end);
    if (preserved) {
      end += preserved.length;
      if (startsNextRedactionAt(input, end)) {
        break;
      }
      continue;
    }
    if (isKeyBoundaryChar(input[end])) {
      break;
    }
    end += 1;
  }
  if (end <= bodyStart) {
    return null;
  }

  const emitted = input.startsWith(REDACT_MARKER, bodyStart)
    ? `${PROXY_KEY_PREFIX}${REDACT_MARKER}`
    : REDACT_KEY_MARKER;
  return { emitted, nextIndex: end };
}

function isBareTokenStartBoundary(input: string, i: number): boolean {
  if (i === 0) return true;
  const prev = input[i - 1];
  return (
    (!isIdentChar(prev) && prev !== PEM_DASH_CHAR && prev !== ".") ||
    hasAnyEscapedWsBefore(input, i)
  );
}

function scanBase64UrlEnd(input: string, start: number): number {
  let end = start;
  while (end < input.length && isBase64UrlChar(input[end])) {
    end += 1;
  }
  return end;
}

function scanDotBase64UrlSegment(
  input: string,
  dotPos: number,
): [number, number] | null {
  if (dotPos >= input.length || input[dotPos] !== ".") {
    return null;
  }
  const segStart = dotPos + 1;
  return [segStart, scanBase64UrlEnd(input, segStart)];
}

function scanTrailingBase64UrlSegments(
  input: string,
  startEnd: number,
): number {
  let end = startEnd;
  while (true) {
    const nextSeg = scanDotBase64UrlSegment(input, end);
    if (!nextSeg || nextSeg[1] <= nextSeg[0]) {
      break;
    }
    end = nextSeg[1];
  }
  return end;
}

function scanJweDirTail(input: string, secondDot: number): number | null {
  const seg3 = scanDotBase64UrlSegment(input, secondDot);
  if (!seg3 || seg3[1] - seg3[0] < 4) {
    return null;
  }
  const seg4 = scanDotBase64UrlSegment(input, seg3[1]);
  if (!seg4 || seg4[1] <= seg4[0]) {
    return null;
  }
  const seg5 = scanDotBase64UrlSegment(input, seg4[1]);
  if (!seg5 || seg5[1] - seg5[0] < 3) {
    return null;
  }
  return seg5[1];
}

function jwtEndAt(input: string, i: number): number | null {
  if (!input.startsWith("eyJ", i)) {
    return null;
  }
  const seg1End = scanBase64UrlEnd(input, i);
  if (seg1End - i < 6) {
    return null;
  }
  const seg2 = scanDotBase64UrlSegment(input, seg1End);
  if (!seg2) {
    return null;
  }
  const [seg2Start, seg2End] = seg2;
  if (seg2End === seg2Start) {
    return scanJweDirTail(input, seg2End);
  }
  if (seg2End - seg2Start < 6) {
    return null;
  }
  const seg3 = scanDotBase64UrlSegment(input, seg2End);
  if (seg3 && seg3[1] - seg3[0] >= 4) {
    return scanTrailingBase64UrlSegments(input, seg3[1]);
  }
  return input.startsWith("eyJ", seg2Start) ? seg2End : null;
}

function bareTokenEndAt(input: string, i: number): number | null {
  const first = input[i];
  if (first !== "e" && first !== "g" && first !== "s" && first !== "y") {
    return null;
  }
  if (!isBareTokenStartBoundary(input, i)) {
    return null;
  }
  if (first === "e") {
    return jwtEndAt(input, i);
  }

  for (const [prefix, minSuffix, allowDotOrDash] of BARE_TOKEN_PREFIX_MIN_SUFFIX) {
    if (!input.startsWith(prefix, i)) {
      continue;
    }
    const bodyStart = i + prefix.length;
    let end = bodyStart;
    while (end < input.length) {
      const ch = input[end];
      if (isIdentChar(ch) || (allowDotOrDash && (ch === "-" || ch === "."))) {
        end += 1;
      } else {
        break;
      }
    }
    while (end > bodyStart && input[end - 1] === ".") {
      end -= 1;
    }
    if (end - bodyStart >= minSuffix) {
      return end;
    }
  }

  return null;
}

function tryRedactBareToken(input: string, i: number): ScanStepResult | null {
  const end = bareTokenEndAt(input, i);
  return end === null ? null : { emitted: REDACT_MARKER, nextIndex: end };
}

function startsWithAsciiIgnoreCase(
  input: string,
  start: number,
  lowerNeedle: string,
): boolean {
  if (start + lowerNeedle.length > input.length) {
    return false;
  }
  for (let k = 0; k < lowerNeedle.length; k += 1) {
    const ch = input.charCodeAt(start + k);
    const lower =
      ch >= ASCII_UPPER_A && ch <= ASCII_UPPER_Z ? ch + ASCII_CASE_OFFSET : ch;
    if (lower !== lowerNeedle.charCodeAt(k)) {
      return false;
    }
  }
  return true;
}

function findStandaloneAuthTokStart(input: string, i: number): number {
  if (!STANDALONE_AUTH_FIRST_CHARS.has(input[i])) {
    return -1;
  }
  for (const scheme of STANDALONE_AUTH_SCHEMES) {
    const after = i + scheme.length;
    if (
      after >= input.length ||
      !startsWithAsciiIgnoreCase(input, i, scheme)
    ) {
      continue;
    }
    const hasWsOrTab =
      isInlineWsChar(input[after]) || escapedTabLenAt(input, after) > 0;
    if (!hasWsOrTab && input[after] !== ":") {
      continue;
    }
    const wsStart = input[after] === ":" ? after + 1 : after;
    const tokStart = skipWsAndEscapedTabs(input, wsStart, false, true);
    if (
      tokStart >= input.length ||
      LINE_BREAK_CHARS.has(input[tokStart]) ||
      escapedLineBreakLenAt(input, tokStart) > 0
    ) {
      return -1;
    }
    return tokStart;
  }
  return -1;
}

function tryRedactStandaloneAuth(
  input: string,
  i: number,
  quoteStack: readonly EnclosingQuote[] = [],
  containerStack: readonly ContainerFrame[] = [],
  multilineFailBudget?: { remaining: number },
): ScanStepResult | null {
  if (
    i > 0 &&
    !isKeyBoundaryChar(input[i - 1]) &&
    !hasAnyEscapedWsBefore(input, i)
  ) {
    return null;
  }

  const tokStart = findStandaloneAuthTokStart(input, i);
  if (tokStart < 0 || tokStart >= input.length) {
    return null;
  }

  const quotedStep =
    tryRedactQuotedValue(input, tokStart, i, quoteStack, containerStack) ??
    tryRedactStructuredValue(
      input,
      tokStart,
      i,
      quoteStack,
      false,
      multilineFailBudget,
    );
  if (quotedStep) {
    return quotedStep;
  }

  const tokEnd = scanUnquotedTokenEnd(input, tokStart, quoteStack);
  if (tokEnd <= tokStart) {
    return null;
  }

  return {
    emitted: `${input.slice(i, tokStart)}${replacementForText(input.slice(tokStart, tokEnd))}`,
    nextIndex: tokEnd,
  };
}

function trySkipQuotedKeyInternalColon(
  input: string,
  pos: number,
  openQuote: QuoteState,
): number | null {
  if (pos >= input.length || input[pos] !== ":") {
    return null;
  }
  let k = pos + 1;
  const limit = Math.min(input.length, k + MAX_KEY_NAMESPACE_SCAN_LEN);
  while (k < limit && isKeyNamespaceChar(input[k])) {
    k += 1;
  }
  const closePos = consumeOptionalClosingKeyQuote(input, k, openQuote);
  if (closePos <= k) {
    return null;
  }
  const openDepth = quoteDepthFromBackslashes(openQuote.q, openQuote.escapeLen);
  const delimPos = skipWsAndEscapedTabs(
    input,
    closePos,
    true,
    openDepth !== null && openDepth > 0,
  );
  return delimPos < input.length && KEY_VALUE_SEPARATORS.has(input[delimPos])
    ? closePos
    : null;
}

function consumeOptionalClosingKeyQuote(
  input: string,
  pos: number,
  openQuote: QuoteState | null,
): number {
  if (!openQuote) return pos;
  const bs = countLeadingBackslashes(input, pos);
  if (pos + bs >= input.length || input[pos + bs] !== openQuote.q) {
    return pos;
  }
  if (bs > 0 && openQuote.q === "`") {
    return pos;
  }
  const closeDepth = quoteDepthFromBackslashes(openQuote.q, bs);
  const openDepth = quoteDepthFromBackslashes(openQuote.q, openQuote.escapeLen);
  return closeDepth !== null && closeDepth === openDepth ? pos + bs + 1 : pos;
}

function extendAuthSchemeValueEnd(
  input: string,
  valEnd: number,
  enclosingQuotes: readonly EnclosingQuote[],
  containerStack: readonly ContainerFrame[],
): number {
  const ws = skipWsAndEscapedTabs(input, valEnd, false, true);
  if (ws <= valEnd || ws >= input.length) {
    return valEnd;
  }

  const tok2Quoted = parseQuotedOrEscapedOuterSpan(
    input,
    ws,
    enclosingQuotes,
    containerStack,
  );
  if (tok2Quoted) {
    return tok2Quoted.nextI;
  }
  const tok2Structured = tryRedactStructuredValue(
    input,
    ws,
    ws,
    enclosingQuotes,
  );
  if (tok2Structured) {
    return tok2Structured.nextIndex;
  }

  const tok2End = scanUnquotedTokenEnd(input, ws, enclosingQuotes);
  return tok2End > ws ? tok2End : valEnd;
}

function startsAuthSchemeWithArg(
  input: string,
  pos: number,
  isAuthHeader: boolean,
): boolean {
  let tokEnd = pos;
  while (
    tokEnd < input.length &&
    !isUnquotedTokenDelimiter(input, tokEnd) &&
    input[tokEnd] !== BACKSLASH_CHAR
  ) {
    tokEnd += 1;
  }
  if (tokEnd <= pos) {
    return false;
  }
  const rawTok = input.slice(pos, tokEnd);
  const candidate = rawTok.endsWith(":") ? rawTok.slice(0, -1) : rawTok;
  if (!isAuthSchemeWord(candidate, isAuthHeader)) {
    return false;
  }
  const ws = skipWsAndEscapedTabs(input, tokEnd, false, true);
  return ws > tokEnd && ws < input.length;
}

function resolveKeyQuoteAndDelimPos(
  input: string,
  keyEnd: number,
  openQuote: QuoteState | null,
  allowEvenTabFromContext: boolean,
): { delimPos: number; keyWasQuoted: boolean; allowEvenTab: boolean } | null {
  const afterKeyQuote = consumeOptionalClosingKeyQuote(input, keyEnd, openQuote);
  let keyQuoteEnd = afterKeyQuote;
  if (afterKeyQuote === keyEnd && openQuote !== null) {
    const internalColonEnd = trySkipQuotedKeyInternalColon(
      input,
      keyEnd,
      openQuote,
    );
    if (internalColonEnd !== null) {
      keyQuoteEnd = internalColonEnd;
    }
  }
  const keyWasQuoted = openQuote !== null && keyQuoteEnd > keyEnd;
  const openDepth = openQuote
    ? quoteDepthFromBackslashes(openQuote.q, openQuote.escapeLen)
    : null;
  const allowEvenTab =
    allowEvenTabFromContext ||
    (keyWasQuoted && openDepth !== null && openDepth > 0);
  const delimPos = skipWsAndEscapedTabs(
    input,
    keyQuoteEnd,
    keyWasQuoted,
    allowEvenTab,
  );
  if (delimPos >= input.length || !KEY_VALUE_SEPARATORS.has(input[delimPos])) {
    return null;
  }
  return { delimPos, keyWasQuoted, allowEvenTab };
}

function resolveKvInlineValuePos(
  input: string,
  afterSepPos: number,
  isAuthHeader: boolean,
  allowDoubleTab: boolean,
): number {
  const oddTabPos = skipWsAndEscapedTabs(input, afterSepPos, false, false);
  if (escapedTabLenAt(input, oddTabPos) <= 0) {
    return oddTabPos;
  }
  const candidate = skipWsAndEscapedTabs(input, oddTabPos, false, true);
  const allowEvenTab =
    allowDoubleTab ||
    (candidate < input.length &&
      (PLAIN_QUOTE_CHARS.has(input[candidate]) ||
        input[candidate] === BACKSLASH_CHAR ||
        matchPreservedMarker(input, candidate) !== null ||
        startsAuthSchemeWithArg(input, candidate, isAuthHeader)));
  return allowEvenTab ? candidate : oddTabPos;
}

function isCookieStopAt(
  input: string,
  pos: number,
  enclosingQuotes: readonly EnclosingQuote[],
): boolean {
  if (pos >= input.length) return true;
  const ch = input[pos];
  if (LINE_BREAK_CHARS.has(ch)) return false;
  if (ch === BACKSLASH_CHAR) {
    return stepCookieBackslash(input, pos, enclosingQuotes) === null;
  }
  return PLAIN_QUOTE_CHARS.has(ch) && hasEnclosingQuote(enclosingQuotes, ch, 0);
}

function extendCookieStructuredEnd(
  input: string,
  valStart: number,
  indentAnchor: number,
  cookieEnd: number,
  structEnd: number,
  enclosingQuotes: readonly EnclosingQuote[],
): number {
  const finalEnd = Math.max(structEnd, cookieEnd);
  if (finalEnd <= cookieEnd || finalEnd >= input.length) {
    return finalEnd;
  }
  const tailStart = skipInlineWs(input, finalEnd);
  if (isCookieStopAt(input, tailStart, enclosingQuotes)) {
    return finalEnd;
  }
  if (
    enclosingQuotes.length > 0 &&
    !hasLineBreakInRange(input, valStart, finalEnd)
  ) {
    const enclosedEnd = scanCookieHeaderSpanEnd(
      input,
      finalEnd,
      indentAnchor,
      enclosingQuotes,
    );
    const rawEnclosedEnd = skipInlineWs(input, enclosedEnd);
    if (
      rawEnclosedEnd >= input.length ||
      LINE_BREAK_CHARS.has(input[rawEnclosedEnd]) ||
      hasLineBreakInRange(input, finalEnd, enclosedEnd) ||
      danglingSecretBridgeStart(input.slice(finalEnd, rawEnclosedEnd)) === null
    ) {
      return Math.max(enclosedEnd, finalEnd);
    }
    return Math.max(
      scanCookieHeaderSpanEnd(input, rawEnclosedEnd, indentAnchor, []),
      finalEnd,
    );
  }
  return Math.max(
    scanCookieHeaderSpanEnd(input, finalEnd, indentAnchor, []),
    finalEnd,
  );
}

function tryRedactCookieAfterNewline(
  input: string,
  i: number,
  anyWsPos: number,
  enclosingQuotes: readonly EnclosingQuote[],
  containerStack: readonly ContainerFrame[],
): ScanStepResult | null {
  if (anyWsPos >= input.length) {
    return null;
  }
  const getLineEnd = () =>
    scanCookieHeaderSpanEnd(input, anyWsPos, anyWsPos, enclosingQuotes);
  const preserved = matchPreservedMarker(input, anyWsPos);
  if (preserved) {
    const lineEnd = getLineEnd();
    if (anyWsPos + preserved.length >= lineEnd) {
      return {
        emitted: `${input.slice(i, anyWsPos)}${preserved}`,
        nextIndex: anyWsPos + preserved.length,
      };
    }
    return {
      emitted: `${input.slice(i, anyWsPos)}${REDACT_MARKER}`,
      nextIndex: lineEnd,
    };
  }
  const structEnd = scanStructuredValueEnd(
    input,
    anyWsPos,
    enclosingQuotes,
    true,
  );
  if (structEnd !== null) {
    const lineEnd = getLineEnd();
    const finalEnd = extendCookieStructuredEnd(
      input,
      anyWsPos,
      anyWsPos,
      lineEnd,
      structEnd,
      enclosingQuotes,
    );
    return {
      emitted: `${input.slice(i, anyWsPos)}${REDACT_MARKER}`,
      nextIndex: finalEnd,
    };
  }
  const quotedSpan = parseQuotedOrEscapedOuterSpan(
    input,
    anyWsPos,
    enclosingQuotes,
    containerStack,
  );
  if (quotedSpan) {
    const lineEnd = getLineEnd();
    if (quotedSpan.nextI >= lineEnd) {
      return emitQuotedSpan(input, i, quotedSpan);
    }
    return {
      emitted: `${input.slice(i, anyWsPos)}${REDACT_MARKER}`,
      nextIndex: lineEnd,
    };
  }
  return null;
}

function tryRedactCookieHeader(
  input: string,
  i: number,
  inlineWsPos: number,
  anyWsPos: number,
  enclosingQuotes: readonly EnclosingQuote[],
  containerStack: readonly ContainerFrame[],
): ScanStepResult | null {
  const valStart = findCookieValueStart(input, inlineWsPos, i);
  if (valStart < 0) {
    return tryRedactCookieAfterNewline(
      input,
      i,
      anyWsPos,
      enclosingQuotes,
      containerStack,
    );
  }
  const cookieEnd = scanCookieHeaderSpanEnd(
    input,
    valStart,
    i,
    enclosingQuotes,
  );
  if (cookieEnd <= valStart) {
    const quotedSpan = parseQuotedOrEscapedOuterSpan(
      input,
      valStart,
      enclosingQuotes,
      containerStack,
    );
    if (!quotedSpan) {
      return null;
    }
    const afterQ = skipInlineWs(input, quotedSpan.nextI);
    const atLineBreak =
      afterQ < input.length && LINE_BREAK_CHARS.has(input[afterQ]);
    const atLineEnd = afterQ >= input.length || atLineBreak;
    const hasContinuation =
      atLineBreak &&
      isCookieContinuationLine(
        input,
        advanceSingleLineBreak(input, afterQ),
        getLineIndent(input, i),
      );
    if ((quotedSpan.nextI === quotedSpan.valEnd || atLineEnd) && !hasContinuation) {
      const replacement = replacementForText(
        input.slice(quotedSpan.valStart, quotedSpan.valEnd),
      );
      return {
        emitted: `${input.slice(i, valStart)}${replacement}`,
        nextIndex: quotedSpan.nextI,
      };
    }
    return emitQuotedSpan(input, i, quotedSpan);
  }
  if (valStart > inlineWsPos) {
    const quotedSpan = parseQuotedOrEscapedOuterSpan(
      input,
      valStart,
      enclosingQuotes,
      containerStack,
    );
    if (quotedSpan && quotedSpan.nextI >= cookieEnd) {
      return emitQuotedSpan(input, i, quotedSpan);
    }
  }
  const structEnd = scanStructuredValueEnd(
    input,
    valStart,
    enclosingQuotes,
    true,
  );
  const finalEnd =
    structEnd !== null
      ? extendCookieStructuredEnd(
          input,
          valStart,
          i,
          cookieEnd,
          structEnd,
          enclosingQuotes,
        )
      : cookieEnd;
  const replacement = replacementForText(input.slice(valStart, finalEnd));
  return {
    emitted: `${input.slice(i, valStart)}${replacement}`,
    nextIndex: finalEnd,
  };
}

interface KvMeta {
  pos: number;
  fullKey: string;
  keyKind: SensitiveKeyKind;
  keyWasQuoted: boolean;
  allowDoubleTab: boolean;
}

function tryRedactKeyValue(
  input: string,
  i: number,
  openQuote: QuoteState | null,
  quoteStack: readonly EnclosingQuote[],
  containerStack: readonly ContainerFrame[],
  multilineFailBudget: { remaining: number },
): ScanStepResult | null {
  if (
    i > 0 &&
    !isKeyBoundaryChar(input[i - 1]) &&
    !hasAnyEscapedWsBefore(input, i)
  ) {
    return null;
  }

  let keyEnd = i;
  while (keyEnd < input.length && !isKeyBoundaryChar(input[keyEnd])) {
    keyEnd += 1;
  }
  if (keyEnd === i || isEscapedWsNonSecretKey(input, i, keyEnd)) {
    return null;
  }
  const fullKey = input.slice(i, keyEnd);
  const keyKind = classifySensitiveKey(fullKey);
  if (keyKind === "none") {
    return null;
  }

  const stackHasEscaped = quoteStack.some((item) => item.depth > 0);
  const resolved = resolveKeyQuoteAndDelimPos(
    input,
    keyEnd,
    openQuote,
    stackHasEscaped,
  );
  if (!resolved) {
    return null;
  }

  const topQuote =
    quoteStack.length > 0 ? quoteStack[quoteStack.length - 1] : null;
  const shouldPopKeyQuote =
    resolved.keyWasQuoted &&
    openQuote !== null &&
    openQuote.stackDepth !== null &&
    topQuote !== null &&
    topQuote.q === openQuote.q &&
    topQuote.depth === openQuote.stackDepth;
  const enclosingQuotes = shouldPopKeyQuote
    ? quoteStack.slice(0, -1)
    : quoteStack;
  const step = tryRedactKeyValueBody(
    input,
    i,
    {
      pos: resolved.delimPos,
      fullKey,
      keyKind,
      keyWasQuoted: resolved.keyWasQuoted,
      allowDoubleTab: resolved.allowEvenTab,
    },
    enclosingQuotes,
    containerStack,
    multilineFailBudget,
  );
  if (!step || !shouldPopKeyQuote) {
    return step;
  }
  return { ...step, popKeyQuote: true };
}

function isCookieSecretKey(
  fullKey: string,
  keyKind: SensitiveKeyKind,
): boolean {
  return keyKind === "secret" && fullKey.toLowerCase().endsWith("cookie");
}

function tryRedactKeyValueBody(
  input: string,
  i: number,
  meta: KvMeta,
  enclosingQuotes: readonly EnclosingQuote[],
  containerStack: readonly ContainerFrame[],
  multilineFailBudget: { remaining: number },
): ScanStepResult | null {
  const { pos, fullKey, keyKind, keyWasQuoted, allowDoubleTab } = meta;
  const isAuthHeader = fullKey.toLowerCase().endsWith(AUTHORIZATION_SUFFIX);
  const inlineWsPos = resolveKvInlineValuePos(
    input,
    pos + 1,
    isAuthHeader,
    allowDoubleTab,
  );
  const anyWsPos = skipAllWs(input, inlineWsPos);
  const hasNewlineWs = hasLineBreakInRange(input, inlineWsPos, anyWsPos);
  const enclosingForAny = hasNewlineWs ? [] : enclosingQuotes;
  const containerForAny = hasNewlineWs ? [] : containerStack;

  const isCookieKey = isCookieSecretKey(fullKey, keyKind);

  // Branch A: unquoted Cookie / Set-Cookie header line, HTTP obs-fold continuations, or structured arrays/objects
  if (isCookieKey && !keyWasQuoted) {
    return tryRedactCookieHeader(
      input,
      i,
      inlineWsPos,
      anyWsPos,
      enclosingForAny,
      containerForAny,
    );
  }

  if (keyKind === "secret") {
    const preserved = matchPreservedMarker(input, anyWsPos);
    if (preserved && isUnquotedTokenDelimiter(input, anyWsPos + preserved.length)) {
      return {
        emitted: `${input.slice(i, anyWsPos)}${preserved}`,
        nextIndex: anyWsPos + preserved.length,
      };
    }
    const structuredStep = tryRedactStructuredValue(
      input,
      anyWsPos,
      i,
      enclosingForAny,
      isCookieKey && keyWasQuoted,
      isCookieKey ? undefined : multilineFailBudget,
    );
    if (structuredStep) {
      return structuredStep;
    }
  }

  const quotedStep = tryRedactQuotedValue(
    input,
    anyWsPos,
    i,
    enclosingForAny,
    containerForAny,
  );
  if (quotedStep) {
    return quotedStep;
  }

  if (keyKind !== "secret" || inlineWsPos >= input.length || anyWsPos !== inlineWsPos) {
    return null;
  }

  let valEnd = scanUnquotedTokenEnd(
    input,
    inlineWsPos,
    enclosingQuotes,
    isAuthHeader,
  );
  if (valEnd <= inlineWsPos) {
    return null;
  }

  const firstTok = input.slice(inlineWsPos, valEnd);
  if (PRESERVED_MARKER_SET.has(firstTok)) {
    return {
      emitted: `${input.slice(i, inlineWsPos)}${firstTok}`,
      nextIndex: valEnd,
    };
  }

  const authCandidate = firstTok.endsWith(":") ? firstTok.slice(0, -1) : firstTok;
  if (isAuthSchemeWord(authCandidate, isAuthHeader)) {
    valEnd = extendAuthSchemeValueEnd(
      input,
      valEnd,
      enclosingQuotes,
      containerStack,
    );
  }

  return {
    emitted: `${input.slice(i, inlineWsPos)}${REDACT_MARKER}`,
    nextIndex: valEnd,
  };
}

function pruneContainerStack(
  containerStack: ContainerFrame[],
  quoteDepth: number,
): void {
  while (
    containerStack.length > 0 &&
    containerStack[containerStack.length - 1].quoteDepth > quoteDepth
  ) {
    containerStack.pop();
  }
}

function updateContainerStack(
  ch: string,
  quoteDepth: number,
  containerStack: ContainerFrame[],
): void {
  if (ch === "[" || ch === "{") {
    // Evict the oldest '(' when full so JSON '['/'{' slots stay available under deep paren nesting.
    if (containerStack.length === MAX_CONTAINER_STACK_DEPTH) {
      const parenIdx = containerStack.findIndex((frame) => frame.ch === "(");
      if (parenIdx >= 0) {
        containerStack.splice(parenIdx, 1);
      }
    }
    if (containerStack.length < MAX_CONTAINER_STACK_DEPTH) {
      containerStack.push({ ch, quoteDepth });
    }
    return;
  }
  if (ch === "(") {
    if (containerStack.length < MAX_CONTAINER_STACK_DEPTH) {
      containerStack.push({ ch, quoteDepth });
    }
    return;
  }
  if (ch === ")") {
    const top = containerStack[containerStack.length - 1];
    if (top && top.ch === "(" && top.quoteDepth === quoteDepth) {
      containerStack.pop();
    }
    return;
  }
  if (ch !== "]" && ch !== "}") {
    return;
  }
  const openCh = ch === "]" ? "[" : "{";
  for (let idx = containerStack.length - 1; idx >= 0; idx -= 1) {
    if (
      containerStack[idx].ch === openCh &&
      containerStack[idx].quoteDepth === quoteDepth
    ) {
      containerStack.length = idx;
      break;
    }
  }
}

function classifyQuoteEndingAt(
  input: string,
  quotePos: number,
): QuoteState | null {
  if (quotePos < 0 || quotePos >= input.length) {
    return null;
  }
  const q = input[quotePos];
  if (!PLAIN_QUOTE_CHARS.has(q)) {
    return null;
  }
  const bs = countTrailingBackslashes(input, quotePos);
  const stackDepth = quoteDepthFromBackslashes(q, bs);
  if (stackDepth === null) {
    return null;
  }
  return {
    q,
    escapeLen: ESCAPABLE_QUOTE_CHARS.has(q) ? bs : 0,
    stackDepth,
  };
}

function quoteParitySlot(
  ch: string,
  depth: number,
): LineParitySlotIndex | null {
  if (depth === 0) {
    if (ch === '"') return SLOT_DQ_D0;
    if (ch === "'") return SLOT_SQ_D0;
    if (ch === "`") return SLOT_BT_D0;
    return null;
  }
  if (depth === 1) {
    if (ch === '"') return SLOT_DQ_D1;
    if (ch === "'") return SLOT_SQ_D1;
    return null;
  }
  if (depth === 3) {
    if (ch === '"') return SLOT_DQ_D3;
    if (ch === "'") return SLOT_SQ_D3;
    return null;
  }
  if (depth === 7) {
    if (ch === '"') return SLOT_DQ_D7;
    if (ch === "'") return SLOT_SQ_D7;
    return null;
  }
  return null;
}

function isStrayClosingQuoteAt(
  input: string,
  quoteStart: number,
  quoteEnd: number,
  allowQuoteOrNlPrev: boolean,
): boolean {
  if (quoteStart <= 0) return false;
  const prevCh = input[quoteStart - 1];
  const validPrev =
    isAsciiAlnumChar(prevCh) ||
    prevCh === "}" ||
    prevCh === "]" ||
    prevCh === ")" ||
    (allowQuoteOrNlPrev &&
      (PLAIN_QUOTE_CHARS.has(prevCh) || LINE_BREAK_CHARS.has(prevCh)));
  return validPrev && isClosingQuoteAfterWs(input, quoteEnd);
}

function lookupSqDecision(
  decisions: readonly SqLineDecision[],
  targetPos: number,
): boolean | null {
  let lo = 0;
  let hi = decisions.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const pos = decisions[mid].pos;
    if (pos === targetPos) {
      return decisions[mid].suppress;
    }
    if (pos < targetPos) {
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return null;
}

interface SqQuoteInfo {
  readonly pos: number;
  readonly alnumPrev: boolean;
  readonly closingAfterWs: boolean;
  readonly sensitiveKvOpener: boolean;
  readonly isCookieSpan: boolean;
}

type LineValueSkip =
  | { readonly kind: "skip"; readonly pos: number }
  | {
      readonly kind: "pendingTarget";
      readonly pos: number;
      readonly quotePos: number;
    };

interface LineValueScanOpts {
  readonly isAuthHeader: boolean;
  readonly allowStructured: boolean;
  readonly allowUnquoted: boolean;
  readonly allowAuthExtend: boolean;
}

interface SqLineScan {
  readonly lineEnd: number;
  readonly quotes: SqQuoteInfo[];
}

interface SqLineState {
  p: number;
  openQuote: QuoteState | null;
  nonSqQuotes: EnclosingQuote[];
  pendingSensitiveValPos: number | null;
  readonly target: EnclosingQuote;
}

interface SqDpScore {
  readonly cookieCuts: number;
  readonly sensitiveBadCloses: number;
  readonly badCloses: number;
  readonly endOpen: boolean;
  readonly firstBadPos: number;
}

function findLineEnd(input: string, start: number): number {
  let end = start;
  while (end < input.length && !LINE_BREAK_CHARS.has(input[end])) {
    end += 1;
  }
  return end;
}

function hasTargetQuoteAtDepth(
  input: string,
  start: number,
  end: number,
  target: EnclosingQuote,
): boolean {
  let bs = 0;
  for (let idx = start; idx < end; idx += 1) {
    const ch = input[idx];
    if (ch === BACKSLASH_CHAR) {
      bs += 1;
      continue;
    }
    if (
      ch === target.q &&
      quoteDepthFromBackslashes(ch, bs) === target.depth
    ) {
      return true;
    }
    bs = 0;
  }
  return false;
}

function openQuoteAfterSkip(
  lineInput: string,
  pos: number,
): QuoteState | null {
  if (pos > 0 && pos < lineInput.length && !isKeyBoundaryChar(lineInput[pos])) {
    return classifyQuoteEndingAt(lineInput, pos - 1);
  }
  return null;
}

function isTargetSpanCutByEnclosing(
  lineInput: string,
  valPos: number,
  nextI: number,
  enclosing: readonly EnclosingQuote[],
  target: EnclosingQuote,
): boolean {
  const encWithTarget: EnclosingQuote[] = [...enclosing, target];
  const encSpan = parseQuotedOrEscapedOuterSpan(
    lineInput,
    valPos,
    encWithTarget,
    [],
  );
  return encSpan === null || encSpan.nextI !== nextI;
}

// Scans one redacted value span within `lineInput` starting at `valPos` using the same
// marker/container/quote/token/auth parsers as `tryRedactKeyValueBody` and `tryRedactStandaloneAuth`.
function scanSingleLineValueSkip(
  lineInput: string,
  valPos: number,
  enclosing: readonly EnclosingQuote[],
  target: EnclosingQuote,
  opts: LineValueScanOpts,
): LineValueSkip | null {
  const lineEnd = lineInput.length;
  if (valPos >= lineEnd) {
    return null;
  }
  if (opts.allowStructured) {
    const preserved = matchPreservedMarker(lineInput, valPos);
    if (
      preserved &&
      isUnquotedTokenDelimiter(lineInput, valPos + preserved.length)
    ) {
      return { kind: "skip", pos: valPos + preserved.length };
    }
    const structEnd = scanStructuredValueEnd(lineInput, valPos, enclosing, false);
    if (structEnd !== null) {
      return { kind: "skip", pos: structEnd };
    }
  }
  const opener = detectQuoteOpenerAt(lineInput, valPos);
  if (opener !== null) {
    const span = parseQuotedOrEscapedOuterSpan(lineInput, valPos, enclosing, []);
    if (span !== null) {
      if (
        opener.q === target.q &&
        opener.depth === target.depth &&
        isTargetSpanCutByEnclosing(
          lineInput,
          valPos,
          span.nextI,
          enclosing,
          target,
        )
      ) {
        return {
          kind: "pendingTarget",
          pos: valPos,
          quotePos: valPos + opener.openLen - 1,
        };
      }
      return { kind: "skip", pos: span.nextI };
    }
  }
  if (!opts.allowUnquoted) {
    return null;
  }
  const rawEnd = scanUnquotedTokenEnd(
    lineInput,
    valPos,
    enclosing,
    opts.isAuthHeader,
  );
  if (rawEnd <= valPos) {
    return null;
  }
  if (!opts.allowAuthExtend) {
    return { kind: "skip", pos: rawEnd };
  }
  const rawTok = lineInput.slice(valPos, rawEnd);
  if (PRESERVED_MARKER_SET.has(rawTok)) {
    return { kind: "skip", pos: rawEnd };
  }
  const authCandidate = rawTok.endsWith(":") ? rawTok.slice(0, -1) : rawTok;
  if (!isAuthSchemeWord(authCandidate, opts.isAuthHeader)) {
    return { kind: "skip", pos: rawEnd };
  }
  const ws = skipWsAndEscapedTabs(lineInput, rawEnd, false, true);
  if (ws > rawEnd && ws < lineEnd) {
    const argSkip = scanSingleLineValueSkip(lineInput, ws, enclosing, target, {
      isAuthHeader: false,
      allowStructured: true,
      allowUnquoted: true,
      allowAuthExtend: false,
    });
    if (argSkip !== null) {
      return argSkip;
    }
  }
  return { kind: "skip", pos: rawEnd };
}

function applySqLineSkip(
  lineInput: string,
  state: SqLineState,
  skip: LineValueSkip | null,
  popKeyQuote = false,
): boolean {
  if (skip === null) {
    return false;
  }
  if (skip.kind === "pendingTarget") {
    if (popKeyQuote && state.nonSqQuotes.length > 0) {
      state.nonSqQuotes.pop();
    }
    state.pendingSensitiveValPos = skip.quotePos;
    state.p = skip.pos;
    state.openQuote = null;
    return true;
  }
  if (skip.pos > state.p) {
    if (popKeyQuote && state.nonSqQuotes.length > 0) {
      state.nonSqQuotes.pop();
    }
    state.p = skip.pos;
    state.openQuote = openQuoteAfterSkip(lineInput, state.p);
    return true;
  }
  return false;
}

function trySkipSqLineKv(
  lineInput: string,
  state: SqLineState,
  quotesOut: SqQuoteInfo[],
): boolean {
  const lineEnd = lineInput.length;
  let keyEnd = state.p;
  while (keyEnd < lineEnd && !isKeyBoundaryChar(lineInput[keyEnd])) {
    keyEnd += 1;
  }
  if (keyEnd <= state.p || isEscapedWsNonSecretKey(lineInput, state.p, keyEnd)) {
    return false;
  }
  const fullKey = lineInput.slice(state.p, keyEnd);
  const keyKind = classifySensitiveKey(fullKey);
  if (keyKind === "none") {
    return false;
  }
  const isAuthHeader = fullKey.toLowerCase().endsWith(AUTHORIZATION_SUFFIX);
  const stackHasEscaped = state.nonSqQuotes.some((item) => item.depth > 0);
  const resolved = resolveKeyQuoteAndDelimPos(
    lineInput,
    keyEnd,
    state.openQuote,
    stackHasEscaped,
  );
  if (resolved === null) {
    return false;
  }
  const topNonSq =
    state.nonSqQuotes.length > 0
      ? state.nonSqQuotes[state.nonSqQuotes.length - 1]
      : null;
  const shouldPopKeyQuote =
    resolved.keyWasQuoted &&
    state.openQuote !== null &&
    state.openQuote.stackDepth !== null &&
    topNonSq !== null &&
    topNonSq.q === state.openQuote.q &&
    topNonSq.depth === state.openQuote.stackDepth;
  const valEnclosing = shouldPopKeyQuote
    ? state.nonSqQuotes.slice(0, -1)
    : state.nonSqQuotes;
  const valPos = resolveKvInlineValuePos(
    lineInput,
    resolved.delimPos + 1,
    isAuthHeader,
    resolved.allowEvenTab,
  );
  const anyWsPos = skipAllWs(lineInput, valPos);
  if (isCookieSecretKey(fullKey, keyKind) && !resolved.keyWasQuoted) {
    const cookieEnd = scanCookieHeaderSpanEnd(
      lineInput,
      valPos,
      state.p,
      valEnclosing,
    );
    if (cookieEnd <= valPos) {
      const skip = scanSingleLineValueSkip(
        lineInput,
        valPos,
        valEnclosing,
        state.target,
        {
          isAuthHeader: false,
          allowStructured: false,
          allowUnquoted: false,
          allowAuthExtend: false,
        },
      );
      return applySqLineSkip(lineInput, state, skip, false);
    }
    const structEnd = scanStructuredValueEnd(
      lineInput,
      valPos,
      valEnclosing,
      true,
    );
    const finalEnd =
      structEnd !== null
        ? extendCookieStructuredEnd(
            lineInput,
            valPos,
            state.p,
            cookieEnd,
            structEnd,
            valEnclosing,
          )
        : cookieEnd;
    if (hasTargetQuoteAtDepth(lineInput, valPos, finalEnd, state.target)) {
      quotesOut.push({
        pos: valPos,
        alnumPrev: false,
        closingAfterWs: false,
        sensitiveKvOpener: false,
        isCookieSpan: true,
      });
    }
    return applySqLineSkip(
      lineInput,
      state,
      { kind: "skip", pos: finalEnd },
      false,
    );
  }
  const isSecret = keyKind === "secret";
  const allowUnquoted = isSecret && anyWsPos === valPos;
  const skip = scanSingleLineValueSkip(
    lineInput,
    anyWsPos,
    valEnclosing,
    state.target,
    {
      isAuthHeader,
      allowStructured: isSecret,
      allowUnquoted,
      allowAuthExtend: allowUnquoted,
    },
  );
  return applySqLineSkip(lineInput, state, skip, shouldPopKeyQuote);
}

function trySkipSqLineRedaction(
  lineInput: string,
  state: SqLineState,
  canStartTok: boolean,
  quotesOut: SqQuoteInfo[],
): boolean {
  const ch = lineInput[state.p];
  if (ch === "a") {
    const proxyStep = tryRedactProxyKey(lineInput, state.p);
    if (
      proxyStep !== null &&
      applySqLineSkip(lineInput, state, {
        kind: "skip",
        pos: proxyStep.nextIndex,
      })
    ) {
      return true;
    }
  }
  if (canStartTok) {
    const tokStart = findStandaloneAuthTokStart(lineInput, state.p);
    if (tokStart >= 0) {
      const skip = scanSingleLineValueSkip(
        lineInput,
        tokStart,
        state.nonSqQuotes,
        state.target,
        {
          isAuthHeader: false,
          allowStructured: true,
          allowUnquoted: true,
          allowAuthExtend: false,
        },
      );
      if (applySqLineSkip(lineInput, state, skip)) {
        return true;
      }
    }
  }
  if (ch === ":") {
    const uriStep = tryRedactUriCredentials(lineInput, state.p);
    if (
      uriStep !== null &&
      applySqLineSkip(lineInput, state, {
        kind: "skip",
        pos: uriStep.nextIndex,
      })
    ) {
      return true;
    }
  }
  if (
    canStartTok &&
    !isKeyBoundaryChar(ch) &&
    trySkipSqLineKv(lineInput, state, quotesOut)
  ) {
    return true;
  }
  if (ch === "e" || ch === "g" || ch === "s" || ch === "y") {
    const bareEnd = bareTokenEndAt(lineInput, state.p);
    if (
      bareEnd !== null &&
      applySqLineSkip(lineInput, state, { kind: "skip", pos: bareEnd })
    ) {
      return true;
    }
  }
  return false;
}

// Single-pass forward scan of `[i + 1, lineEnd)` collecting quotes matching `target`
// while reusing the real redaction parsers to skip redacted spans and avoiding raw parity checks.
function collectLineQuotes(
  input: string,
  i: number,
  target: EnclosingQuote,
  targetSlot: LineParitySlotIndex,
  ctx: ScanContext,
): SqLineScan {
  const lineEnd = findLineEnd(input, i + 1);
  const lineInput = input.slice(0, lineEnd);
  const quotes: SqQuoteInfo[] = [
    {
      pos: i,
      alnumPrev: false,
      closingAfterWs: true,
      sensitiveKvOpener: false,
      isCookieSpan: false,
    },
  ];
  const nonSqQuotes = ctx.quoteStack.filter(
    (item) => !(item.q === target.q && item.depth === target.depth),
  );
  let unclosedMask = ctx.unclosedBeforeNlMask & ~(1 << targetSlot);
  let bs = 0;
  const state: SqLineState = {
    p: i + 1,
    openQuote: null,
    nonSqQuotes,
    pendingSensitiveValPos: null,
    target,
  };
  const poppedKeyQuote = (
    nbPos: number,
    q: string,
    escapeLen: number,
  ): QuoteState | null =>
    nbPos < lineEnd && !isKeyBoundaryChar(lineInput[nbPos])
      ? { q, escapeLen, stackDepth: null }
      : null;
  while (state.p < lineEnd) {
    const ch = lineInput[state.p];
    if (ch === BACKSLASH_CHAR) {
      bs += 1;
      state.openQuote = null;
      state.p += 1;
      continue;
    }
    const curBs = bs;
    bs = 0;
    if (PLAIN_QUOTE_CHARS.has(ch)) {
      const qDepth = quoteDepthFromBackslashes(ch, curBs);
      const escapeLen = ESCAPABLE_QUOTE_CHARS.has(ch) ? curBs : 0;
      if (qDepth === null) {
        state.openQuote = null;
      } else if (ch === target.q && qDepth === target.depth) {
        const alnumPrev =
          target.q === "'" &&
          target.depth === 0 &&
          curBs === 0 &&
          state.p > 0 &&
          isAsciiAlnumChar(lineInput[state.p - 1]);
        const closingAfterWs = isClosingQuoteAfterWs(input, state.p + 1);
        const isPending = state.pendingSensitiveValPos === state.p;
        if (isPending) {
          state.pendingSensitiveValPos = null;
        }
        quotes.push({
          pos: state.p,
          alnumPrev,
          closingAfterWs,
          sensitiveKvOpener: isPending,
          isCookieSpan: false,
        });
        state.openQuote = { q: ch, escapeLen, stackDepth: target.depth };
      } else if (ch === "'" && qDepth === 0) {
        const top =
          state.nonSqQuotes.length > 0
            ? state.nonSqQuotes[state.nonSqQuotes.length - 1]
            : null;
        if (top !== null && top.q === "'" && top.depth === 0) {
          state.nonSqQuotes.pop();
          state.openQuote = poppedKeyQuote(state.p + 1, ch, 0);
        } else if (
          curBs === 0 &&
          state.p > 0 &&
          isAsciiAlnumChar(lineInput[state.p - 1])
        ) {
          state.openQuote = poppedKeyQuote(state.p + 1, ch, 0);
        } else {
          const maskBit = 1 << SLOT_SQ_D0;
          const allowPrev = (unclosedMask & maskBit) !== 0;
          if (
            isStrayClosingQuoteAt(
              input,
              state.p - curBs,
              state.p + 1,
              allowPrev,
            )
          ) {
            unclosedMask &= ~maskBit;
            state.openQuote = poppedKeyQuote(state.p + 1, ch, 0);
          } else {
            if (state.nonSqQuotes.length < MAX_ENCLOSING_QUOTE_DEPTH) {
              state.nonSqQuotes.push({ q: "'", depth: 0 });
            }
            state.openQuote = { q: ch, escapeLen: 0, stackDepth: 0 };
          }
        }
      } else {
        let foundIdx = -1;
        for (let idx = state.nonSqQuotes.length - 1; idx >= 0; idx -= 1) {
          if (
            state.nonSqQuotes[idx].q === ch &&
            state.nonSqQuotes[idx].depth === qDepth
          ) {
            foundIdx = idx;
            break;
          }
        }
        if (foundIdx >= 0) {
          state.nonSqQuotes.length = foundIdx;
          state.openQuote = poppedKeyQuote(state.p + 1, ch, escapeLen);
        } else {
          const slotIdx = quoteParitySlot(ch, qDepth);
          let suppressed = false;
          if (slotIdx !== null) {
            const maskBit = 1 << slotIdx;
            const allowPrev = (unclosedMask & maskBit) !== 0;
            suppressed = isStrayClosingQuoteAt(
              input,
              state.p - curBs,
              state.p + 1,
              allowPrev,
            );
            if (suppressed) {
              unclosedMask &= ~maskBit;
            }
          }
          if (suppressed) {
            state.openQuote = poppedKeyQuote(state.p + 1, ch, escapeLen);
          } else {
            if (state.nonSqQuotes.length < MAX_ENCLOSING_QUOTE_DEPTH) {
              state.nonSqQuotes.push({ q: ch, depth: qDepth });
            }
            state.openQuote = { q: ch, escapeLen, stackDepth: qDepth };
          }
        }
      }
      state.p += 1;
      continue;
    }
    const canStartTok =
      state.p === i + 1 ||
      isKeyBoundaryChar(lineInput[state.p - 1]) ||
      hasAnyEscapedWsBefore(lineInput, state.p);
    if (trySkipSqLineRedaction(lineInput, state, canStartTok, quotes)) {
      continue;
    }
    if (!isKeyNamespaceChar(ch)) {
      state.openQuote = null;
    }
    state.p += 1;
  }
  return { lineEnd, quotes };
}

// Minimize `(cookieCuts asc, sensitiveBadCloses asc, badCloses asc, endOpen asc, firstBadPos desc)`; exact ties return true (fail-closed).
function isSqScoreLe(a: SqDpScore, b: SqDpScore): boolean {
  if (a.cookieCuts !== b.cookieCuts) {
    return a.cookieCuts < b.cookieCuts;
  }
  if (a.sensitiveBadCloses !== b.sensitiveBadCloses) {
    return a.sensitiveBadCloses < b.sensitiveBadCloses;
  }
  if (a.badCloses !== b.badCloses) {
    return a.badCloses < b.badCloses;
  }
  if (a.endOpen !== b.endOpen) {
    return !a.endOpen;
  }
  return a.firstBadPos >= b.firstBadPos;
}

function shouldSuppressStrayQuote(
  input: string,
  i: number,
  target: EnclosingQuote,
  slotIdx: LineParitySlotIndex,
  ctx: ScanContext,
): boolean {
  const cached = ctx.lineQuoteDecisions[slotIdx];
  if (cached !== null && cached.start <= i && i < cached.lineEnd) {
    const found = lookupSqDecision(cached.decisions, i);
    return found !== null ? found : true;
  }
  const { lineEnd, quotes } = collectLineQuotes(input, i, target, slotIdx, ctx);
  const decisions: SqLineDecision[] = [];
  let closedScore: SqDpScore = {
    cookieCuts: 0,
    sensitiveBadCloses: 0,
    badCloses: 0,
    endOpen: false,
    firstBadPos: lineEnd,
  };
  let openPlainScore: SqDpScore = {
    cookieCuts: 0,
    sensitiveBadCloses: 0,
    badCloses: 0,
    endOpen: true,
    firstBadPos: lineEnd,
  };
  let openValueScore: SqDpScore = {
    cookieCuts: 0,
    sensitiveBadCloses: 0,
    badCloses: 0,
    endOpen: true,
    firstBadPos: lineEnd,
  };
  for (let k = quotes.length - 1; k >= 0; k -= 1) {
    const info = quotes[k];
    if (info.isCookieSpan) {
      const cutScore: SqDpScore = {
        cookieCuts: closedScore.cookieCuts + 1,
        sensitiveBadCloses: closedScore.sensitiveBadCloses,
        badCloses: closedScore.badCloses + 1,
        endOpen: closedScore.endOpen,
        firstBadPos: info.pos,
      };
      openPlainScore = cutScore;
      openValueScore = cutScore;
      continue;
    }
    decisions.push({
      pos: info.pos,
      suppress: isSqScoreLe(closedScore, openPlainScore),
    });
    const plainBad = info.sensitiveKvOpener || !info.closingAfterWs;
    const nextOpenPlain: SqDpScore = {
      cookieCuts: closedScore.cookieCuts,
      sensitiveBadCloses:
        closedScore.sensitiveBadCloses + (info.sensitiveKvOpener ? 1 : 0),
      badCloses: closedScore.badCloses + (plainBad ? 1 : 0),
      endOpen: closedScore.endOpen,
      firstBadPos: plainBad ? info.pos : closedScore.firstBadPos,
    };
    const valBad = !info.closingAfterWs;
    const nextOpenValue: SqDpScore = {
      cookieCuts: closedScore.cookieCuts,
      sensitiveBadCloses: closedScore.sensitiveBadCloses,
      badCloses: closedScore.badCloses + (valBad ? 1 : 0),
      endOpen: closedScore.endOpen,
      firstBadPos: valBad ? info.pos : closedScore.firstBadPos,
    };
    let nextClosed: SqDpScore;
    if (info.alnumPrev) {
      nextClosed = closedScore;
    } else if (info.closingAfterWs) {
      nextClosed = openPlainScore;
    } else {
      nextClosed = openValueScore;
    }
    closedScore = nextClosed;
    openPlainScore = nextOpenPlain;
    openValueScore = nextOpenValue;
  }
  decisions.reverse();
  ctx.lineQuoteDecisions[slotIdx] = { start: i, lineEnd, decisions };
  return decisions[0].suppress;
}

function consumeStrayClosingQuote(
  input: string,
  i: number,
  ch: string,
  depth: number,
  bs: number,
  ctx: ScanContext,
): boolean {
  const slotIdx = quoteParitySlot(ch, depth);
  if (slotIdx === null) {
    return false;
  }
  const maskBit = 1 << slotIdx;
  const allowQuoteOrNlPrev = (ctx.unclosedBeforeNlMask & maskBit) !== 0;
  if (!isStrayClosingQuoteAt(input, i - bs, i + 1, allowQuoteOrNlPrev)) {
    return false;
  }
  const shouldSuppress = shouldSuppressStrayQuote(
    input,
    i,
    { q: ch, depth },
    slotIdx,
    ctx,
  );
  if (shouldSuppress) {
    ctx.unclosedBeforeNlMask &= ~maskBit;
  }
  return shouldSuppress;
}

function updateEnclosingQuoteStack(
  input: string,
  i: number,
  ch: string,
  depth: number,
  bs: number,
  ctx: ScanContext,
): QuoteState | null {
  const escapeLen = ESCAPABLE_QUOTE_CHARS.has(ch) ? bs : 0;
  const quoteStack = ctx.quoteStack;
  const poppedKeyQuote = (): QuoteState | null =>
    i + 1 < input.length && !isKeyBoundaryChar(input[i + 1])
      ? { q: ch, escapeLen, stackDepth: null }
      : null;

  if (ch === "'" && depth === 0) {
    const top = quoteStack.length > 0 ? quoteStack[quoteStack.length - 1] : null;
    if (top !== null && top.q === "'" && top.depth === 0) {
      quoteStack.pop();
      return poppedKeyQuote();
    }
    if (
      (i > 0 && isAsciiAlnumChar(input[i - 1])) ||
      consumeStrayClosingQuote(input, i, "'", 0, bs, ctx)
    ) {
      return poppedKeyQuote();
    }
    const pushed = quoteStack.length < MAX_ENCLOSING_QUOTE_DEPTH;
    if (pushed) {
      quoteStack.push({ q: "'", depth: 0 });
    }
    return { q: "'", escapeLen, stackDepth: pushed ? 0 : null };
  }

  for (let idx = quoteStack.length - 1; idx >= 0; idx -= 1) {
    if (quoteStack[idx].q === ch && quoteStack[idx].depth === depth) {
      quoteStack.length = idx;
      return poppedKeyQuote();
    }
  }
  if (consumeStrayClosingQuote(input, i, ch, depth, bs, ctx)) {
    return poppedKeyQuote();
  }
  const pushed = quoteStack.length < MAX_ENCLOSING_QUOTE_DEPTH;
  if (pushed) {
    quoteStack.push({ q: ch, depth });
  }
  return { q: ch, escapeLen, stackDepth: pushed ? depth : null };
}

function stepRedactionAt(
  input: string,
  i: number,
  depth: number,
  ctx: ScanContext,
): ScanStepResult | null {
  return (
    tryRedactProxyKey(input, i) ??
    tryRedactStandaloneAuth(
      input,
      i,
      ctx.quoteStack,
      ctx.containerStack,
      ctx.multilineFailBudget,
    ) ??
    tryRedactUriCredentials(input, i) ??
    tryRedactKeyValue(
      input,
      i,
      ctx.openQuote,
      ctx.quoteStack,
      ctx.containerStack,
      ctx.multilineFailBudget,
    ) ??
    tryRedactBareToken(input, i) ??
    tryRedactDoubleQuotedStringValue(input, i, depth, ctx)
  );
}

function applyRedactionStep(
  input: string,
  nextIndex: number,
  popKeyQuote: boolean | undefined,
  ctx: ScanContext,
): void {
  if (popKeyQuote && ctx.quoteStack.length > 0) {
    ctx.quoteStack.pop();
  }
  pruneContainerStack(ctx.containerStack, ctx.quoteStack.length);
  clearQuoteCloseCacheFrom(ctx.multilineQuoteClosePos, ctx.quoteStack.length);
  ctx.openQuote =
    nextIndex > 0 &&
    nextIndex < input.length &&
    !isKeyBoundaryChar(input[nextIndex])
      ? classifyQuoteEndingAt(input, nextIndex - 1)
      : null;
  ctx.trailingBackslashes = 0;
}

function markUnclosedQuoteSlots(
  quotes: readonly EnclosingQuote[],
  start: number,
  end: number,
  ctx: ScanContext,
): void {
  const limit = Math.min(end, quotes.length);
  for (let idx = start; idx < limit; idx += 1) {
    const item = quotes[idx];
    const slot = quoteParitySlot(item.q, item.depth);
    if (slot !== null) {
      ctx.unclosedBeforeNlMask |= 1 << slot;
    }
  }
}

function advanceScanChar(input: string, i: number, ctx: ScanContext): number {
  const ch = input[i];
  if (LINE_BREAK_CHARS.has(ch)) {
    markUnclosedQuoteSlots(ctx.quoteStack, 0, ctx.quoteStack.length, ctx);
    ctx.quoteStack.length = 0;
    ctx.containerStack.length = 0;
    clearQuoteCloseCacheFrom(ctx.multilineQuoteClosePos, 0);
    ctx.openQuote = null;
    ctx.trailingBackslashes = 0;
  } else if (ch === BACKSLASH_CHAR) {
    ctx.trailingBackslashes += 1;
    ctx.openQuote = null;
  } else if (PLAIN_QUOTE_CHARS.has(ch)) {
    const bs = ctx.trailingBackslashes;
    const qDepth = quoteDepthFromBackslashes(ch, bs);
    ctx.trailingBackslashes = 0;
    if (qDepth !== null) {
      const prevLen = ctx.quoteStack.length;
      ctx.openQuote = updateEnclosingQuoteStack(input, i, ch, qDepth, bs, ctx);
      pruneContainerStack(ctx.containerStack, ctx.quoteStack.length);
      if (ctx.quoteStack.length < prevLen) {
        clearQuoteCloseCacheFrom(
          ctx.multilineQuoteClosePos,
          ctx.quoteStack.length,
        );
      }
    } else {
      ctx.openQuote = null;
    }
  } else {
    ctx.trailingBackslashes = 0;
    updateContainerStack(ch, ctx.quoteStack.length, ctx.containerStack);
    if (!isKeyNamespaceChar(ch)) {
      ctx.openQuote = null;
    }
  }
  return i + 1;
}

function trimStepSpan(
  orig: string,
  emitted: string,
  baseStart: number,
): RedactSpan {
  let diff = 0;
  const minLen = Math.min(orig.length, emitted.length);
  while (diff < minLen && orig[diff] === emitted[diff]) {
    if (orig[diff] === "[" && emitted.startsWith("[REDACTED", diff)) {
      break;
    }
    diff += 1;
  }
  let p = diff;
  if (p > 0 && orig[p - 1] === "[") {
    p -= 1;
  } else if (
    p > 0 &&
    (orig[p - 1] === '"' || orig[p - 1] === "'" || orig[p - 1] === "`")
  ) {
    p -= 1;
    while (p > 0 && orig[p - 1] === BACKSLASH_CHAR) {
      p -= 1;
    }
  }
  let s = 0;
  const maxS = Math.min(orig.length - p, emitted.length - p);
  while (s < maxS) {
    const ch = orig[orig.length - 1 - s];
    if (
      ch !== emitted[emitted.length - 1 - s] ||
      ch === '"' ||
      ch === "'" ||
      ch === "`" ||
      ch === "[" ||
      ch === "]" ||
      ch === "}" ||
      ch === BACKSLASH_CHAR
    ) {
      break;
    }
    s += 1;
  }
  return {
    start: baseStart + p,
    end: baseStart + orig.length - s,
    replacement: emitted.slice(p, emitted.length - s),
  };
}

interface ScanSlice {
  start: number;
  end: number;
  depth: number;
}

function runSecretScan(
  input: string,
  slice: ScanSlice,
  ctx: ScanContext,
  onStep: (
    i: number,
    nextI: number,
    emitted: string,
    popKeyQuote?: boolean,
  ) => boolean,
  onChar?: (ch: string) => void,
): boolean {
  let i = slice.start;
  while (i < slice.end) {
    const step = stepRedactionAt(input, i, slice.depth, ctx);
    if (step) {
      if (!onStep(i, step.nextIndex, step.emitted, step.popKeyQuote)) {
        return false;
      }
      if (!step.preserveCtx) {
        syncCtxAfterRange(
          input,
          i,
          step.nextIndex,
          null,
          Boolean(step.popKeyQuote),
          ctx,
        );
      }
      i = step.nextIndex;
      continue;
    }
    onChar?.(input[i]);
    i = advanceScanChar(input, i, ctx);
  }
  return true;
}

function collectSecretSpans(input: string, depth: number): RedactSpan[] {
  const spans: RedactSpan[] = [];
  const len = input.length;
  const ctx = createScanContext(len);
  runSecretScan(
    input,
    { start: 0, end: len, depth },
    ctx,
    (stepI, nextI, emitted) => {
      const orig = input.slice(stepI, nextI);
      if (emitted !== orig) {
        spans.push(trimStepSpan(orig, emitted, stepI));
      }
      return true;
    },
  );
  return spans;
}

interface PassMapState {
  text: string;
  origStarts: number[];
  origEnds: number[];
  spans: RedactSpan[];
}

function applyPassAndMapSpans(
  state: PassMapState,
  passSpans: readonly RedactSpan[],
  rebuildText: boolean,
): PassMapState {
  if (passSpans.length === 0) {
    return rebuildText
      ? state
      : { text: "", origStarts: [], origEnds: [], spans: state.spans };
  }
  const { text, origStarts, origEnds, spans } = state;
  let nextText = "";
  const nextOrigStarts: number[] = [];
  const nextOrigEnds: number[] = [];
  const nextSpans: RedactSpan[] = [];
  let spanIdx = 0;
  let cursor = 0;

  for (const ps of passSpans) {
    if (ps.start >= ps.end) {
      continue;
    }
    let origStart = origStarts[ps.start];
    let origEnd = origEnds[ps.end - 1];
    while (spanIdx < spans.length && spans[spanIdx].end <= origStart) {
      nextSpans.push(spans[spanIdx]);
      spanIdx += 1;
    }
    while (spanIdx < spans.length && spans[spanIdx].start < origEnd) {
      origStart = Math.min(origStart, spans[spanIdx].start);
      origEnd = Math.max(origEnd, spans[spanIdx].end);
      spanIdx += 1;
    }
    if (rebuildText) {
      if (cursor < ps.start) {
        nextText += text.slice(cursor, ps.start);
        for (let k = cursor; k < ps.start; k += 1) {
          nextOrigStarts.push(origStarts[k]);
          nextOrigEnds.push(origEnds[k]);
        }
      }
      nextText += ps.replacement;
      for (let k = 0; k < ps.replacement.length; k += 1) {
        nextOrigStarts.push(origStart);
        nextOrigEnds.push(origEnd);
      }
      cursor = ps.end;
    }
    nextSpans.push({
      start: origStart,
      end: origEnd,
      replacement: ps.replacement,
    });
  }
  while (spanIdx < spans.length) {
    nextSpans.push(spans[spanIdx]);
    spanIdx += 1;
  }
  if (rebuildText && cursor < text.length) {
    nextText += text.slice(cursor);
    for (let k = cursor; k < text.length; k += 1) {
      nextOrigStarts.push(origStarts[k]);
      nextOrigEnds.push(origEnds[k]);
    }
  }
  return {
    text: nextText,
    origStarts: nextOrigStarts,
    origEnds: nextOrigEnds,
    spans: nextSpans,
  };
}

function collectRedactAtDepthSpans(parsed: string, depth: number): RedactSpan[] {
  if (!parsed) {
    return [];
  }
  const pemSpans = collectPemSpans(parsed);
  if (pemSpans.length === 0) {
    return mergeSpans(
      collectSecretSpans(parsed, depth),
      collectWindowsPathSpans(parsed),
    );
  }
  const n = parsed.length;
  const origStarts = new Array<number>(n);
  const origEnds = new Array<number>(n);
  for (let k = 0; k < n; k += 1) {
    origStarts[k] = k;
    origEnds[k] = k + 1;
  }
  const state = applyPassAndMapSpans(
    { text: parsed, origStarts, origEnds, spans: [] },
    pemSpans,
    true,
  );
  const combined = mergeSpans(
    collectSecretSpans(state.text, depth),
    collectWindowsPathSpans(state.text),
  );
  return applyPassAndMapSpans(state, combined, false).spans;
}

interface JsonOffsetMap {
  startMap: number[];
  endMap: number[];
}

function buildJsonRawToParsedMap(
  rawInner: string,
  parsedLen: number,
): JsonOffsetMap {
  const startMap = new Array<number>(rawInner.length + 1);
  const endMap = new Array<number>(rawInner.length);
  let r = 0;
  let p = 0;
  while (r < rawInner.length) {
    if (rawInner[r] === BACKSLASH_CHAR) {
      const esc = rawInner[r + 1];
      const tokLen = esc === "u" ? 6 : 2;
      const lim = Math.min(r + tokLen, rawInner.length);
      for (let k = r; k < lim; k += 1) {
        startMap[k] = p;
        endMap[k] = p + 1;
      }
      r = lim;
      p += 1;
    } else {
      startMap[r] = p;
      endMap[r] = p + 1;
      r += 1;
      p += 1;
    }
  }
  startMap[rawInner.length] = parsedLen;
  return { startMap, endMap };
}

function mapRawEndToParsed(
  rawEnd: number,
  rawLen: number,
  parsedLen: number,
  maps: JsonOffsetMap,
): number {
  if (rawEnd <= 0) {
    return 0;
  }
  if (rawEnd >= rawLen) {
    return parsedLen;
  }
  if (maps.startMap[rawEnd] !== maps.startMap[rawEnd - 1]) {
    return maps.startMap[rawEnd];
  }
  return maps.endMap[rawEnd - 1];
}

interface CrossingStep {
  start: number;
  end: number;
  trimStart: number;
  trimEnd: number;
  replacement: string;
  popKeyQuote: boolean;
}

interface NonStrictOuterSpans {
  rawSteps: RedactSpan[];
  crossing: CrossingStep | null;
  simCtx: ScanContext;
}

function simulateNonStrictOuterSpans(
  input: string,
  i: number,
  cursor: number,
  ctx: ScanContext,
): NonStrictOuterSpans {
  const simCtx = cloneScanContext(ctx);
  const simStart = advanceScanChar(input, i, simCtx);
  const rawSteps: RedactSpan[] = [];
  let crossing: CrossingStep | null = null;
  runSecretScan(
    input,
    { start: simStart, end: cursor, depth: MAX_JSON_STRING_DEPTH },
    simCtx,
    (stepI, nextI, emitted, popKeyQuote) => {
      const orig = input.slice(stepI, nextI);
      if (nextI > cursor) {
        const trimmed = trimStepSpan(orig, emitted, stepI);
        crossing = {
          start: stepI,
          end: nextI,
          trimStart: trimmed.start,
          trimEnd: trimmed.end,
          replacement: trimmed.replacement,
          popKeyQuote: Boolean(popKeyQuote),
        };
        return false;
      }
      if (emitted !== orig) {
        rawSteps.push(trimStepSpan(orig, emitted, stepI - (i + 1)));
      }
      return true;
    },
  );
  return {
    rawSteps,
    crossing,
    simCtx,
  };
}

function allSpansCoveredBy(
  innerSpans: readonly RedactSpan[],
  coverSpans: readonly RedactSpan[],
): boolean {
  let c = 0;
  for (const s of innerSpans) {
    while (c < coverSpans.length && coverSpans[c].end <= s.start) {
      c += 1;
    }
    if (
      c >= coverSpans.length ||
      coverSpans[c].start > s.start ||
      coverSpans[c].end < s.end
    ) {
      return false;
    }
  }
  return true;
}

function mergeSpans(
  primarySpans: readonly RedactSpan[],
  secondarySpans: readonly RedactSpan[],
): RedactSpan[] {
  const combined = [
    ...primarySpans.map((s) => ({ ...s, prio: 0 })),
    ...secondarySpans.map((s) => ({ ...s, prio: 1 })),
  ];
  combined.sort((a, b) => a.start - b.start || b.end - a.end || a.prio - b.prio);
  const merged: RedactSpan[] = [];
  for (const cur of combined) {
    const last = merged[merged.length - 1];
    if (!last || cur.start >= last.end) {
      merged.push({
        start: cur.start,
        end: cur.end,
        replacement: cur.replacement,
      });
    } else if (cur.end > last.end) {
      last.end = cur.end;
      last.replacement = REDACT_MARKER;
    }
  }
  return merged;
}

function mergeAndApplySpans(
  parsed: string,
  jsonSpans: readonly RedactSpan[],
  outerSpans: readonly RedactSpan[],
): string {
  return applySpans(parsed, mergeSpans(jsonSpans, outerSpans));
}

function scanAndRedactSecrets(input: string, depth = 0): string {
  const len = input.length;
  let out = "";
  const ctx = createScanContext(len);

  runSecretScan(
    input,
    { start: 0, end: len, depth },
    ctx,
    (_stepI, _nextI, emitted) => {
      out += emitted;
      return true;
    },
    (ch) => {
      out += ch;
    },
  );

  return out;
}

function isAsciiControlChar(ch: string | undefined): boolean {
  if (ch === undefined) return false;
  const code = ch.charCodeAt(0);
  return code < 0x20 || code === 0x7f;
}

function escapedWsPrefixStart(input: string, i: number): number {
  let cur = i;
  while (hasAnyEscapedWsBefore(input, cur)) {
    const bs = countTrailingBackslashes(input, cur - 1);
    cur = cur - 1 - bs;
  }
  return cur;
}

function startsAdjacentWindowsPath(input: string, j: number): boolean {
  if (input.startsWith("\\\\?\\", j) || input.startsWith("\\\\.\\", j)) {
    return true;
  }
  if (
    j + 2 < input.length &&
    ASCII_ALPHA_REGEX.test(input[j]) &&
    input[j + 1] === ":" &&
    (input[j + 2] === BACKSLASH_CHAR || input[j + 2] === "/")
  ) {
    return (
      j === 0 ||
      !isAsciiAlnumChar(input[j - 1]) ||
      hasAnyEscapedWsBefore(input, j)
    );
  }
  if (j > 0 && input.startsWith("\\\\", j) && j + 2 < input.length) {
    const nextCh = input[j + 2];
    return (
      !isAsciiWhitespace(nextCh) &&
      nextCh !== BACKSLASH_CHAR &&
      (input[j - 1] === " " || hasAnyEscapedWsBefore(input, j))
    );
  }
  return false;
}

function isInternalPathApostrophe(
  input: string,
  j: number,
  bodyStart: number,
  openedBySingleQuote: boolean,
): boolean {
  if (j <= bodyStart || isAsciiWhitespace(input[j - 1]) || j + 1 >= input.length) {
    return false;
  }
  const next = input[j + 1];
  if (isAsciiAlnumChar(next) || next.charCodeAt(0) >= 0x80) {
    return true;
  }
  if (openedBySingleQuote) {
    return false;
  }
  if (next === "/") {
    return true;
  }
  if (next === BACKSLASH_CHAR) {
    const afterNext = j + 2 < input.length ? input[j + 2] : "";
    return !ALL_ESCAPED_WS_LETTERS.has(afterNext);
  }
  return false;
}

function stepWindowsUserPathBackslash(
  input: string,
  j: number,
  doubledBs: boolean,
  segmentHasDot: boolean,
): { stop: boolean; nextJ: number } {
  const k = countLeadingBackslashes(input, j);
  const nextCh = j + k < input.length ? input[j + k] : "";
  if (k % 2 === 1 && nextCh === '"') {
    return { stop: true, nextJ: j + k - 1 };
  }
  // Preserve dot-prefixed folders like `C:\Users\Alice\.codex\new_folder` while breaking on
  // `...\file.json\nPermission denied` when the letter after `\n`/`\r`/`\t` starts an error phrase.
  const nextSegmentCh = j + 2 < input.length ? input[j + 2] : "";
  const stopsOnEscapedWs =
    ALL_ESCAPED_WS_LETTERS.has(nextCh) &&
    ((doubledBs && k % 2 === 1) ||
      (!doubledBs &&
        k === 1 &&
        segmentHasDot &&
        !/^[a-z0-9_.-]$/.test(nextSegmentCh)));
  return stopsOnEscapedWs
    ? { stop: true, nextJ: j + k - 1 }
    : { stop: false, nextJ: j + k };
}

// Single-pass O(n) boundary scanner for Windows user profile paths (supports spaces in usernames).
function findWindowsUserPathEnd(
  input: string,
  bodyStart: number,
  openedBySingleQuote: boolean,
): number {
  // Unlike Rust's `match_windows_path_prefix`, `WINDOWS_USER_PATH_PREFIX_REGEX` consumes the
  // full `Users\\` delimiter run, so JSON-escaped paths end with two backslashes immediately
  // before `bodyStart` (`[bodyStart - 1]` and `[bodyStart - 2]`).
  const doubledBs =
    bodyStart >= 2 &&
    input[bodyStart - 1] === BACKSLASH_CHAR &&
    input[bodyStart - 2] === BACKSLASH_CHAR;
  let j = bodyStart;
  let segmentHasDot = false;
  let parenDepth = 0;
  let pendingSpaceBreak = -1;

  while (j < input.length) {
    const preserved = matchPreservedMarker(input, j);
    if (preserved) {
      j += preserved.length;
      continue;
    }
    if (j > bodyStart && startsAdjacentWindowsPath(input, j)) {
      if (pendingSpaceBreak !== -1) {
        return pendingSpaceBreak;
      }
      const escStart = escapedWsPrefixStart(input, j);
      if (escStart < j && escStart >= bodyStart) {
        return escStart;
      }
      if (input[j - 1] === " ") {
        return j - 1;
      }
      return j;
    }
    const ch = input[j];
    if (
      ch === ":" &&
      pendingSpaceBreak === -1 &&
      j + 1 < input.length &&
      (input[j + 1] === "/" || input[j + 1] === BACKSLASH_CHAR)
    ) {
      // Avoid swallowing a trailing label/scheme before `:/` or `:\` (e.g. `\nopenC:/Users/...`,
      // ` path:/Users/...`, `\nhttps://...`) so the following match still sees its prefix.
      let tokenStart = j;
      while (
        tokenStart > bodyStart &&
        (isUriSchemeChar(input[tokenStart - 1]) || input[tokenStart - 1] === "_") &&
        !hasAnyEscapedWsBefore(input, tokenStart)
      ) {
        tokenStart -= 1;
      }
      if (tokenStart < j) {
        let sepPos = tokenStart;
        while (sepPos > bodyStart && input[sepPos - 1] === "(") {
          sepPos -= 1;
        }
        const escStart = escapedWsPrefixStart(input, sepPos);
        if (escStart < sepPos && escStart >= bodyStart) {
          return escStart;
        }
        if (sepPos > bodyStart && input[sepPos - 1] === " ") {
          return sepPos - 1;
        }
        if (sepPos < tokenStart) {
          return sepPos;
        }
      }
      break;
    }
    if (isAsciiControlChar(ch) || WINDOWS_PATH_HARD_STOP_CHARS.has(ch)) {
      break;
    }
    if (ch === "'") {
      if (isInternalPathApostrophe(input, j, bodyStart, openedBySingleQuote)) {
        j += 1;
        continue;
      }
      break;
    }
    if (ch === "(") {
      if (pendingSpaceBreak === -1 && j > bodyStart && input[j - 1] === " ") {
        pendingSpaceBreak = j - 1;
      }
      parenDepth += 1;
      j += 1;
      continue;
    }
    if (ch === ")") {
      if (parenDepth === 0) {
        break;
      }
      parenDepth -= 1;
      j += 1;
      continue;
    }
    if (ch === "," && (j + 1 >= input.length || isAsciiWhitespace(input[j + 1]))) {
      break;
    }
    if (
      input.startsWith(" -> ", j) ||
      input.startsWith(" => ", j) ||
      input.startsWith(" - ", j)
    ) {
      break;
    }
    if (ch === "/") {
      pendingSpaceBreak = -1;
      segmentHasDot = false;
      j += 1;
      continue;
    }
    if (ch === BACKSLASH_CHAR) {
      const step = stepWindowsUserPathBackslash(
        input,
        j,
        doubledBs,
        segmentHasDot,
      );
      j = step.nextJ;
      if (step.stop) {
        break;
      }
      pendingSpaceBreak = -1;
      segmentHasDot = false;
      continue;
    }
    if (ch === ".") {
      segmentHasDot = true;
    }
    if (ch === " " && pendingSpaceBreak === -1) {
      const startsParen = j + 1 < input.length && input[j + 1] === "(";
      if (startsParen || segmentHasDot) {
        pendingSpaceBreak = j;
      }
    }
    j += 1;
  }

  return pendingSpaceBreak !== -1 ? pendingSpaceBreak : j;
}

function isAsciiAlphaCode(code: number): boolean {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isWindowsUsersBoundaryBefore(ch: string): boolean {
  return (
    isAsciiWhitespace(ch) || WINDOWS_USERS_BACK_STOP_CHARS.has(ch) || ch === "("
  );
}

function findExtendedPrefixStart(
  input: string,
  pos: number,
  floor: number,
): number | null {
  let bsEnd = pos;
  while (bsEnd > floor && input[bsEnd - 1] === BACKSLASH_CHAR) {
    bsEnd -= 1;
  }
  if (
    bsEnd === pos ||
    bsEnd <= floor ||
    (input[bsEnd - 1] !== "?" && input[bsEnd - 1] !== ".")
  ) {
    return null;
  }
  let extStart = bsEnd - 1;
  while (extStart > floor && input[extStart - 1] === BACKSLASH_CHAR) {
    extStart -= 1;
  }
  return bsEnd - 1 - extStart >= 2 ? extStart : null;
}

function hasRawOuterBoundary(
  input: string,
  pos: number,
  floor: number,
): boolean {
  return pos <= floor || isWindowsUsersBoundaryBefore(input[pos - 1]);
}

function isSoftWindowsDelimiter(ch: string): boolean {
  return (
    ch === ":" ||
    ch === "[" ||
    ch === "{" ||
    ch === ")" ||
    ch === "]" ||
    ch === "}"
  );
}

function isConsumedColonPrefixBefore(
  input: string,
  sepPos: number,
  floor: number,
  cursor: number,
): boolean {
  if (
    floor !== cursor ||
    floor <= 0 ||
    sepPos <= floor ||
    input[sepPos - 1] !== ":"
  ) {
    return false;
  }
  let q = sepPos - 1;
  while (q > floor && input[q - 1] === ":") {
    q -= 1;
  }
  return q === floor;
}

function isLowercaseUrlAfterPreservedMarker(
  input: string,
  markerPos: number,
  matchStart: number,
  skippedUrlSchemeStart: number,
  hasBackslashAfter: boolean,
  sawBackslashSinceMatch: boolean,
): boolean {
  if (
    skippedUrlSchemeStart < 0 ||
    hasBackslashAfter ||
    sawBackslashSinceMatch ||
    input.slice(matchStart, matchStart + 5) !== "users"
  ) {
    return false;
  }
  const marker = matchPreservedMarker(input, markerPos);
  if (!marker) {
    return false;
  }
  const afterMarker = markerPos + marker.length;
  return (
    afterMarker === skippedUrlSchemeStart &&
    input[afterMarker] === BACKSLASH_CHAR
  );
}

function resolveWindowsUsersPathStart(
  input: string,
  matchStart: number,
  hasBackslashAfter: boolean,
  doubledBsAfter: boolean,
  cursor: number,
  prevScanFloor: number,
): number | null {
  const prevCh = matchStart > 0 ? input[matchStart - 1] : "";
  if (
    matchStart === 0 ||
    isWindowsUsersBoundaryBefore(prevCh) ||
    hasAnyEscapedWsBefore(input, matchStart)
  ) {
    return matchStart;
  }
  const floor = Math.max(cursor, prevScanFloor);
  let candidateStart: number | null =
    prevCh !== BACKSLASH_CHAR && prevCh !== "/" ? matchStart : null;
  let candidateIsWeak = prevCh === "_";
  let fallbackSlashStart = matchStart - 1;
  let skippedUrlSchemeStart = -1;
  let sawBackslashSinceMatch = false;
  let p = matchStart - 1;
  while (p >= floor) {
    const ch = input[p];
    if (WINDOWS_USERS_BACK_STOP_CHARS.has(ch)) {
      break;
    }
    if (ch === BACKSLASH_CHAR) {
      let runStart = p;
      while (runStart > floor && input[runStart - 1] === BACKSLASH_CHAR) {
        runStart -= 1;
      }
      if (p === matchStart - 1) {
        fallbackSlashStart = runStart;
      }
      const runLen = p - runStart + 1;
      const extStart = findExtendedPrefixStart(input, p + 1, floor);
      if (extStart !== null) {
        return extStart;
      }
      if (
        runStart >= floor + 2 &&
        input[runStart - 1] === ":" &&
        isAsciiAlphaCode(input.charCodeAt(runStart - 2))
      ) {
        const drivePos = runStart - 2;
        const driveExt = findExtendedPrefixStart(input, drivePos, floor);
        if (driveExt !== null) {
          return driveExt;
        }
        if (
          drivePos <= floor ||
          !isAsciiAlnumChar(input[drivePos - 1]) ||
          hasAnyEscapedWsBefore(input, drivePos)
        ) {
          if (drivePos > floor && input[drivePos - 1] === BACKSLASH_CHAR) {
            candidateStart = drivePos;
            candidateIsWeak = false;
            p = drivePos - 1;
            continue;
          }
          return drivePos;
        }
        if (
          (candidateStart === null || candidateIsWeak) &&
          !isLowercaseUrlAfterPreservedMarker(
            input,
            p + 1,
            matchStart,
            skippedUrlSchemeStart,
            hasBackslashAfter,
            sawBackslashSinceMatch,
          )
        ) {
          candidateStart = matchStart;
          candidateIsWeak = false;
        }
      }
      if (
        isConsumedColonPrefixBefore(input, runStart, floor, cursor) &&
        (candidateStart === null || candidateIsWeak) &&
        !isLowercaseUrlAfterPreservedMarker(
          input,
          p + 1,
          matchStart,
          skippedUrlSchemeStart,
          hasBackslashAfter,
          sawBackslashSinceMatch,
        )
      ) {
        candidateStart = matchStart;
        candidateIsWeak = false;
      }
      const isEscWsBeforeUrl =
        skippedUrlSchemeStart >= 0 &&
        p + 2 === skippedUrlSchemeStart &&
        ALL_ESCAPED_WS_LETTERS.has(input[p + 1]);
      if (isEscWsBeforeUrl) {
        skippedUrlSchemeStart = runStart;
        p = runStart - 1;
        continue;
      }
      sawBackslashSinceMatch = true;
      if (
        (runLen === 1 || doubledBsAfter) &&
        runStart > floor &&
        input[runStart - 1] === "."
      ) {
        const dotStart =
          runStart >= floor + 2 && input[runStart - 2] === "."
            ? runStart - 2
            : runStart - 1;
        if (hasRawOuterBoundary(input, dotStart, floor)) {
          return dotStart;
        }
        if (
          hasAnyEscapedWsBefore(input, dotStart) ||
          isSoftWindowsDelimiter(input[dotStart - 1])
        ) {
          candidateStart = dotStart;
          candidateIsWeak = false;
          p = dotStart - 1;
          continue;
        }
      }
      if (runLen >= 2) {
        const isEmbeddedEscWs =
          candidateStart !== null &&
          !hasRawOuterBoundary(input, runStart, floor) &&
          p + 2 < matchStart &&
          ALL_ESCAPED_WS_LETTERS.has(input[p + 1]) &&
          (input[p + 2] === "." ||
            input[p + 2] === "/" ||
            input[p + 2] === BACKSLASH_CHAR);
        if (!isEmbeddedEscWs) {
          if (hasRawOuterBoundary(input, runStart, floor)) {
            return runStart;
          }
          if (
            !doubledBsAfter ||
            runLen >= 4 ||
            hasAnyEscapedWsBefore(input, runStart) ||
            isSoftWindowsDelimiter(input[runStart - 1])
          ) {
            candidateStart = runStart;
            candidateIsWeak = false;
          }
        }
      } else if (hasRawOuterBoundary(input, runStart, floor)) {
        candidateStart = runStart;
        candidateIsWeak = false;
        break;
      } else if (hasAnyEscapedWsBefore(input, runStart)) {
        candidateStart = runStart;
        candidateIsWeak = false;
      }
      p = runStart - 1;
      continue;
    }
    if (ch === "/") {
      if (
        p > floor &&
        input[p - 1] === ":" &&
        p + 1 < matchStart &&
        input[p + 1] === "/"
      ) {
        let schemeStart = p - 1;
        while (
          schemeStart > floor &&
          !(schemeStart > floor + 1 && hasAnyEscapedWsBefore(input, schemeStart)) &&
          isUriSchemeChar(input[schemeStart - 1])
        ) {
          schemeStart -= 1;
        }
        const schemeLen = p - 1 - schemeStart;
        const startsAlpha =
          schemeLen >= 1 && isAsciiAlphaCode(input.charCodeAt(schemeStart));
        let afterSlashes = p + 2;
        while (
          afterSlashes < matchStart &&
          (input[afterSlashes] === "/" || input[afterSlashes] === BACKSLASH_CHAR)
        ) {
          afterSlashes += 1;
        }
        const isDriveLikeDoubleSlash =
          schemeLen === 1 &&
          startsAlpha &&
          (afterSlashes === matchStart || sawBackslashSinceMatch);
        const isDriveDoubleSlash =
          isDriveLikeDoubleSlash &&
          (schemeStart <= floor || input[schemeStart - 1] !== BACKSLASH_CHAR);
        if (isDriveLikeDoubleSlash && !isDriveDoubleSlash) {
          if (candidateStart === null || candidateIsWeak) {
            candidateStart = schemeStart;
            candidateIsWeak = false;
          }
          p = schemeStart - 1;
          continue;
        }
        if (startsAlpha && !isDriveDoubleSlash) {
          let openParenStart = schemeStart;
          while (openParenStart > floor && input[openParenStart - 1] === "(") {
            openParenStart -= 1;
          }
          const rawUrlBoundary =
            openParenStart <= floor ||
            isWindowsUsersBoundaryBefore(input[openParenStart - 1]);
          const hasBackslashInPath = hasBackslashAfter || sawBackslashSinceMatch;
          if (!hasBackslashInPath && candidateIsWeak) {
            candidateStart = null;
            candidateIsWeak = false;
          } else if (hasBackslashInPath && candidateStart === null) {
            candidateStart = matchStart;
            candidateIsWeak = false;
          }
          if (rawUrlBoundary) {
            break;
          }
          skippedUrlSchemeStart = openParenStart;
          p = openParenStart - 1;
          continue;
        }
        if (
          isConsumedColonPrefixBefore(input, p, floor, cursor) &&
          (afterSlashes === matchStart ||
            afterSlashes > p + 2 ||
            sawBackslashSinceMatch ||
            input.slice(matchStart, matchStart + 5) !== "users")
        ) {
          if (candidateStart === null || candidateIsWeak) {
            candidateStart = matchStart;
            candidateIsWeak = false;
          }
          break;
        }
        if (!isDriveDoubleSlash) {
          p = schemeStart - 1;
          continue;
        }
      }
      if (
        p >= floor + 2 &&
        input[p - 1] === ":" &&
        isAsciiAlphaCode(input.charCodeAt(p - 2))
      ) {
        const drivePos = p - 2;
        const driveExt = findExtendedPrefixStart(input, drivePos, floor);
        if (driveExt !== null) {
          return driveExt;
        }
        if (
          drivePos <= floor ||
          !isAsciiAlnumChar(input[drivePos - 1]) ||
          hasAnyEscapedWsBefore(input, drivePos)
        ) {
          if (drivePos > floor && input[drivePos - 1] === BACKSLASH_CHAR) {
            candidateStart = drivePos;
            candidateIsWeak = false;
            p = drivePos - 1;
            continue;
          }
          return drivePos;
        }
        if (
          (candidateStart === null || candidateIsWeak) &&
          !isLowercaseUrlAfterPreservedMarker(
            input,
            p + 1,
            matchStart,
            skippedUrlSchemeStart,
            hasBackslashAfter,
            sawBackslashSinceMatch,
          )
        ) {
          candidateStart = matchStart;
          candidateIsWeak = false;
        }
      }
      if (
        isConsumedColonPrefixBefore(input, p, floor, cursor) &&
        (candidateStart === null || candidateIsWeak) &&
        !isLowercaseUrlAfterPreservedMarker(
          input,
          p + 1,
          matchStart,
          skippedUrlSchemeStart,
          hasBackslashAfter,
          sawBackslashSinceMatch,
        )
      ) {
        candidateStart = matchStart;
        candidateIsWeak = false;
      }
      if (p > floor && input[p - 1] === ".") {
        const dotStart =
          p >= floor + 2 && input[p - 2] === "." ? p - 2 : p - 1;
        if (hasRawOuterBoundary(input, dotStart, floor)) {
          return dotStart;
        }
        if (
          hasAnyEscapedWsBefore(input, dotStart) ||
          isSoftWindowsDelimiter(input[dotStart - 1])
        ) {
          candidateStart = dotStart;
          candidateIsWeak = false;
        }
      }
      if (hasRawOuterBoundary(input, p, floor)) {
        break;
      }
      if (
        hasAnyEscapedWsBefore(input, p) &&
        (candidateStart === null ||
          candidateIsWeak ||
          candidateStart === matchStart)
      ) {
        candidateStart = p;
        candidateIsWeak = false;
      }
    }
    p -= 1;
  }
  if (candidateStart !== null) {
    return candidateStart;
  }
  if (!hasBackslashAfter) {
    return null;
  }
  if (
    hasRawOuterBoundary(input, fallbackSlashStart, floor) ||
    hasAnyEscapedWsBefore(input, fallbackSlashStart)
  ) {
    return fallbackSlashStart;
  }
  return matchStart;
}

function collectWindowsPathSpans(input: string): RedactSpan[] {
  const spans: RedactSpan[] = [];
  WINDOWS_USERS_ANCHOR_REGEX.lastIndex = 0;
  let cursor = 0;
  let prevScanFloor = 0;
  let match: RegExpExecArray | null;
  while ((match = WINDOWS_USERS_ANCHOR_REGEX.exec(input)) !== null) {
    const matchStart = match.index;
    const bodyStart = matchStart + match[0].length;
    if (matchStart < cursor) {
      continue;
    }
    const prevCh = matchStart > 0 ? input[matchStart - 1] : "";
    if (
      matchStart > 0 &&
      isAsciiAlnumChar(prevCh) &&
      !hasAnyEscapedWsBefore(input, matchStart)
    ) {
      // Early O(1) reject (e.g. `myusers\`): no backward scan ran,
      // so do NOT advance `prevScanFloor` (preserves enclosing UNC/drive root).
      continue;
    }
    const delim = match[0].slice(5);
    const hasBackslashAfter = delim.startsWith(BACKSLASH_CHAR);
    const doubledBsAfter = delim === "\\\\";
    const start = resolveWindowsUsersPathStart(
      input,
      matchStart,
      hasBackslashAfter,
      doubledBsAfter,
      cursor,
      prevScanFloor,
    );
    if (start === null) {
      prevScanFloor = bodyStart;
      continue;
    }
    const openedBySingleQuote = start > 0 && input[start - 1] === "'";
    const end = findWindowsUserPathEnd(input, bodyStart, openedBySingleQuote);
    spans.push({ start, end, replacement: REDACT_MARKER });
    cursor = end;
    prevScanFloor = end;
    if (end > WINDOWS_USERS_ANCHOR_REGEX.lastIndex) {
      WINDOWS_USERS_ANCHOR_REGEX.lastIndex = end;
    }
  }
  return spans;
}

function redactAtDepth(text: string, depth: number): string {
  if (!text) return text;
  const pemCleaned = redactPemBlocks(text);
  const pathSpans = collectWindowsPathSpans(pemCleaned);
  if (pathSpans.length === 0) {
    return scanAndRedactSecrets(pemCleaned, depth);
  }
  const secretSpans = collectSecretSpans(pemCleaned, depth);
  return mergeAndApplySpans(pemCleaned, secretSpans, pathSpans);
}

export function redactSensitiveUiText(text: string): string {
  return redactAtDepth(text, 0);
}
