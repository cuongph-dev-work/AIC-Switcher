const DSN_CREDENTIALS_REGEX =
  /(?<![a-zA-Z0-9+.-])([a-zA-Z][a-zA-Z0-9+.-]{0,31}:\/\/)([^/\s:@]*):([^/\s@]+)@/g;
const WINDOWS_USER_PATH_PREFIX_REGEX =
  /(?:\\\\[?.]\\)?[A-Za-z]:(?:\\{1,2}|\/)users(?:\\{1,2}|\/)/gi;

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
const DSN_REPLACEMENT = `$1$2:${REDACT_MARKER}@`;
const PRESERVED_MARKER_SET: ReadonlySet<string> = new Set([
  REDACT_PEM_MARKER,
  REDACT_KEY_MARKER,
  REDACT_MARKER,
]);

const STANDALONE_AUTH_SCHEMES = ["bearer", "basic"] as const;
const KEY_VALUE_SEPARATORS = new Set(["=", ":"]);
const HORIZONTAL_WS = new Set([" ", "\t"]);
const LINE_BREAK_CHARS = new Set(["\n", "\r"]);
const ALL_WS_CHARS = new Set([" ", "\t", "\n", "\r", "\v", "\f"]);
const PLAIN_QUOTE_CHARS = new Set(['"', "'", "`"]);
const ESCAPABLE_QUOTE_CHARS = new Set(['"', "'"]);
const TOKEN_STOP_CHARS = new Set(["&", ",", ";", '"', "'", "`", ")", "}", "]"]);

const IDENT_CHAR_REGEX = /^[a-zA-Z0-9_]$/;
const ASCII_ALPHA_REGEX = /^[a-zA-Z]$/;
const AUTH_SCHEME_TCHAR_REGEX = /^[a-zA-Z0-9._+-]+$/;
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

const MAX_CUSTOM_AUTH_SCHEME_LEN = 24;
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

function countTrailingBackslashes(input: string, i: number): number {
  let bs = 0;
  let k = i;
  while (k > 0 && input[k - 1] === BACKSLASH_CHAR) {
    bs += 1;
    k -= 1;
  }
  return bs;
}

function hasAnyEscapedWsBefore(input: string, i: number): boolean {
  if (i < 2) return false;
  const prev = input[i - 1];
  return (
    (prev === "n" || prev === "r" || prev === "t") &&
    countTrailingBackslashes(input, i - 1) >= 1
  );
}

function hasDoubleEscapedWsBefore(input: string, i: number): boolean {
  if (i < 3) return false;
  const prev = input[i - 1];
  if (prev !== "n" && prev !== "r" && prev !== "t") return false;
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
const NEXT_REDACTION_NAMESPACE_SEPS: ReadonlySet<string> = new Set([".", "/", ":"]);
const MAX_NEXT_REDACTION_WRAPPER_SKIP = 8;
const MAX_NEXT_REDACTION_KEY_LEN = 64;
const MAX_NEXT_REDACTION_WS_SKIP = 8;

function countLeadingBackslashes(input: string, pos: number): number {
  let runEnd = pos;
  while (runEnd < input.length && input[runEnd] === BACKSLASH_CHAR) {
    runEnd += 1;
  }
  return runEnd - pos;
}

function escapedWsSeqLenAt(
  input: string,
  pos: number,
  letters: ReadonlySet<string>,
): number {
  if (pos >= input.length || input[pos] !== BACKSLASH_CHAR) {
    return 0;
  }
  const k = countLeadingBackslashes(input, pos);
  if (pos + k >= input.length || !letters.has(input[pos + k])) {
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

function skipHorizontalWsAndTabRuns(
  input: string,
  pos: number,
  allowEven: boolean,
): number {
  let cursor = pos;
  while (cursor < input.length) {
    if (HORIZONTAL_WS.has(input[cursor])) {
      cursor += 1;
      continue;
    }
    const tabLen = escapedTabLenAt(input, cursor);
    if (tabLen > 0 && (allowEven || (tabLen - 1) % 2 === 1)) {
      cursor += tabLen;
      continue;
    }
    break;
  }
  return cursor;
}

const MAX_ESCAPED_QUOTE_BS = 7;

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

const MAX_JSON_STRING_DEPTH = 12;
const OPENING_DOUBLE_QUOTE_PREV_CHARS = new Set([
  "",
  ":",
  ",",
  "[",
  "=",
  "(",
  "\n",
  "\r",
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

function looksLikeUnquotedHeaderLine(input: string, pos: number): boolean {
  if (pos >= input.length || !ASCII_ALPHA_REGEX.test(input[pos])) {
    return false;
  }
  let end = pos + 1;
  while (
    end < input.length &&
    (isIdentChar(input[end]) || input[end] === PEM_DASH_CHAR)
  ) {
    end += 1;
  }
  if (end >= input.length || input[end] !== ":") {
    return false;
  }
  const after = end + 1;
  return (
    after >= input.length ||
    HORIZONTAL_WS.has(input[after]) ||
    LINE_BREAK_CHARS.has(input[after])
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
    LINE_BREAK_CHARS.has(input[contentStart])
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
  cookieLineIndent: number,
): number {
  const inlineWsPos = skipHorizontalWs(input, afterSepPos);
  if (inlineWsPos < input.length && !LINE_BREAK_CHARS.has(input[inlineWsPos])) {
    return inlineWsPos;
  }
  if (inlineWsPos < input.length && LINE_BREAK_CHARS.has(input[inlineWsPos])) {
    const nextLine = advanceSingleLineBreak(input, inlineWsPos);
    if (isCookieContinuationLine(input, nextLine, cookieLineIndent)) {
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
    const k = countLeadingBackslashes(input, end);
    const afterBs = end + k;
    if (afterBs >= input.length) {
      return afterBs;
    }
    const nextCh = input[afterBs];
    if (nextCh === "n" || nextCh === "r") {
      return end;
    }
    if (k % 2 === 1 && ESCAPABLE_QUOTE_CHARS.has(nextCh)) {
      const depth = quoteDepthFromBackslashes(nextCh, k);
      if (depth !== null && hasEnclosingQuote(enclosingQuotes, nextCh, depth)) {
        return end;
      }
      end = afterBs + 1;
      continue;
    }
    end = afterBs;
  }
  return end;
}

function scanCookieHeaderSpanEnd(
  input: string,
  start: number,
  cookieLineIndent: number,
  enclosingQuotes: readonly EnclosingQuote[],
): number {
  let end = scanCookieSingleLineEnd(input, start, enclosingQuotes);
  while (end < input.length && LINE_BREAK_CHARS.has(input[end])) {
    const nextLine = advanceSingleLineBreak(input, end);
    if (!isCookieContinuationLine(input, nextLine, cookieLineIndent)) {
      break;
    }
    end = scanCookieSingleLineEnd(
      input,
      skipHorizontalWs(input, nextLine),
      enclosingQuotes,
    );
  }
  while (end > start && HORIZONTAL_WS.has(input[end - 1])) {
    end -= 1;
  }
  return end;
}

const MAX_CONTAINER_STACK_DEPTH = 32;

function skipJsonInlineWs(input: string, pos: number): number {
  let cursor = pos;
  while (cursor < input.length) {
    if (HORIZONTAL_WS.has(input[cursor])) {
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

function isContainerOrSameQuoteAfter(
  input: string,
  nextI: number,
  opener: QuoteOpener,
): boolean {
  const afterWs = skipJsonInlineWs(input, nextI);
  if (afterWs >= input.length || CONTAINER_DELIM_CHARS.has(input[afterWs])) {
    return true;
  }
  const nextOpener = detectQuoteOpenerAt(input, afterWs);
  return (
    nextOpener !== null &&
    nextOpener.depth === opener.depth &&
    nextOpener.q === opener.q
  );
}

function scanStructuredContainerEnd(
  input: string,
  startPos: number,
  enclosingQuotes: readonly EnclosingQuote[],
): { end: number; balanced: boolean } {
  if (
    startPos >= input.length ||
    (input[startPos] !== "[" && input[startPos] !== "{") ||
    matchPreservedMarker(input, startPos)
  ) {
    return { end: startPos, balanced: false };
  }

  const stack: string[] = [input[startPos]];
  let cursor = startPos + 1;
  while (cursor < input.length && stack.length > 0) {
    const opener = detectQuoteOpenerAt(input, cursor);
    if (opener) {
      const sameInEnclosing = hasEnclosingQuote(
        enclosingQuotes,
        opener.q,
        opener.depth,
      );
      const quoted = parseQuotedValueSpan(input, cursor, enclosingQuotes);
      if (
        quoted &&
        (!sameInEnclosing ||
          quoted.nextI <= quoted.valEnd ||
          isContainerOrSameQuoteAfter(input, quoted.nextI, opener))
      ) {
        cursor = quoted.nextI > cursor ? quoted.nextI : cursor + 1;
        continue;
      }
      if (sameInEnclosing) {
        return {
          end: cursor + (opener.openLen - 1) - opener.depth,
          balanced: false,
        };
      }
      cursor += opener.openLen;
      continue;
    }
    const ch = input[cursor];
    if (ch === BACKSLASH_CHAR) {
      cursor += countLeadingBackslashes(input, cursor);
      continue;
    }
    if ((ch === "[" || ch === "{") && stack.length < MAX_CONTAINER_STACK_DEPTH) {
      stack.push(ch);
    } else if (ch === "]" || ch === "}") {
      const expectedOpen = ch === "]" ? "[" : "{";
      if (stack[stack.length - 1] === expectedOpen) {
        stack.pop();
      }
    }
    cursor += 1;
  }

  return { end: cursor, balanced: stack.length === 0 };
}

function tryRedactStructuredValue(
  input: string,
  startPos: number,
  emitStart: number,
  enclosingQuotes: readonly EnclosingQuote[] = [],
): ScanStepResult | null {
  const container = scanStructuredContainerEnd(
    input,
    startPos,
    enclosingQuotes,
  );
  if (container.end <= startPos) {
    return null;
  }
  let end = container.end;
  if (container.balanced && !isUnquotedTokenDelimiter(input, end)) {
    end = scanUnquotedTokenEnd(input, end, enclosingQuotes);
  }
  return {
    emitted: `${input.slice(emitStart, startPos)}${REDACT_MARKER}`,
    nextIndex: end,
  };
}

function tryRedactDoubleQuotedStringValue(
  input: string,
  i: number,
  depth: number,
  isEscapedOpen: boolean,
  lastNonWsChar: string,
  noUnescapedQuoteState: { start: number },
): ScanStepResult | null {
  if (
    depth >= MAX_JSON_STRING_DEPTH ||
    isEscapedOpen ||
    !OPENING_DOUBLE_QUOTE_PREV_CHARS.has(lastNonWsChar) ||
    input[i] !== '"' ||
    (noUnescapedQuoteState.start !== -1 && i >= noUnescapedQuoteState.start)
  ) {
    return null;
  }

  let cursor = i + 1;
  let escaped = false;
  let needsJsonIsolation = false;
  while (cursor < input.length) {
    const ch = input[cursor];
    if (escaped) {
      if (ch === '"' || ch === "u") {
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
      break;
    }
    cursor += 1;
  }

  if (cursor >= input.length) {
    noUnescapedQuoteState.start = i;
    return null;
  }

  const afterEnd = cursor + 1;
  const afterWs = skipAllWs(input, afterEnd);
  // Skip JSON property keys ("foo": ...); let tryRedactKeyValue or normal scan handle them.
  if (afterWs < input.length && input[afterWs] === ":") {
    return null;
  }
  if (!isClosingDoubleQuoteBoundary(input, afterEnd)) {
    return null;
  }

  const rawSlice = input.slice(i, afterEnd);
  if (rawSlice === '""') {
    return { emitted: rawSlice, nextIndex: afterEnd };
  }
  if (!needsJsonIsolation) {
    return null;
  }

  try {
    const parsed: unknown = JSON.parse(rawSlice);
    if (typeof parsed !== "string") {
      return null;
    }
    const redacted = redactAtDepth(parsed, depth + 1);
    return {
      emitted: redacted === parsed ? rawSlice : JSON.stringify(redacted),
      nextIndex: afterEnd,
    };
  } catch {
    // Malformed literal (e.g. unescaped newline/control char): isolate inner scan at depth + 1.
    const rawInner = input.slice(i + 1, cursor);
    const innerRedacted = redactAtDepth(rawInner, depth + 1);
    return {
      emitted: innerRedacted === rawInner ? rawSlice : `"${innerRedacted}"`,
      nextIndex: afterEnd,
    };
  }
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

function classifySensitiveKey(fullKey: string): SensitiveKeyKind {
  if (!fullKey) return "none";
  const lower = fullKey.toLowerCase();
  const compact = lower.replace(/[-_]/g, "");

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

function detectQuoteOpenerAt(input: string, pos: number): QuoteOpener | null {
  const k = countLeadingBackslashes(input, pos);
  const quotePos = pos + k;
  if (quotePos >= input.length) {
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

function parseQuotedValueSpan(
  input: string,
  pos: number,
  enclosingQuotes: readonly EnclosingQuote[] = [],
): ValueSpan | null {
  const opener = detectQuoteOpenerAt(input, pos);
  if (!opener) {
    return null;
  }

  const allowsEscapes = ESCAPABLE_QUOTE_CHARS.has(opener.q);
  const valStart = pos + opener.openLen;
  let valEnd = valStart;
  let fallbackEnclosing: number | null = null;

  while (valEnd < input.length && !LINE_BREAK_CHARS.has(input[valEnd])) {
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

function skipBoundedWs(
  input: string,
  pos: number,
  allowNewlines: boolean,
): number {
  let p = pos;
  const limit = Math.min(input.length, pos + MAX_NEXT_REDACTION_WS_SKIP);
  while (
    p < limit &&
    (allowNewlines ? ALL_WS_CHARS.has(input[p]) : HORIZONTAL_WS.has(input[p]))
  ) {
    p += 1;
  }
  return p;
}

function hasSensitiveKvPrefixAt(input: string, start: number): boolean {
  const quoteOpener = detectQuoteOpenerAt(input, start);
  const opener: QuoteState | null = quoteOpener
    ? {
        q: quoteOpener.q,
        escapeLen: quoteOpener.openLen - 1,
        stackDepth: null,
      }
    : null;
  const afterPos = quoteOpener ? start + quoteOpener.openLen : start;
  const limit = Math.min(input.length, afterPos + MAX_NEXT_REDACTION_KEY_LEN);
  let p = afterPos;
  while (p < limit) {
    if (isKeyBoundaryChar(input[p])) {
      if (!NEXT_REDACTION_NAMESPACE_SEPS.has(input[p])) {
        break;
      }
      p += 1;
      continue;
    }
    const segStart = p;
    while (p < limit && !isKeyBoundaryChar(input[p])) {
      p += 1;
    }
    if (classifySensitiveKey(input.slice(segStart, p)) === "none") {
      continue;
    }
    const afterQuote = consumeOptionalClosingKeyQuote(input, p, opener);
    const sepPos = skipBoundedWs(input, afterQuote, afterQuote > p);
    if (sepPos < input.length && KEY_VALUE_SEPARATORS.has(input[sepPos])) {
      return true;
    }
  }
  return false;
}

function hasStandaloneAuthArgAfter(input: string, after: number): boolean {
  if (input[after] === ":" || HORIZONTAL_WS.has(input[after])) {
    const start = input[after] === ":" ? after + 1 : after;
    const next = skipBoundedWs(input, start, false);
    return next < input.length && !LINE_BREAK_CHARS.has(input[next]);
  }
  const tabLen = escapedTabLenAt(input, after);
  return (
    tabLen > 0 &&
    after + tabLen < input.length &&
    !LINE_BREAK_CHARS.has(input[after + tabLen])
  );
}

function startsNextRedactionAt(input: string, pos: number): boolean {
  let p = skipBoundedWs(input, pos, false);
  let wrappers = 0;
  while (
    p < input.length &&
    wrappers < MAX_NEXT_REDACTION_WRAPPER_SKIP &&
    (input[p] === "{" || input[p] === "[" || input[p] === "(")
  ) {
    wrappers += 1;
    p = skipBoundedWs(input, p + 1, false);
  }
  if (p >= input.length) {
    return false;
  }
  if (
    input.startsWith(PROXY_KEY_PREFIX, p) ||
    matchPreservedMarker(input, p) !== null ||
    tryRedactBareToken(input, p) !== null
  ) {
    return true;
  }
  for (const scheme of STANDALONE_AUTH_SCHEMES) {
    const after = p + scheme.length;
    if (
      after < input.length &&
      input.slice(p, after).toLowerCase() === scheme &&
      hasStandaloneAuthArgAfter(input, after)
    ) {
      return true;
    }
  }
  return hasSensitiveKvPrefixAt(input, p);
}

function shouldBreakOnEvenEscapedTab(
  input: string,
  start: number,
  end: number,
  runEnd: number,
  isAuthHeader: boolean,
): boolean {
  if (runEnd + 1 >= input.length) {
    return false;
  }
  const nextCh = input[runEnd + 1];
  return (
    HORIZONTAL_WS.has(nextCh) ||
    PLAIN_QUOTE_CHARS.has(nextCh) ||
    nextCh === BACKSLASH_CHAR ||
    isUnquotedAuthScheme(input, start, end, isAuthHeader) ||
    startsNextRedactionAt(input, runEnd + 1)
  );
}

function isUnquotedTokenDelimiter(input: string, idx: number): boolean {
  if (idx >= input.length) return true;
  const ch = input[idx];
  if (ALL_WS_CHARS.has(ch) || TOKEN_STOP_CHARS.has(ch)) {
    return true;
  }
  if (ch === BACKSLASH_CHAR) {
    const k = countLeadingBackslashes(input, idx);
    const runEnd = idx + k;
    return (
      k % 2 === 1 &&
      runEnd < input.length &&
      ESCAPABLE_QUOTE_CHARS.has(input[runEnd])
    );
  }
  return false;
}

function stepUnquotedBackslash(
  input: string,
  start: number,
  end: number,
  isAuthHeader: boolean,
): { stop: boolean; pos: number } {
  const k = countLeadingBackslashes(input, end);
  const runEnd = end + k;
  const nextCh = runEnd < input.length ? input[runEnd] : "";
  if (k % 2 === 1) {
    if (
      nextCh === "t" &&
      end > start &&
      isUnquotedAuthScheme(input, start, end, isAuthHeader)
    ) {
      return { stop: true, pos: end };
    }
    if (nextCh === "n" || nextCh === "r" || (nextCh === "t" && end > start)) {
      return { stop: true, pos: runEnd - 1 };
    }
    if (ESCAPABLE_QUOTE_CHARS.has(nextCh)) {
      return { stop: true, pos: end };
    }
    return { stop: false, pos: runEnd };
  }
  if (
    k >= 2 &&
    end > start &&
    (nextCh === "n" || nextCh === "r") &&
    runEnd + 1 < input.length &&
    startsNextRedactionAt(input, runEnd + 1)
  ) {
    return { stop: true, pos: end };
  }
  if (
    k >= 2 &&
    end > start &&
    nextCh === "t" &&
    shouldBreakOnEvenEscapedTab(input, start, end, runEnd, isAuthHeader)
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
      const container = scanStructuredContainerEnd(input, end, enclosingQuotes);
      if (container.end > end) {
        end = container.end;
        continue;
      }
    }
    if (input[end] === BACKSLASH_CHAR) {
      const step = stepUnquotedBackslash(input, start, end, isAuthHeader);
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

// Linear O(n) two-marker scan on raw UTF-16 input (avoids full-string toLowerCase() index shifts).
function redactPemBlocks(input: string): string {
  let cursor = 0;
  let output = "";

  while (cursor < input.length) {
    PEM_BEGIN_REGEX.lastIndex = cursor;
    const beginMatch = PEM_BEGIN_REGEX.exec(input);
    if (!beginMatch) {
      output += input.slice(cursor);
      break;
    }

    output += input.slice(cursor, beginMatch.index);
    output += REDACT_PEM_MARKER;

    PEM_END_REGEX.lastIndex = beginMatch.index + PEM_BEGIN_MARKER.length;
    const endMatch = PEM_END_REGEX.exec(input);
    if (!endMatch) {
      break;
    }

    cursor = findPemTrailerEnd(input, endMatch.index + PEM_END_MARKER.length);
  }

  return output;
}

function tryRedactQuotedValue(
  input: string,
  quotePos: number,
  emitStart: number,
  enclosingQuotes: readonly EnclosingQuote[] = [],
): ScanStepResult | null {
  const quoted = parseQuotedValueSpan(input, quotePos, enclosingQuotes);
  if (!quoted) {
    return null;
  }

  const inner = replacementForText(input.slice(quoted.valStart, quoted.valEnd));
  return {
    emitted: `${input.slice(emitStart, quoted.valStart)}${inner}${input.slice(quoted.valEnd, quoted.nextI)}`,
    nextIndex: quoted.nextI,
  };
}

function tryRedactProxyKey(input: string, i: number): ScanStepResult | null {
  if (
    !input.startsWith(PROXY_KEY_PREFIX, i) ||
    (i > 0 && isIdentChar(input[i - 1]) && !hasAnyEscapedWsBefore(input, i))
  ) {
    return null;
  }

  let end = i + PROXY_KEY_PREFIX.length;
  while (
    end < input.length &&
    (isIdentChar(input[end]) || input[end] === PEM_DASH_CHAR)
  ) {
    end += 1;
  }
  if (end <= i + PROXY_KEY_PREFIX.length) {
    return null;
  }

  return { emitted: REDACT_KEY_MARKER, nextIndex: end };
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

function tryRedactJwt(input: string, i: number): ScanStepResult | null {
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
    const dirEnd = scanJweDirTail(input, seg2End);
    return dirEnd === null
      ? null
      : { emitted: REDACT_MARKER, nextIndex: dirEnd };
  }
  if (seg2End - seg2Start < 6) {
    return null;
  }
  const seg3 = scanDotBase64UrlSegment(input, seg2End);
  if (seg3 && seg3[1] - seg3[0] >= 4) {
    return {
      emitted: REDACT_MARKER,
      nextIndex: scanTrailingBase64UrlSegments(input, seg3[1]),
    };
  }
  return input.startsWith("eyJ", seg2Start)
    ? { emitted: REDACT_MARKER, nextIndex: seg2End }
    : null;
}

function tryRedactBareToken(input: string, i: number): ScanStepResult | null {
  if (!isBareTokenStartBoundary(input, i)) {
    return null;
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
      return { emitted: REDACT_MARKER, nextIndex: end };
    }
  }

  return tryRedactJwt(input, i);
}

function findStandaloneAuthTokStart(input: string, i: number): number {
  for (const scheme of STANDALONE_AUTH_SCHEMES) {
    const after = i + scheme.length;
    if (
      after >= input.length ||
      input.slice(i, after).toLowerCase() !== scheme
    ) {
      continue;
    }
    if (HORIZONTAL_WS.has(input[after]) || escapedTabLenAt(input, after) > 0) {
      return skipHorizontalWsAndTabRuns(input, after, true);
    }
    if (
      input[after] !== ":" ||
      after + 1 >= input.length ||
      LINE_BREAK_CHARS.has(input[after + 1])
    ) {
      continue;
    }
    const tokStart = skipHorizontalWsAndTabRuns(input, after + 1, true);
    if (
      tokStart >= input.length ||
      (tokStart === after + 1 && escapedLineBreakLenAt(input, tokStart) > 0)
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
    tryRedactQuotedValue(input, tokStart, i, quoteStack) ??
    tryRedactStructuredValue(input, tokStart, i, quoteStack);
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
  const limit = Math.min(input.length, k + MAX_NEXT_REDACTION_KEY_LEN);
  while (k < limit && isKeyNamespaceChar(input[k])) {
    k += 1;
  }
  const closePos = consumeOptionalClosingKeyQuote(input, k, openQuote);
  if (closePos <= k) {
    return null;
  }
  const delimPos = skipHorizontalWs(input, closePos);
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
  if (closeDepth !== null && closeDepth === openDepth) {
    return pos + bs + 1;
  }
  return openDepth === null && bs === openQuote.escapeLen ? pos + bs + 1 : pos;
}

function extendAuthSchemeValueEnd(
  input: string,
  valEnd: number,
  enclosingQuotes: readonly EnclosingQuote[],
): number {
  const ws = skipHorizontalWsAndTabRuns(input, valEnd, true);
  if (ws <= valEnd || ws >= input.length) {
    return valEnd;
  }

  const tok2Quoted = parseQuotedValueSpan(input, ws, enclosingQuotes);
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
  const ws = skipHorizontalWsAndTabRuns(input, tokEnd, true);
  return ws > tokEnd && ws < input.length;
}

function resolveKvInlineValuePos(
  input: string,
  afterSepPos: number,
  isAuthHeader: boolean,
): number {
  const oddTabPos = skipHorizontalWsAndTabRuns(input, afterSepPos, false);
  if (escapedTabLenAt(input, oddTabPos) <= 0) {
    return oddTabPos;
  }
  const candidate = skipHorizontalWsAndTabRuns(input, oddTabPos, true);
  const allowEvenTab =
    candidate < input.length &&
    (PLAIN_QUOTE_CHARS.has(input[candidate]) ||
      input[candidate] === BACKSLASH_CHAR ||
      matchPreservedMarker(input, candidate) !== null ||
      startsAuthSchemeWithArg(input, candidate, isAuthHeader));
  return allowEvenTab ? candidate : oddTabPos;
}

function tryRedactCookieAfterNewline(
  input: string,
  i: number,
  anyWsPos: number,
  enclosingQuotes: readonly EnclosingQuote[],
): ScanStepResult | null {
  if (anyWsPos >= input.length) {
    return null;
  }
  const lineEnd = scanCookieHeaderSpanEnd(
    input,
    anyWsPos,
    getLineIndent(input, anyWsPos),
    enclosingQuotes,
  );
  const preserved = matchPreservedMarker(input, anyWsPos);
  if (preserved && anyWsPos + preserved.length >= lineEnd) {
    return {
      emitted: `${input.slice(i, anyWsPos)}${preserved}`,
      nextIndex: anyWsPos + preserved.length,
    };
  }
  const structuredStep = tryRedactStructuredValue(
    input,
    anyWsPos,
    i,
    enclosingQuotes,
  );
  if (structuredStep && structuredStep.nextIndex >= lineEnd) {
    return structuredStep;
  }
  const quotedSpan = parseQuotedValueSpan(input, anyWsPos, enclosingQuotes);
  if (quotedSpan && quotedSpan.nextI >= lineEnd) {
    return tryRedactQuotedValue(input, anyWsPos, i, enclosingQuotes);
  }
  if (!preserved && !structuredStep && !quotedSpan) {
    return null;
  }
  return {
    emitted: `${input.slice(i, anyWsPos)}${REDACT_MARKER}`,
    nextIndex: lineEnd,
  };
}

function tryRedactCookieHeader(
  input: string,
  i: number,
  inlineWsPos: number,
  anyWsPos: number,
  enclosingQuotes: readonly EnclosingQuote[],
): ScanStepResult | null {
  const cookieLineIndent = getLineIndent(input, i);
  const valStart = findCookieValueStart(input, inlineWsPos, cookieLineIndent);
  if (valStart < 0) {
    return tryRedactCookieAfterNewline(input, i, anyWsPos, enclosingQuotes);
  }
  const cookieEnd = scanCookieHeaderSpanEnd(
    input,
    valStart,
    cookieLineIndent,
    enclosingQuotes,
  );
  if (cookieEnd <= valStart) {
    return null;
  }
  const quotedSpan =
    valStart > inlineWsPos
      ? parseQuotedValueSpan(input, valStart, enclosingQuotes)
      : null;
  if (quotedSpan && quotedSpan.nextI >= cookieEnd) {
    const quotedStep = tryRedactQuotedValue(input, valStart, i, enclosingQuotes);
    if (quotedStep) {
      return quotedStep;
    }
  }
  const structuredStep = tryRedactStructuredValue(
    input,
    valStart,
    i,
    enclosingQuotes,
  );
  const finalEnd = structuredStep
    ? Math.max(structuredStep.nextIndex, cookieEnd)
    : cookieEnd;
  const trimmedSpan = input.slice(valStart, finalEnd);
  const replacement = PRESERVED_MARKER_SET.has(trimmedSpan)
    ? trimmedSpan
    : REDACT_MARKER;
  return {
    emitted: `${input.slice(i, valStart)}${replacement}`,
    nextIndex: finalEnd,
  };
}

function tryRedactKeyValue(
  input: string,
  i: number,
  openQuote: QuoteState | null,
  quoteStack: readonly EnclosingQuote[],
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
  const fullKey = input.slice(i, keyEnd);
  if (
    i > 0 &&
    !isKeyBoundaryChar(input[i - 1]) &&
    hasDoubleEscapedWsBefore(input, i)
  ) {
    const combinedCompact = input
      .slice(i - 1, keyEnd)
      .toLowerCase()
      .replace(/[-_]/g, "");
    if (NON_SECRET_COMPACT.has(combinedCompact)) {
      return null;
    }
  }
  const keyKind = classifySensitiveKey(fullKey);
  if (keyKind === "none") {
    return null;
  }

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
  const pos = keyWasQuoted
    ? skipAllWs(input, keyQuoteEnd)
    : skipHorizontalWs(input, keyQuoteEnd);
  if (pos >= input.length || !KEY_VALUE_SEPARATORS.has(input[pos])) {
    return null;
  }

  const topQuote =
    quoteStack.length > 0 ? quoteStack[quoteStack.length - 1] : null;
  const shouldPopKeyQuote =
    keyWasQuoted &&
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
    pos,
    fullKey,
    keyKind,
    keyWasQuoted,
    enclosingQuotes,
  );
  if (!step || !shouldPopKeyQuote) {
    return step;
  }
  return { ...step, popKeyQuote: true };
}

function tryRedactKeyValueBody(
  input: string,
  i: number,
  pos: number,
  fullKey: string,
  keyKind: SensitiveKeyKind,
  keyWasQuoted: boolean,
  enclosingQuotes: readonly EnclosingQuote[],
): ScanStepResult | null {
  const isAuthHeader = fullKey.toLowerCase().endsWith(AUTHORIZATION_SUFFIX);
  const inlineWsPos = resolveKvInlineValuePos(input, pos + 1, isAuthHeader);
  const anyWsPos = skipAllWs(input, inlineWsPos);

  const lowerCompact = fullKey.toLowerCase().replace(/[-_]/g, "");
  const isCookieKey = lowerCompact.endsWith("cookie");

  // Branch A: unquoted Cookie / Set-Cookie header line, HTTP obs-fold continuations, or structured arrays/objects
  if (isCookieKey && !keyWasQuoted) {
    return tryRedactCookieHeader(
      input,
      i,
      inlineWsPos,
      anyWsPos,
      enclosingQuotes,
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
      enclosingQuotes,
    );
    if (structuredStep) {
      return structuredStep;
    }
  }

  const quotedStep = tryRedactQuotedValue(input, anyWsPos, i, enclosingQuotes);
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
    !isCookieKey && isAuthHeader,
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
  if (!isCookieKey && isAuthSchemeWord(authCandidate, isAuthHeader)) {
    valEnd = extendAuthSchemeValueEnd(input, valEnd, enclosingQuotes);
  }

  return {
    emitted: `${input.slice(i, inlineWsPos)}${REDACT_MARKER}`,
    nextIndex: valEnd,
  };
}

const MAX_ENCLOSING_QUOTE_DEPTH = 16;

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
  if (quoteDepthFromBackslashes(q, bs) === null) {
    return null;
  }
  return {
    q,
    escapeLen: ESCAPABLE_QUOTE_CHARS.has(q) ? bs : 0,
    stackDepth: null,
  };
}

function updateEnclosingQuoteStack(
  input: string,
  i: number,
  ch: string,
  depth: number,
  quoteStack: EnclosingQuote[],
): boolean {
  if (ch === "'" && depth === 0) {
    const top = quoteStack.length > 0 ? quoteStack[quoteStack.length - 1] : null;
    if (top !== null && top.q === "'" && top.depth === 0) {
      quoteStack.pop();
      return false;
    }
    if (i > 0 && isAsciiAlnumChar(input[i - 1])) {
      return false;
    }
    if (quoteStack.length >= MAX_ENCLOSING_QUOTE_DEPTH) {
      return false;
    }
    quoteStack.push({ q: "'", depth: 0 });
    return true;
  }

  for (let idx = quoteStack.length - 1; idx >= 0; idx -= 1) {
    if (quoteStack[idx].q === ch && quoteStack[idx].depth === depth) {
      quoteStack.length = idx;
      return false;
    }
  }
  if (quoteStack.length >= MAX_ENCLOSING_QUOTE_DEPTH) {
    return false;
  }
  quoteStack.push({ q: ch, depth });
  return true;
}

function scanAndRedactSecrets(input: string, depth = 0): string {
  const len = input.length;
  let out = "";
  let i = 0;
  let openQuote: QuoteState | null = null;
  const quoteStack: EnclosingQuote[] = [];
  let trailingBackslashes = 0;
  let lastNonWsChar = "";
  const noUnescapedQuoteState = { start: -1 };

  while (i < len) {
    const isEscapedOpen = trailingBackslashes % 2 === 1;
    const step =
      tryRedactProxyKey(input, i) ??
      tryRedactStandaloneAuth(input, i, quoteStack) ??
      tryRedactKeyValue(input, i, openQuote, quoteStack) ??
      tryRedactBareToken(input, i) ??
      tryRedactDoubleQuotedStringValue(
        input,
        i,
        depth,
        isEscapedOpen,
        lastNonWsChar,
        noUnescapedQuoteState,
      );

    if (step) {
      if (step.popKeyQuote && quoteStack.length > 0) {
        quoteStack.pop();
      }
      out += step.emitted;
      i = step.nextIndex;
      openQuote =
        i > 0 && i < len && !isKeyBoundaryChar(input[i])
          ? classifyQuoteEndingAt(input, i - 1)
          : null;
      if (i > 0 && !ALL_WS_CHARS.has(input[i - 1])) {
        lastNonWsChar = input[i - 1];
      }
      trailingBackslashes = 0;
      continue;
    }

    const ch = input[i];
    if (LINE_BREAK_CHARS.has(ch)) {
      quoteStack.length = 0;
      openQuote = null;
      trailingBackslashes = 0;
      lastNonWsChar = ch;
    } else if (ch === BACKSLASH_CHAR) {
      trailingBackslashes += 1;
      openQuote = null;
      lastNonWsChar = ch;
    } else if (PLAIN_QUOTE_CHARS.has(ch)) {
      const bs = trailingBackslashes;
      const escapeLen = ESCAPABLE_QUOTE_CHARS.has(ch) ? bs : 0;
      const qDepth = quoteDepthFromBackslashes(ch, bs);
      trailingBackslashes = 0;
      const pushed =
        qDepth !== null &&
        updateEnclosingQuoteStack(input, i, ch, qDepth, quoteStack);
      openQuote = { q: ch, escapeLen, stackDepth: pushed ? qDepth : null };
      lastNonWsChar = ch;
    } else {
      trailingBackslashes = 0;
      if (!isKeyNamespaceChar(ch)) {
        openQuote = null;
      }
      if (!ALL_WS_CHARS.has(ch)) {
        lastNonWsChar = ch;
      }
    }
    out += ch;
    i += 1;
  }

  return out;
}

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
    return afterNext !== "n" && afterNext !== "r" && afterNext !== "t";
  }
  return false;
}

// Single-pass O(n) boundary scanner for Windows user profile paths (supports spaces in usernames).
function findWindowsUserPathEnd(
  input: string,
  bodyStart: number,
  openedBySingleQuote: boolean,
): number {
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
    if (ch === BACKSLASH_CHAR || ch === "/") {
      pendingSpaceBreak = -1;
      segmentHasDot = false;
      j += 1;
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

function redactWindowsUserPaths(input: string): string {
  WINDOWS_USER_PATH_PREFIX_REGEX.lastIndex = 0;
  let match = WINDOWS_USER_PATH_PREFIX_REGEX.exec(input);
  if (!match) {
    return input;
  }

  let cursor = 0;
  let out = "";
  while (match) {
    const start = match.index;
    const bodyStart = start + match[0].length;
    const isExtended =
      match[0].startsWith("\\\\?\\") || match[0].startsWith("\\\\.\\");
    const validBoundary =
      isExtended ||
      start === 0 ||
      !isAsciiAlnumChar(input[start - 1]) ||
      hasAnyEscapedWsBefore(input, start);
    if (start >= cursor && validBoundary) {
      const openedBySingleQuote = start > 0 && input[start - 1] === "'";
      const end = findWindowsUserPathEnd(input, bodyStart, openedBySingleQuote);
      out += input.slice(cursor, start);
      out += REDACT_MARKER;
      cursor = end;
      WINDOWS_USER_PATH_PREFIX_REGEX.lastIndex = Math.max(end, bodyStart);
    }
    match = WINDOWS_USER_PATH_PREFIX_REGEX.exec(input);
  }
  out += input.slice(cursor);
  return out;
}

function redactAtDepth(text: string, depth: number): string {
  if (!text) return text;
  const pemCleaned = redactPemBlocks(text);
  const dsnCleaned = pemCleaned.replace(DSN_CREDENTIALS_REGEX, DSN_REPLACEMENT);
  const pathCleaned = redactWindowsUserPaths(dsnCleaned);
  return scanAndRedactSecrets(pathCleaned, depth);
}

export function redactSensitiveUiText(text: string): string {
  return redactAtDepth(text, 0);
}
