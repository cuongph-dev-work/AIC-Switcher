const DSN_CREDENTIALS_REGEX =
  /(?<![a-zA-Z0-9+.-])([a-zA-Z][a-zA-Z0-9+.-]{0,31}:\/\/)([^/\s:@]*):([^/\s@]+)@/g;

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
const CAMEL_SECRET_SUFFIX_REGEX =
  /[a-zA-Z0-9](?:Token|Secret|Password|Passwd|ApiKey|AuthKey|SecretKey|PrivateKey|Authorization|Cookie|SetCookie)$/;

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
  "clientsecret",
  "accesstoken",
  "refreshtoken",
  "idtoken",
  "authtoken",
  "xapikey",
  "xauthtoken",
  "xaccesstoken",
  "xsecretkey",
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
  "_secret_key",
  "-secret-key",
  "_private_key",
  "-private-key",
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
  escaped: boolean;
}

interface ValueSpan {
  valStart: number;
  valEnd: number;
  nextI: number;
}

interface ScanStepResult {
  emitted: string;
  nextIndex: number;
}

function isIdentChar(ch: string | undefined): boolean {
  return ch !== undefined && IDENT_CHAR_REGEX.test(ch);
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

function canOpenCookieQuote(input: string, start: number, pos: number): boolean {
  if (pos <= start) {
    return true;
  }
  let lookback = pos - 1;
  while (lookback >= start && HORIZONTAL_WS.has(input[lookback])) {
    lookback -= 1;
  }
  if (lookback < start) {
    return true;
  }
  const prev = input[lookback];
  return prev === "=" || prev === ";" || prev === ":";
}

function scanCookieHeaderValueEnd(
  input: string,
  start: number,
  outerQuote: QuoteState | null,
): number {
  let end = start;
  while (end < input.length) {
    const ch = input[end];
    if (
      LINE_BREAK_CHARS.has(ch) ||
      ch === "}" ||
      ch === "]" ||
      ch === ")"
    ) {
      break;
    }
    if (outerQuote) {
      if (!outerQuote.escaped && ch === outerQuote.q && !canOpenCookieQuote(input, start, end)) {
        break;
      }
      if (
        outerQuote.escaped &&
        ch === BACKSLASH_CHAR &&
        end + 1 < input.length &&
        input[end + 1] === outerQuote.q &&
        !canOpenCookieQuote(input, start, end)
      ) {
        break;
      }
    }
    const quoted = parseQuotedValueSpan(input, end);
    if (quoted) {
      if (!canOpenCookieQuote(input, start, end)) {
        break;
      }
      end = quoted.nextI > end ? quoted.nextI : end + 1;
      continue;
    }
    if (PLAIN_QUOTE_CHARS.has(ch)) {
      break;
    }
    if (
      ch === BACKSLASH_CHAR &&
      end + 1 < input.length &&
      ESCAPABLE_QUOTE_CHARS.has(input[end + 1])
    ) {
      break;
    }
    end += 1;
  }
  while (end > start && HORIZONTAL_WS.has(input[end - 1])) {
    end -= 1;
  }
  return end;
}

function tryRedactStructuredValue(
  input: string,
  startPos: number,
  emitStart: number,
): ScanStepResult | null {
  if (
    startPos >= input.length ||
    (input[startPos] !== "[" && input[startPos] !== "{") ||
    matchPreservedMarker(input, startPos)
  ) {
    return null;
  }

  let depth = 0;
  let cursor = startPos;
  while (cursor < input.length) {
    const quoted = parseQuotedValueSpan(input, cursor);
    if (quoted) {
      cursor = quoted.nextI > cursor ? quoted.nextI : cursor + 1;
      continue;
    }
    const ch = input[cursor];
    if (ch === "[" || ch === "{") {
      depth += 1;
    } else if (ch === "]" || ch === "}") {
      depth -= 1;
      cursor += 1;
      if (depth <= 0) {
        break;
      }
      continue;
    }
    cursor += 1;
  }

  return {
    emitted: `${input.slice(emitStart, startPos)}${REDACT_MARKER}`,
    nextIndex: cursor,
  };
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
    CAMEL_SECRET_SUFFIX_REGEX.test(fullKey)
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

function parseEscapedQuotedValue(input: string, pos: number): ValueSpan | null {
  const len = input.length;
  if (
    pos + 1 >= len ||
    input[pos] !== BACKSLASH_CHAR ||
    !ESCAPABLE_QUOTE_CHARS.has(input[pos + 1])
  ) {
    return null;
  }

  const q = input[pos + 1];
  const valStart = pos + 2;
  let valEnd = valStart;
  let innerEscaped = false;

  while (valEnd < len && !LINE_BREAK_CHARS.has(input[valEnd])) {
    if (innerEscaped) {
      if (input[valEnd] === q) {
        return { valStart, valEnd, nextI: valEnd };
      }
      const nextIsEsc =
        input[valEnd] === BACKSLASH_CHAR &&
        valEnd + 1 < len &&
        (input[valEnd + 1] === BACKSLASH_CHAR || input[valEnd + 1] === q);
      valEnd += nextIsEsc ? 2 : 1;
      innerEscaped = false;
      continue;
    }

    if (input[valEnd] === BACKSLASH_CHAR) {
      if (valEnd + 1 < len && input[valEnd + 1] === q) {
        return { valStart, valEnd, nextI: valEnd + 2 };
      }
      if (valEnd + 1 < len && input[valEnd + 1] === BACKSLASH_CHAR) {
        innerEscaped = true;
        valEnd += 2;
        continue;
      }
      if (valEnd + 1 < len) {
        valEnd += 2;
        continue;
      }
    } else if (input[valEnd] === q) {
      return { valStart, valEnd, nextI: valEnd };
    }
    valEnd += 1;
  }

  return { valStart, valEnd, nextI: valEnd };
}

function parsePlainQuotedValue(input: string, pos: number): ValueSpan | null {
  const len = input.length;
  if (pos >= len || !PLAIN_QUOTE_CHARS.has(input[pos])) {
    return null;
  }

  const q = input[pos];
  const allowsEscapes = ESCAPABLE_QUOTE_CHARS.has(q);
  const valStart = pos + 1;
  let valEnd = valStart;
  let escaped = false;

  while (valEnd < len && !LINE_BREAK_CHARS.has(input[valEnd])) {
    if (escaped) {
      escaped = false;
    } else if (allowsEscapes && input[valEnd] === BACKSLASH_CHAR) {
      escaped = true;
    } else if (input[valEnd] === q) {
      return { valStart, valEnd, nextI: valEnd + 1 };
    }
    valEnd += 1;
  }

  return { valStart, valEnd, nextI: valEnd };
}

function parseQuotedValueSpan(input: string, pos: number): ValueSpan | null {
  return parseEscapedQuotedValue(input, pos) ?? parsePlainQuotedValue(input, pos);
}

function isUnquotedTokenDelimiter(input: string, idx: number): boolean {
  if (idx >= input.length) return true;
  const ch = input[idx];
  if (ALL_WS_CHARS.has(ch) || TOKEN_STOP_CHARS.has(ch)) {
    return true;
  }
  return (
    ch === BACKSLASH_CHAR &&
    idx + 1 < input.length &&
    ESCAPABLE_QUOTE_CHARS.has(input[idx + 1])
  );
}

function scanUnquotedTokenEnd(input: string, start: number): number {
  let end = start;
  while (end < input.length) {
    const preserved = matchPreservedMarker(input, end);
    if (preserved) {
      end += preserved.length;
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
): ScanStepResult | null {
  const quoted = parseQuotedValueSpan(input, quotePos);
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
    (i > 0 && isIdentChar(input[i - 1]))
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
  return !isIdentChar(prev) && prev !== PEM_DASH_CHAR && prev !== ".";
}

function tryRedactBareToken(input: string, i: number): ScanStepResult | null {
  if (!isBareTokenStartBoundary(input, i)) {
    return null;
  }

  for (const [prefix, minSuffix, allowDotOrDash] of BARE_TOKEN_PREFIX_MIN_SUFFIX) {
    if (!input.startsWith(prefix, i)) {
      continue;
    }
    let end = i + prefix.length;
    while (end < input.length) {
      const ch = input[end];
      if (isIdentChar(ch) || (allowDotOrDash && (ch === "-" || ch === "."))) {
        end += 1;
      } else {
        break;
      }
    }
    if (end - (i + prefix.length) >= minSuffix) {
      while (end > i + prefix.length + minSuffix && input[end - 1] === ".") {
        end -= 1;
      }
      return { emitted: REDACT_MARKER, nextIndex: end };
    }
  }

  if (input.startsWith("eyJ", i)) {
    let seg1End = i;
    while (seg1End < input.length && isBase64UrlChar(input[seg1End])) {
      seg1End += 1;
    }
    if (
      seg1End - i >= 6 &&
      seg1End < input.length &&
      input[seg1End] === "."
    ) {
      const seg2Start = seg1End + 1;
      let seg2End = seg2Start;
      while (seg2End < input.length && isBase64UrlChar(input[seg2End])) {
        seg2End += 1;
      }
      if (seg2End - seg2Start >= 6) {
        if (seg2End < input.length && input[seg2End] === ".") {
          const seg3Start = seg2End + 1;
          let seg3End = seg3Start;
          while (seg3End < input.length && isBase64UrlChar(input[seg3End])) {
            seg3End += 1;
          }
          if (seg3End - seg3Start >= 4) {
            let jweEnd = seg3End;
            while (jweEnd < input.length && input[jweEnd] === ".") {
              let segNextEnd = jweEnd + 1;
              while (segNextEnd < input.length && isBase64UrlChar(input[segNextEnd])) {
                segNextEnd += 1;
              }
              if (segNextEnd <= jweEnd + 1) {
                break;
              }
              jweEnd = segNextEnd;
            }
            return { emitted: REDACT_MARKER, nextIndex: jweEnd };
          }
        }
        if (input.startsWith("eyJ", seg2Start)) {
          return { emitted: REDACT_MARKER, nextIndex: seg2End };
        }
      }
    }
  }

  return null;
}

function findStandaloneAuthTokStart(input: string, i: number): number {
  for (const scheme of STANDALONE_AUTH_SCHEMES) {
    const after = i + scheme.length;
    if (
      after < input.length &&
      input.slice(i, after).toLowerCase() === scheme
    ) {
      if (HORIZONTAL_WS.has(input[after])) {
        return skipHorizontalWs(input, after);
      }
      if (
        input[after] === ":" &&
        after + 1 < input.length &&
        !LINE_BREAK_CHARS.has(input[after + 1])
      ) {
        return skipHorizontalWs(input, after + 1);
      }
    }
  }
  return -1;
}

function tryRedactStandaloneAuth(
  input: string,
  i: number,
): ScanStepResult | null {
  if (i > 0 && !isKeyBoundaryChar(input[i - 1])) {
    return null;
  }

  const tokStart = findStandaloneAuthTokStart(input, i);
  if (tokStart < 0 || tokStart >= input.length) {
    return null;
  }

  const quotedStep = tryRedactQuotedValue(input, tokStart, i);
  if (quotedStep) {
    return quotedStep;
  }

  const tokEnd = scanUnquotedTokenEnd(input, tokStart);
  if (tokEnd <= tokStart) {
    return null;
  }

  return {
    emitted: `${input.slice(i, tokStart)}${replacementForText(input.slice(tokStart, tokEnd))}`,
    nextIndex: tokEnd,
  };
}

function consumeOptionalClosingKeyQuote(
  input: string,
  pos: number,
  openQuote: QuoteState | null,
): number {
  if (!openQuote) return pos;
  if (!openQuote.escaped && pos < input.length && input[pos] === openQuote.q) {
    return pos + 1;
  }
  if (
    openQuote.escaped &&
    pos + 1 < input.length &&
    input[pos] === BACKSLASH_CHAR &&
    input[pos + 1] === openQuote.q
  ) {
    return pos + 2;
  }
  return pos;
}

function extendAuthSchemeValueEnd(input: string, valEnd: number): number {
  const ws = skipHorizontalWs(input, valEnd);
  if (ws <= valEnd || ws >= input.length) {
    return valEnd;
  }

  const tok2Quoted = parseQuotedValueSpan(input, ws);
  if (tok2Quoted) {
    return tok2Quoted.nextI;
  }

  const tok2End = scanUnquotedTokenEnd(input, ws);
  return tok2End > ws ? tok2End : valEnd;
}

function tryRedactKeyValue(
  input: string,
  i: number,
  openQuote: QuoteState | null,
): ScanStepResult | null {
  if (i > 0 && !isKeyBoundaryChar(input[i - 1])) {
    return null;
  }

  let keyEnd = i;
  while (keyEnd < input.length && !isKeyBoundaryChar(input[keyEnd])) {
    keyEnd += 1;
  }
  const fullKey = input.slice(i, keyEnd);
  const keyKind = classifySensitiveKey(fullKey);
  if (keyKind === "none") {
    return null;
  }

  const afterKeyQuote = consumeOptionalClosingKeyQuote(input, keyEnd, openQuote);
  const keyWasQuoted = openQuote !== null && afterKeyQuote > keyEnd;
  const pos = keyWasQuoted
    ? skipAllWs(input, afterKeyQuote)
    : skipHorizontalWs(input, afterKeyQuote);
  if (pos >= input.length || !KEY_VALUE_SEPARATORS.has(input[pos])) {
    return null;
  }

  const inlineWsPos = skipHorizontalWs(input, pos + 1);
  const anyWsPos = skipAllWs(input, pos + 1);

  if (keyKind === "secret") {
    const preserved = matchPreservedMarker(input, anyWsPos);
    if (preserved && isUnquotedTokenDelimiter(input, anyWsPos + preserved.length)) {
      return {
        emitted: `${input.slice(i, anyWsPos)}${preserved}`,
        nextIndex: anyWsPos + preserved.length,
      };
    }
    const structuredStep = tryRedactStructuredValue(input, anyWsPos, i);
    if (structuredStep) {
      return structuredStep;
    }
  }

  const lowerCompact = fullKey.toLowerCase().replace(/[-_]/g, "");
  const isCookieKey =
    lowerCompact === "cookie" ||
    lowerCompact === "setcookie" ||
    lowerCompact.endsWith("cookie");

  if (!isCookieKey || keyWasQuoted) {
    const quotedStep = tryRedactQuotedValue(input, anyWsPos, i);
    if (quotedStep) {
      return quotedStep;
    }
  }

  if (keyKind !== "secret" || inlineWsPos >= input.length || anyWsPos !== inlineWsPos) {
    return null;
  }

  let valEnd = isCookieKey
    ? scanCookieHeaderValueEnd(input, inlineWsPos, keyWasQuoted ? null : openQuote)
    : scanUnquotedTokenEnd(input, inlineWsPos);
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

  const isAuthHeader = fullKey.toLowerCase().endsWith(AUTHORIZATION_SUFFIX);
  const authCandidate = firstTok.endsWith(":") ? firstTok.slice(0, -1) : firstTok;
  if (!isCookieKey && isAuthSchemeWord(authCandidate, isAuthHeader)) {
    valEnd = extendAuthSchemeValueEnd(input, valEnd);
  }

  return {
    emitted: `${input.slice(i, inlineWsPos)}${REDACT_MARKER}`,
    nextIndex: valEnd,
  };
}

function scanAndRedactSecrets(input: string): string {
  const len = input.length;
  let out = "";
  let i = 0;
  let openQuote: QuoteState | null = null;
  let trailingBackslashes = 0;

  while (i < len) {
    const step =
      tryRedactProxyKey(input, i) ??
      tryRedactBareToken(input, i) ??
      tryRedactStandaloneAuth(input, i) ??
      tryRedactKeyValue(input, i, openQuote);

    if (step) {
      out += step.emitted;
      i = step.nextIndex;
      openQuote = null;
      trailingBackslashes = 0;
      continue;
    }

    const ch = input[i];
    if (ch === BACKSLASH_CHAR) {
      trailingBackslashes += 1;
      openQuote = null;
    } else if (PLAIN_QUOTE_CHARS.has(ch)) {
      const escaped = ESCAPABLE_QUOTE_CHARS.has(ch) && trailingBackslashes % 2 === 1;
      trailingBackslashes = 0;
      openQuote = { q: ch, escaped };
    } else {
      trailingBackslashes = 0;
      if (isKeyBoundaryChar(ch)) {
        openQuote = null;
      }
    }
    out += ch;
    i += 1;
  }

  return out;
}

export function redactSensitiveUiText(text: string): string {
  if (!text) return text;
  const pemCleaned = redactPemBlocks(text);
  const dsnCleaned = pemCleaned.replace(DSN_CREDENTIALS_REGEX, DSN_REPLACEMENT);
  return scanAndRedactSecrets(dsnCleaned);
}
