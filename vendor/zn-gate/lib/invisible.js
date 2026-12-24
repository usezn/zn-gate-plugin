'use strict';

// The one table of invisible characters. lib/rules.js, lib/reach and lib/audit build their patterns from it,
// and the Python package (zn_gate/rules.py) and the Rust engine (src/engine/rules.rs) keep an identical list: a
// test in each language compares its list with test/fixtures/invisible_chars.json.
//
// BMP_CLASS: zero-width spaces and joiners, word joiner, BOM, soft hyphen, variation selectors, the Mongolian
// vowel separator, the Hangul fillers (U+115F, U+1160, U+3164, U+FFA0) and the left-to-right, right-to-left and
// Arabic letter marks (U+200E, U+200F, U+061C).
// ASTRAL_CLASS: the Unicode tag characters (U+E0000-E007F) and the supplementary variation selectors
// (U+E0100-E01EF).
const BMP_CLASS = '\\u200B-\\u200D\\u2060\\uFEFF\\u00AD\\uFE00-\\uFE0F\\u061C\\u180E\\u200E\\u200F\\u115F\\u1160\\u3164\\uFFA0';
const ASTRAL_CLASS = '\\u{E0000}-\\u{E007F}\\u{E0100}-\\u{E01EF}';

// CONTROL_CLASS: the C0 control characters except the whitespace ones (tab, line feed, vertical tab, form feed,
// carriage return) and ESC (U+001B). ESC is kept here on purpose: whole ANSI sequences (ESC plus their
// parameters and final letter) are removed by ANSI_ESCAPE_RE in lib/rules.js, because removing only the ESC would
// leave "[31m" glued to the text. A secret split by one
// of them (a NUL inside a key) is the same value to the agent, so they are removed for matching like the invisible
// ones. They are not part of BMP_CLASS: the audit and reach views list only characters that hide text from a reader.
const CONTROL_CLASS = '\\u0000-\\u0008\\u000E-\\u001A\\u001C-\\u001F';

const ZERO_WIDTH_RE = new RegExp('[' + CONTROL_CLASS + BMP_CLASS + ']', 'g');
const INVISIBLE_ASTRAL_RE = new RegExp('[' + ASTRAL_CLASS + ']', 'gu');

// The text with every invisible character replaced by spaces, one space per UTF-16 code unit (an astral
// character becomes two), so an index in the result is the same index in `str`. It is the view that catches an
// invisible character used as a space between two words.
function spaceInvisible(str) {
  return str.replace(ZERO_WIDTH_RE, ' ').replace(INVISIBLE_ASTRAL_RE, '  ');
}

// The same view with one space per code point (an astral character becomes one space), the way the Python and
// Rust rules read it. The rules that run on the whole text need single spaces between words ("send me the api
// keys"), so they use this one; only the secret rules, which need the original indexes, use spaceInvisible.
function spaceInvisibleForMatch(str) {
  return str.replace(ZERO_WIDTH_RE, ' ').replace(INVISIBLE_ASTRAL_RE, ' ');
}

// The JSON escapes that end in a letter or a digit (\n \r \t \f \b, and a character spelled as \u000a), with every
// backslash in front of them (JSON text inside JSON text). In JSON text a secret that starts a line is preceded by
// the two characters "\n", so the letter n would stick to it and a word boundary would not see it. The spellings of
// ESC, BEL and the C1 introducers are left out: they are part of a terminal escape sequence, which is read whole.
const JSON_ESCAPE_RE = /(?<!\\)\\+(?:[nrtfb]|u(?!00(?:07|1[bB]|9[b-dB-D]))[0-9a-fA-F]{4})/g;
// Such an escape right before a letter or a digit, or before what a view removes (an invisible character, a terminal
// escape sequence): the only texts that read differently.
const JSON_ESCAPE_HINT_RE = /\\(?:[nrtfb]|u[0-9a-fA-F]{4})(?:[A-Za-z0-9\x1b]|[^\x00-\x7e]|\\(?:u00|x1|03))/;

// An escape as white space of the same length: a tab ends in a tab, a line break in a form feed and any other
// character is a space. The form feed is white space that keeps two lines apart (a name at the end of a line does not
// take the next line as its value) and over which the rules join no wrapped key, as they do over a line break.
function jsonEscapeSpace(m) {
  const n = m.length;
  const code = n > 5 && m[n - 5] === 'u' ? parseInt(m.slice(n - 4), 16) : { n: 10, r: 13, t: 9 }[m[n - 1]];
  const end = code === 10 || code === 13 || code === 0x85 || code === 0x2028 || code === 0x2029 ? '\f' : code === 9 ? '\t' : ' ';
  return ' '.repeat(n - 1) + end;
}

// The text with every such escape replaced by white space of the same length, so an index in the result is the
// same index in `str`. It is the view that catches a secret that follows an escaped line break or tab in text that
// was serialised as JSON.
function spaceJsonEscapes(str) {
  if (str.indexOf('\\') === -1 || !JSON_ESCAPE_HINT_RE.test(str)) return str;
  return str.replace(JSON_ESCAPE_RE, jsonEscapeSpace);
}

// Where the JSON escape that holds index `at` after its backslash ends (`at` itself when there is none).
const JSON_ESCAPE_AT_RE = /\\(?:[nrtfb]|u[0-9a-fA-F]{4})/y;
function jsonEscapeEnd(str, at) {
  for (let i = at - 1; i >= 0 && i >= at - 5; i--) {
    if (str[i] !== '\\') continue;
    JSON_ESCAPE_AT_RE.lastIndex = i;
    const m = JSON_ESCAPE_AT_RE.exec(str);
    return m && i + m[0].length > at ? i + m[0].length : at;
  }
  return at;
}

module.exports = { spaceJsonEscapes, jsonEscapeEnd, BMP_CLASS, CONTROL_CLASS, ASTRAL_CLASS, ZERO_WIDTH_RE, INVISIBLE_ASTRAL_RE, spaceInvisible, spaceInvisibleForMatch };
