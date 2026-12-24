'use strict';

// Windows spellings of a drive path, mapped to the drive form before a policy classifies it.
// Git Bash (/c/...), Cygwin (/cygdrive/c/...), WSL (/mnt/c/...), a doubled slash (//c/...), the
// extended-length and device prefixes (\\?\C:\..., \\.\C:\...), the UNC administrative share (\\localhost\c$\...)
// all name the same place as C:\... . Python's zn_gate/win_path.py applies the same mapping (keep them in step).

// Maps one spelling to `X:` plus the rest. unresolved is true for a device or volume path that does not name a drive
// (\\?\Volume{...}\, \\.\PhysicalDrive0): what it names cannot be read from the text, so a caller must refuse it.
// A device path starts with two separators. One separator is read as a device before `?` (a shell that unquotes
// \\?\C:\x leaves \?\C:\x) and before `.` followed by a device name; `/./src` and `\.\x` are ordinary paths.
// A single-separator dot prefix is a device only when a device name follows (\.\PhysicalDrive0, /./pipe/x); \.\x and /./src are not.
// The text may still be written with every separator doubled (\\\\?\\C:\\x, the form a shell unquotes to \\?\C:\x): up to four
// separators stand before `?` or `.`, and up to two between the parts after it. A UNC share of another host
// (\\\\server\\share) has neither `?` nor `.`, so it is not a device path. Python's win_path.py takes the same forms.
const DEVICE_NAMES = String.raw`(?:(?:PhysicalDrive|Harddisk|CdRom|Tape|COM|LPT)\d+|Volume\{|(?:GLOBALROOT|pipe|mailslot|CON|PRN|AUX|NUL)(?=[\\/]|$))`;
const DEVICE_RE = new RegExp(String.raw`^(?:[\\/]{1,4}\?|[\\/]{2,4}\.|[\\/]{1,4}\.(?=[\\/]{1,2}` + DEVICE_NAMES + String.raw`))[\\/]{1,2}`, 'i');
const DEVICE_DRIVE_RE = /^(?:[\\/]{1,4}\?|[\\/]{2,4}\.)[\\/]{1,2}(?:UNC[\\/]{1,2}(?:localhost|127\.0\.0\.1)[\\/]{1,2}([A-Za-z])\$|([A-Za-z]:))(?=[\\/]|$)/i;
const PLAIN_DEVICE_RE = /^[\\/]{2,4}[?.][\\/]{1,2}(?:CON|PRN|AUX|NUL)$/i;
const ADMIN_SHARE_RE = /^[\\/]{1,2}(?:localhost|127\.0\.0\.1)[\\/]([A-Za-z])\$(?=[\\/]|$)/i;
const DOUBLE_LETTER_RE = /^[\\/]{2}([A-Za-z])(?=[\\/]|$)/;
const MOUNT_RE = /^[\\/](?:cygdrive|mnt)[\\/]([A-Za-z])(?=[\\/]|$)/i;
const MSYS_RE = /^[\\/]([A-Za-z])(?=[\\/]|$)/;

// A bare drive (/c, //c, \\localhost\c$) names the drive root, not the current folder of that drive: `X:` becomes `X:/`.
function withRoot(drive, rest) {
  return { text: drive + (rest === '' ? '/' : rest), unresolved: false };
}

function normalizeWin32Spelling(text) {
  if (typeof text !== 'string' || !text) return { text, unresolved: false };
  if (DEVICE_RE.test(text)) {
    const m = DEVICE_DRIVE_RE.exec(text);
    // The console and null devices (\\.\NUL) hold no data and name no volume: not a path to refuse.
    if (!m) return { text, unresolved: !PLAIN_DEVICE_RE.test(text) };
    const letter = m[1] ? m[1] + ':' : m[2];
    return withRoot(letter, text.slice(m[0].length));
  }
  for (const re of [ADMIN_SHARE_RE, DOUBLE_LETTER_RE, MOUNT_RE, MSYS_RE]) {
    const m = re.exec(text);
    if (m) return withRoot(m[1] + ':', text.slice(m[0].length));
  }
  return { text, unresolved: false };
}

// The segments after the drive lose their stream suffix (`dir::$INDEX_ALLOCATION`, `file:stream`) and the trailing
// dots and spaces Windows drops from a name. A name made only of dots is kept.
function dropStreamsAndDots(text) {
  const parts = String(text).split(/([\\/]+)/);
  return parts.map((seg, i) => {
    if (i % 2 === 1 || /^[A-Za-z]:$/.test(seg)) return seg;
    let s = seg;
    if (i === 0 && /^[A-Za-z]:/.test(s)) s = s.slice(0, 2) + s.slice(2).replace(/:.*$/, '');
    else if (!(i === 0 && /^\$(?:env:)?[A-Za-z_][A-Za-z0-9_]*[*?]*$/i.test(s))) s = s.replace(/:.*$/, ''); // $env:USERPROFILE is a variable, not a stream
    if (/^\.*$/.test(s)) return s;
    return s.replace(/[. ]+$/, '');
  }).join('');
}

module.exports = { normalizeWin32Spelling, dropStreamsAndDots };
