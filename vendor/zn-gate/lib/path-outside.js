'use strict';
/* Containment checks on a relative path (the result of path.relative). The path is outside only when it is the
 * parent folder itself ("..") or starts with it as a whole segment ("../x"), or is absolute (another drive on
 * Windows). A file or folder whose name merely begins with two dots ("..cache", "..foo/bar") is inside. */
const path = require('path');

function outsideRel(rel, p = path) {
  // On Windows a forward slash also separates segments, so `../x` leaves the base there too.
  return rel === '..' || rel.startsWith('..' + p.sep) || (p.sep === '\\' && rel.startsWith('../')) || p.isAbsolute(rel);
}

module.exports = { outsideRel };
