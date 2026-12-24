'use strict';

const { MAX_NEST_DEPTH } = require('../nest-limits');

// The most names and list positions on the way down to a text. A list is not a level, so this is what bounds the walk itself.
const MAX_PATH_STEPS = 256;

/*
 * The texts a file-writing call carries (the file body, or the old and new text of an edit), as { key, value } entries in the
 * shape the Claude Code adapter uses, with `key` the path of names down to the text. The hook runner checks them for secret
 * placeholders the same way for every agent.
 *
 * `keys` lists the argument names to read. The walk goes through nested objects and lists (an `edits` or `ReplacementChunks`
 * list holds one change per entry), down to MAX_NEST_DEPTH. It fails closed: `bad` is set on the result when a named text is not
 * a string, when the nesting (of objects, or of objects and lists together) is deeper than its limit, or when an entry of a change list is not an object, because then some
 * text may have gone unread. Adapters turn `bad` into an unreadable call, which is refused.
 */
const CHANGE_LISTS = new Set(['edits', 'ReplacementChunks', 'replacementChunks', 'replacement_chunks', 'changes', 'chunks']);

function writeTexts(args, keys) {
  const texts = [];
  if (!args || typeof args !== 'object' || Array.isArray(args)) return texts;
  const want = new Set(keys);
  const seen = new Set();
  const walk = (v, path, depth) => {
    if (depth > MAX_NEST_DEPTH || path.length > MAX_PATH_STEPS) { texts.bad = true; return; }
    if (!v || typeof v !== 'object' || seen.has(v)) return;
    seen.add(v);
    if (Array.isArray(v)) {
      const last = path[path.length - 1];
      v.forEach((x, i) => {
        if (CHANGE_LISTS.has(last) && (!x || typeof x !== 'object' || Array.isArray(x))) { texts.bad = true; return; }
        walk(x, path.concat(i), depth); // a list is not a level, as in the path scan
      });
      return;
    }
    for (const [k, x] of Object.entries(v)) {
      if (want.has(k)) {
        if (typeof x === 'string') texts.push({ key: path.concat(k), value: x });
        else if (x !== undefined && x !== null) texts.bad = true;
      } else if (x && typeof x === 'object') walk(x, path.concat(k), depth + 1);
    }
  };
  walk(args, [], 0);
  return texts;
}

module.exports = { writeTexts };
