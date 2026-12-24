'use strict';

// How deep the hooks read the arguments of a tool they do not know. The path scan (agents/copilot.js) and the text scan
// (hooks/runner.js) share this limit, so a path is never found where the text next to it is skipped silently.
const MAX_NEST_DEPTH = 6;

// Most objects one path scan visits; past it the call is refused, never passed.
const MAX_NEST_NODES = 500;

// How deep a tool output is checked (post-tool hook): a JSON result nested deeper than this has what is below that level
// replaced by a fixed notice, never passed on. A real result nests a handful of levels; the stack of a hook cannot take
// thousands. The pre-tool event limit (lib/safe-text.js) is 64 levels and refuses the call; an output is not refused.
const MAX_OUTPUT_NEST_DEPTH = 256;

module.exports = { MAX_NEST_DEPTH, MAX_NEST_NODES, MAX_OUTPUT_NEST_DEPTH };
