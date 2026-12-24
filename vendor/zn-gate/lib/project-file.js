'use strict';
/* The rule for an agent config file that a repository controls (project scope).
 *
 * A repository can ship anything at the path an agent reads its project settings from: a link to a file elsewhere on
 * the machine, a hard link, or a folder that is a link. zn must not read, back up or write such a file, or it would
 * change a file outside the project (and copy it into the project as a backup that can be committed). So a project
 * config is only used when every part of its path, from the project folder down, is a real folder or, last, a regular
 * file with one link, and its real location is inside the real project folder. Parts that do not exist yet are fine:
 * zn creates them as real folders. The project folder itself may be reached through a link. */
const fs = require('fs');
const path = require('path');
const { outsideRel } = require('./path-outside');

function realOrNull(p) {
  try {
    return fs.realpathSync(p);
  } catch {
    return null;
  }
}

function isInside(child, parent) {
  const rel = path.relative(parent, child);
  return rel === '' || !outsideRel(rel);
}

/**
 * Why the project config file cannot be used, or null when it can.
 * Returns { kind, message }; kind is one of: outside, link, hardlink, notfile, notdir, missing, unchecked.
 * opts.mustExist: a missing file is refused too (kind missing).
 */
function projectFileProblem(file, root, opts = {}) {
  const base = path.resolve(root);
  const target = path.resolve(file);
  const rel = path.relative(base, target);
  if (rel === '' || outsideRel(rel)) return { kind: 'outside', message: target + ' is not inside the project folder ' + base };
  const realRoot = realOrNull(base);
  if (!realRoot) return { kind: 'unchecked', message: 'the project folder ' + base + ' cannot be resolved' };
  const parts = rel.split(path.sep);
  let cur = base;
  let deepest = base;
  for (let i = 0; i < parts.length; i++) {
    cur = path.join(cur, parts[i]);
    const last = i === parts.length - 1;
    let st;
    try {
      st = fs.lstatSync(cur);
    } catch (err) {
      if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) {
        if (opts.mustExist) return { kind: 'missing', message: target + ' does not exist' };
        break;
      }
      return { kind: 'unchecked', message: cur + ' cannot be checked (' + ((err && err.code) || 'error') + ')' };
    }
    if (st.isSymbolicLink()) {
      return { kind: 'link', message: (last ? target + ' is a symbolic link' : 'the folder ' + cur + ' is a symbolic link') };
    }
    if (!last) {
      if (!st.isDirectory()) return { kind: 'notdir', message: cur + ' is not a folder' };
      deepest = cur;
      continue;
    }
    if (!st.isFile()) return { kind: 'notfile', message: target + ' is not a regular file' };
    if (st.nlink !== 1) return { kind: 'hardlink', message: target + ' has more than one hard link' };
    deepest = path.dirname(cur);
  }
  // No part is a link, so this holds already; checked on the real paths as well, in case a folder was swapped meanwhile.
  const realDeepest = realOrNull(deepest);
  if (!realDeepest || !isInside(realDeepest, realRoot)) {
    return { kind: 'outside', message: target + ' is outside the project folder ' + base + ' once links are resolved' };
  }
  return null;
}

/**
 * Throws (code ZN_USAGE) when a project config file cannot be used safely; nothing has been read or written then.
 * file: the config path; root: the project folder; what: the command, for the next step.
 */
function assertProjectFile(file, root, what) {
  const problem = projectFileProblem(file, root);
  if (!problem) return;
  const err = new Error(problem.message + ', so zn did not change anything. A project\'s agent settings come from the ' +
    'repository, so zn only edits them as a plain file inside the project: not a link, not a file with other hard links, ' +
    'and not in a linked folder. Replace it with a regular file in the project' + (what ? ', then run `' + what + '` again.' : '.'));
  err.code = 'ZN_USAGE';
  err.projectFile = problem.kind;
  throw err;
}

module.exports = { projectFileProblem, assertProjectFile, realOrNull, isInside };
