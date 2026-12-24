'use strict';
/* Reads a text file the way fs.readFileSync(file, 'utf8') does, but only when it is a regular file. A named pipe
 * (FIFO), a socket or a device is never opened for reading: opening a pipe with no writer blocks for as long as
 * nobody writes to it. The file is opened without blocking and checked once opened, so a file swapped for a pipe
 * after the first check is not read either. Throws (code ENOTREG) when it is not a regular file, like a read error. */
const fs = require('fs');

function readRegularText(file) {
  const st = fs.statSync(file);
  if (!st.isFile()) { const e = new Error('not a regular file: ' + file); e.code = 'ENOTREG'; throw e; }
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK || 0));
  try {
    if (!fs.fstatSync(fd).isFile()) { const e = new Error('not a regular file: ' + file); e.code = 'ENOTREG'; throw e; }
    return fs.readFileSync(fd, 'utf8');
  } finally {
    try { fs.closeSync(fd); } catch (_) { /* closed */ }
  }
}

module.exports = { readRegularText };
