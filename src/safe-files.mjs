// Contained, bounded file access shared by the repository audit and the MCP firewall.
// A path is trusted only after the opened file has been shown to be the one at a canonical path inside the root.

import { randomUUID } from 'node:crypto';
import {
  closeSync,
  constants,
  copyFileSync,
  fstatSync,
  fsyncSync,
  linkSync,
  lstatSync,
  openSync,
  readSync,
  readlinkSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeSync,
} from 'node:fs';
import path from 'node:path';

// Both are missing on Windows, where opening a link is caught by the comparison in openContained.
const NO_FOLLOW = constants.O_NOFOLLOW ?? 0;
const NON_BLOCKING = constants.O_NONBLOCK ?? 0;
// As many links as Linux follows on one path.
const MAX_LINK_HOPS = 40;
// Nothing stands at a path that fails with one of these.
const MISSING_CODES = new Set(['ENOENT', 'ENOTDIR', 'ENAMETOOLONG']);
// A file system that has no hard links answers with one of these.
const NO_LINK_CODES = new Set(['EPERM', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS', 'EMLINK', 'EXDEV']);

export class FileRefusal extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

// Whether target is root or lies below it. Both have to be canonical paths.
export function isInside(root, target) {
  const relative = path.relative(root, target);
  return relative === '' || (relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative));
}

// Where a POSIX path leads from directory, with every link on it followed, the last one included. A part that does not exist yet is
// taken as it is written, so a link to a file that is still to be made leads to that file. Null when there are too many links, as
// in a circle, or when a part cannot be examined. directory has to be a canonical path.
function followLinks(directory, text) {
  let place = path.isAbsolute(text) ? path.parse(text).root : directory;
  const rest = text.split('/').reverse();
  let hops = 0;
  while (rest.length > 0) {
    const name = rest.pop();
    if (name === '' || name === '.') continue;
    if (name === '..') {
      place = path.dirname(place);
      continue;
    }
    const next = path.join(place, name);
    let target = null;
    try {
      if (lstatSync(next).isSymbolicLink()) target = readlinkSync(next);
    } catch (err) {
      if (!MISSING_CODES.has(err?.code)) return null;
    }
    if (target === null) {
      place = next;
      continue;
    }
    hops += 1;
    if (hops > MAX_LINK_HOPS) return null;
    if (path.isAbsolute(target)) place = path.parse(target).root;
    rest.push(...target.split('/').reverse());
  }
  return place;
}

// The canonical path of what a path names, read from root, whether or not it exists yet. Null when it is not certain to be inside
// root. root has to be a canonical path.
export function resolveInside(root, text) {
  const written = path.resolve(root, text);
  if (!isInside(root, written)) return null;
  const place = followLinks(root, path.relative(root, written));
  if (place === null || !isInside(root, place)) return null;
  // Behind a link, .. is the directory of the link to one program and the one above its target to another. Both have to agree.
  return /(?:^|\/)\.\.(?:\/|$)/u.test(text) && followLinks(root, text) !== place ? null : place;
}

// The canonical path of an existing directory.
export function resolveRoot(directory) {
  let root;
  try {
    root = realpathSync(directory);
  } catch {
    throw new FileRefusal('invalid_directory', 'The directory does not exist or cannot be read.');
  }
  if (!statSync(root).isDirectory()) throw new FileRefusal('invalid_directory', 'The path is not a directory.');
  return root;
}

// Opens a regular file for reading. The canonical path is resolved after the open and has to lead to the same file, so a link
// put in place between a listing and this call cannot lead out of the root. The caller closes fd.
export function openContained(root, file) {
  const fd = openSync(file, constants.O_RDONLY | NO_FOLLOW | NON_BLOCKING);
  try {
    const opened = fstatSync(fd, { bigint: true });
    const real = realpathSync(file);
    const named = statSync(real, { bigint: true });
    if (!opened.isFile() || !isInside(root, real) || named.dev !== opened.dev || named.ino !== opened.ino) {
      throw new FileRefusal('outside_root', 'The file is not a regular file inside the directory.');
    }
    return { fd, size: Number(opened.size) };
  } catch (err) {
    closeSync(fd);
    throw err;
  }
}

// Exactly length bytes from offset, or a refusal when the file is shorter.
export function readExactly(fd, offset, length) {
  const bytes = Buffer.alloc(length);
  let filled = 0;
  while (filled < length) {
    const count = readSync(fd, bytes, filled, length - filled, offset + filled);
    if (count === 0) throw new FileRefusal('file_truncated', 'The file is shorter than it said.');
    filled += count;
  }
  return bytes;
}

// The whole of a regular file inside root, refused above maxBytes before anything is read.
export function readContained(root, file, maxBytes) {
  const { fd, size } = openContained(root, file);
  try {
    if (size > maxBytes) throw new FileRefusal('file_too_large', `The file exceeds ${maxBytes} bytes.`);
    return readExactly(fd, 0, size);
  } finally {
    closeSync(fd);
  }
}

// Where an output file would go. Its directory is resolved first. What stands there already must be a regular file: a link is
// refused, wherever it leads.
function outputTarget(file) {
  const resolved = path.resolve(file);
  let directory;
  try {
    directory = realpathSync(path.dirname(resolved));
  } catch {
    throw new FileRefusal('invalid_output', 'The directory of the output file does not exist.');
  }
  const target = path.join(directory, path.basename(resolved));
  let existing = null;
  try {
    existing = lstatSync(target);
  } catch (err) {
    if (err?.code !== 'ENOENT') throw new FileRefusal('invalid_output', 'The output file cannot be examined.');
  }
  if (existing !== null && !existing.isFile()) {
    throw new FileRefusal('invalid_output', 'The output path is a symbolic link or not a regular file, so it is not written.');
  }
  return { directory, target, exists: existing !== null };
}

// Refuses an output path up front, before any work is done for it.
export function assertWritableTarget(file, { exclusive = false } = {}) {
  const { exists } = outputTarget(file);
  if (exclusive && exists) throw new FileRefusal('output_exists', 'The output file already exists, so it is not replaced.');
}

function writeAll(fd, bytes) {
  let written = 0;
  while (written < bytes.length) written += writeSync(fd, bytes, written, bytes.length - written);
}

// Publishes a complete file or nothing. exclusive refuses to replace a file, even one that appears while this runs.
export function writeFileAtomic(file, text, { exclusive = false, mode = 0o600 } = {}) {
  const { directory, target, exists } = outputTarget(file);
  const taken = () => new FileRefusal('output_exists', 'The output file already exists, so it is not replaced.');
  if (exclusive && exists) throw taken();
  const temporary = path.join(directory, `.presencis-${randomUUID()}.tmp`);
  const fd = openSync(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | NO_FOLLOW, mode);
  try {
    try {
      writeAll(fd, Buffer.from(text, 'utf8'));
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    // A rename replaces a link that was put there meanwhile. It never writes through one.
    if (!exclusive) renameSync(temporary, target);
    else publishNew(temporary, target, taken);
  } finally {
    rmSync(temporary, { force: true });
  }
  return target;
}

function publishNew(temporary, target, taken) {
  try {
    linkSync(temporary, target);
  } catch (err) {
    if (err?.code === 'EEXIST') throw taken();
    if (!NO_LINK_CODES.has(err?.code)) throw err;
    try {
      copyFileSync(temporary, target, constants.COPYFILE_EXCL);
    } catch (copyErr) {
      throw copyErr?.code === 'EEXIST' ? taken() : copyErr;
    }
  }
}
