import { Buffer } from 'node:buffer';
import { randomUUID } from 'node:crypto';
import {
  closeSync, constants, fchmodSync, fstatSync, fsyncSync, ftruncateSync, linkSync, lstatSync, openSync,
  readSync, realpathSync, statSync, unlinkSync, writeFileSync, writeSync,
} from 'node:fs';
import path from 'node:path';

const noFollow = constants.O_NOFOLLOW ?? 0;
const nonBlocking = constants.O_NONBLOCK ?? 0;
const statOptions = { bigint: true };
const identitiesWithoutInputs = new Set();
export const fileIdentity = stat => String(stat.dev) + ':' + String(stat.ino);

const refuse = code => Object.assign(new Error(code), { code });

export function isInside(root, target) {
  const relative = path.relative(root, target);
  return relative === '' || (relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative));
}

export function openContained(root, file) {
  const fd = openSync(file, constants.O_RDONLY | noFollow | nonBlocking);
  try {
    const opened = fstatSync(fd, statOptions);
    const real = realpathSync(file);
    const named = statSync(real, statOptions);
    if (!opened.isFile() || !isInside(root, real) || named.dev !== opened.dev || named.ino !== opened.ino) {
      throw refuse('outside_root');
    }
    return { fd, size: Number(opened.size) };
  } catch (err) {
    closeSync(fd);
    throw err;
  }
}

export function readExactly(fd, length) {
  const bytes = Buffer.alloc(length);
  let filled = 0;
  while (filled < length) {
    const count = readSync(fd, bytes, filled, length - filled, filled);
    if (count === 0) throw refuse('file_truncated');
    filled += count;
  }
  return bytes;
}

function check(holds, code = 'invalid_output') {
  if (!holds) throw refuse(code);
}

export function checkedDirectory(name, code) {
  try {
    // Inspect the written components, including components later canceled by "..".
    const base = path.isAbsolute(name) ? path.parse(name).root : path.resolve('.');
    const parts = path.isAbsolute(name) ? name.slice(base.length) : name;
    let directory = base;
    for (const part of parts.split(path.sep)) {
      if (!part || part === '.') continue;
      directory = path.join(directory, part);
      check(lstatSync(directory, statOptions).isDirectory(), code);
    }
    const info = lstatSync(directory, statOptions);
    check(info.isDirectory() && realpathSync(directory) === directory, code);
    return { path: directory, identity: fileIdentity(info) };
  } catch {
    throw refuse(code);
  }
}

function maybeTarget(target) {
  try {
    return lstatSync(target, statOptions);
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
}

function unlinkOwned(target, fd) {
  const info = maybeTarget(target);
  if (info && fileIdentity(info) === fileIdentity(fstatSync(fd, statOptions))) unlinkSync(target);
}

function currentPath(output, root, inputs) {
  const { parent, parentFd, original, originalFd, target, anchored } = output;
  check(checkedDirectory(parent.path, 'invalid_output').identity === parent.identity &&
    fileIdentity(fstatSync(parentFd, statOptions)) === parent.identity &&
    checkedDirectory(root.path, 'invalid_output').identity === root.identity);
  const current = maybeTarget(anchored);
  if (original === null) {
    check(current === null);
  } else {
    const opened = fstatSync(originalFd, statOptions);
    check(current?.isFile() && current.nlink === 1n && fileIdentity(current) === original &&
      opened.isFile() && opened.nlink === 1n && fileIdentity(opened) === original &&
      !isInside(root.path, target) && !inputs.has(original));
  }
}

export function preflightOutputs(options, root) {
  const outputs = new Map(), paths = new Set(), identities = new Set(), handles = [];
  try {
    for (const name of ['--out', '--cbom-out', '--plan-out']) {
      if (!Object.hasOwn(options, name)) continue;
      const written = options[name], basename = path.basename(written);
      check(basename && basename !== '.' && basename !== '..' && !written.endsWith(path.sep));
      const parent = checkedDirectory(path.dirname(written), 'invalid_output');
      const target = path.join(parent.path, basename), alias = target.normalize('NFC').toLowerCase();
      check(!paths.has(alias));
      paths.add(alias);

      const fd = openSync(parent.path, constants.O_RDONLY | (constants.O_DIRECTORY ?? 0) | noFollow);
      handles.push(fd);
      check(fileIdentity(fstatSync(fd, statOptions)) === parent.identity);
      // Resolve writes through the open directory so a replacement path cannot redirect them.
      const anchor = ['/proc/self/fd', '/dev/fd'].map(dir => path.join(dir, String(fd))).find(candidate => {
        try {
          return fileIdentity(lstatSync(candidate + '/.', statOptions)) === parent.identity;
        } catch {
          return false;
        }
      });
      check(anchor);
      const anchored = path.join(anchor, basename), info = maybeTarget(anchored);
      let original = null, originalFd = null;
      if (info !== null) {
        original = fileIdentity(info);
        check(options['--force'] && info.isFile() && info.nlink === 1n &&
          !identities.has(original) && !isInside(root.path, target));
        originalFd = openSync(anchored, constants.O_RDWR | nonBlocking | noFollow);
        handles.push(originalFd);
        identities.add(original);
      }
      const output = { parent, parentFd: fd, anchor, target, anchored, original, originalFd };
      currentPath(output, root, identitiesWithoutInputs);
      outputs.set(name, output);
    }
  } catch {
    for (const fd of handles) closeSync(fd);
    throw refuse('invalid_output');
  }
  return {
    check(inputs) {
      for (const output of outputs.values()) currentPath(output, root, inputs);
    },
    publish(payloads, inputs) {
      this.check(inputs);
      for (const [name, output] of outputs) {
        const bytes = Buffer.from(JSON.stringify(payloads[name], null, 2) + '\n');
        if (output.original !== null) {
          const { originalFd } = output;
          currentPath(output, root, inputs);
          fchmodSync(originalFd, 0o600);
          ftruncateSync(originalFd, 0);
          for (let offset = 0; offset < bytes.length;) {
            const written = writeSync(originalFd, bytes, offset, bytes.length - offset, offset);
            check(written > 0);
            offset += written;
          }
          fsyncSync(originalFd);
          currentPath(output, root, inputs);
          continue;
        }
        const temporary = path.join(output.anchor, '.presencis-' + randomUUID() + '.tmp');
        const fd = openSync(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | noFollow, 0o600);
        let published = false;
        try {
          fchmodSync(fd, 0o600);
          writeFileSync(fd, bytes);
          fsyncSync(fd);
          const created = fileIdentity(fstatSync(fd, statOptions));
          check(fileIdentity(lstatSync(temporary, statOptions)) === created);
          currentPath(output, root, inputs);
          linkSync(temporary, output.anchored);
          published = true;
          check(fileIdentity(lstatSync(output.anchored, statOptions)) === created &&
            checkedDirectory(output.parent.path, 'invalid_output').identity === output.parent.identity);
        } catch (error) {
          if (published) unlinkOwned(output.anchored, fd);
          throw error;
        } finally {
          try {
            unlinkOwned(temporary, fd);
          } finally {
            closeSync(fd);
          }
        }
      }
    },
    close() {
      for (const fd of handles) closeSync(fd);
    },
  };
}
