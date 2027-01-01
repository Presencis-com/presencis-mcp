import { Buffer } from 'node:buffer';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import { BOUNDS, requireAirlock } from './airlock-contract.mjs';

const { O_RDONLY, O_WRONLY, O_CREAT, O_EXCL, O_NOFOLLOW, O_DIRECTORY, O_NONBLOCK } = fs.constants;
const invalid = 'airlock_file_refused';
const statOptions = { bigint: true };
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const stat = fd => fs.fstatSync(fd, statOptions);
const identity = entry => String(entry.dev) + ':' + String(entry.ino);
const same = (left, right) => identity(left) === identity(right);
const directory = fd => '/proc/self/fd/' + fd;
const relativeTo = (fd, name) => directory(fd) + '/' + name;

function parts(path) {
  requireAirlock(typeof path === 'string' && path.length <= 4096 && !/[\\\0]/.test(path), invalid);
  const components = path.split('/');
  requireAirlock(components.length <= 32 && components.every(part => part && part !== '.' && part !== '..'), invalid);
  return components;
}

function named(path) {
  try { return fs.lstatSync(path, statOptions); } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
}

export async function withAirlockFiles(callback) {
  requireAirlock(process.platform === 'linux' && O_DIRECTORY && O_NOFOLLOW && O_NONBLOCK, invalid);
  const uid = BigInt(process.getuid());
  const opened = [];
  const inputs = new Set();
  const outputs = new Set();
  const staged = [];
  const published = [];
  let committed = false;
  const privateDirectory = entry => entry?.isDirectory() && entry.uid === uid && (entry.mode & 0o777n) === 0o700n;

  function pin(path, parent = null, name = null) {
    const fd = fs.openSync(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    const item = { fd, parent, name };
    opened.push(item);
    item.stat = stat(fd);
    requireAirlock(privateDirectory(item.stat) &&
      same(fs.statSync(directory(fd), statOptions), item.stat), invalid);
    return item;
  }

  function verifyParent(dir) {
    for (let current = dir; current; current = current.parent) {
      const entry = current.parent ? named(relativeTo(current.parent.fd, current.name)) : stat(current.fd);
      requireAirlock(privateDirectory(entry) && same(current.stat, entry), invalid);
    }
  }

  function removeOwned(path, file) {
    const current = named(path);
    if (current && same(current, file)) fs.unlinkSync(path);
  }

  try {
    const root = pin('.');
    function locate(path) {
      const components = parts(path);
      const name = components.pop();
      let dir = root;
      for (const component of components) dir = pin(relativeTo(dir.fd, component), dir, component);
      verifyParent(dir);
      return { dir, path: relativeTo(dir.fd, name), key: identity(dir.stat) + ':' + name };
    }

    function read(filename, max) {
      const target = locate(filename);
      requireAirlock(!outputs.has(target.key), invalid);
      const fd = fs.openSync(target.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
      try {
        const file = stat(fd);
        const entry = named(target.path);
        requireAirlock(file.isFile() && file.nlink === 1n && entry && same(file, entry), invalid);
        requireAirlock(file.size <= BigInt(max), BOUNDS);
        const bytes = Buffer.alloc(Number(file.size));
        let offset = 0;
        while (offset < bytes.length) {
          const n = fs.readSync(fd, bytes, offset, bytes.length - offset, offset);
          requireAirlock(n > 0, invalid);
          offset += n;
        }
        const after = stat(fd);
        requireAirlock(after.nlink === 1n && after.size === file.size && after.mtimeNs === file.mtimeNs &&
          after.ctimeNs === file.ctimeNs && same(after, named(target.path) ?? {}), invalid);
        verifyParent(target.dir);
        inputs.add(target.key);
        try { return decoder.decode(bytes); } catch { requireAirlock(false, 'invalid_airlock_request'); }
        finally { bytes.fill(0); }
      } finally {
        fs.closeSync(fd);
      }
    }

    function reserve(filename) {
      const target = locate(filename);
      requireAirlock(!inputs.has(target.key) && !outputs.has(target.key) && !named(target.path), invalid);
      outputs.add(target.key);
      return target;
    }

    function publish(items) {
      for (const { target, content } of items) {
        verifyParent(target.dir);
        const temp = relativeTo(target.dir.fd, '.airlock-' + randomUUID());
        const fd = fs.openSync(temp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600);
        const stage = { temp, fd, target };
        staged.push(stage);
        stage.file = stat(fd);
        fs.fchmodSync(fd, 0o600);
        const mode = stat(fd);
        requireAirlock(mode.isFile() && same(mode, stage.file) && mode.nlink === 1n && (mode.mode & 0o777n) === 0o600n, invalid);
        fs.writeFileSync(fd, content, { encoding: 'utf8' });
        fs.fsyncSync(fd);
      }
      for (const { target, temp, file } of staged) {
        verifyParent(target.dir);
        const source = named(temp);
        requireAirlock(source && same(source, file) && source.nlink === 1n, invalid);
        fs.linkSync(temp, target.path);
        published.push({ target, file });
        removeOwned(temp, file);
        fs.fsyncSync(target.dir.fd);
      }
      for (const { target, fd } of staged) {
        verifyParent(target.dir);
        const entry = named(target.path);
        requireAirlock(entry && same(entry, stat(fd)), invalid);
      }
      committed = true;
    }

    return await callback({ read, reserve, publish });
  } finally {
    if (!committed) {
      for (const { target, file } of published.reverse()) {
        try { removeOwned(target.path, file); fs.fsyncSync(target.dir.fd); } catch { /* Continue cleanup. */ }
      }
      for (const { temp, file, fd } of staged) {
        try { removeOwned(temp, file ?? fs.statSync(directory(fd), statOptions)); } catch { /* Continue cleanup. */ }
      }
    }
    for (const { fd } of staged) fs.closeSync(fd);
    for (const { fd } of opened.reverse()) fs.closeSync(fd);
  }
}
