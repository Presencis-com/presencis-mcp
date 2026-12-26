import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { LIVE_APIS, PACKAGE_VERSION, TOOLS, RESOURCES, PROMPTS } from '../src/index.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const BIN = path.join(ROOT, 'bin', 'presencis-mcp.mjs');
const FIXTURES = path.join(HERE, 'fixtures');

function runBin(args, stdinText = null) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [BIN, ...args], {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, PRESENCIS_API_KEY: '' },
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => { stdout += chunk.toString('utf8'); });
    child.stderr.on('data', (chunk) => { stderr += chunk.toString('utf8'); });
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, stdout, stderr }));
    if (stdinText !== null) child.stdin.write(stdinText);
    child.stdin.end();
  });
}

test('package.json, server.json, and glama.json metadata parity', () => {
  const pkg = JSON.parse(readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const srv = JSON.parse(readFileSync(path.join(ROOT, 'server.json'), 'utf8'));
  const glama = JSON.parse(readFileSync(path.join(ROOT, 'glama.json'), 'utf8'));

  assert.equal(pkg.name, '@presencis/mcp');
  assert.equal(pkg.version, PACKAGE_VERSION);
  assert.equal(pkg.mcpName, 'dev.presencis/verification');
  assert.equal(pkg.repository.url, 'git+https://github.com/Presencis-com/presencis-mcp.git');

  assert.equal(srv.name, pkg.mcpName);
  assert.equal(srv.title, 'Presencis Global API Platform');
  assert.equal(srv.version, pkg.version);
  assert.ok(srv.description.length > 0 && srv.description.length <= 100);
  assert.equal(srv.repository.url, 'https://github.com/Presencis-com/presencis-mcp');
  assert.equal(srv.repository.source, 'github');
  assert.equal(srv.packages[0].identifier, '@presencis/mcp');
  assert.equal(srv.packages[0].transport.type, 'stdio');

  assert.ok(Array.isArray(glama.maintainers) && glama.maintainers.length >= 1);
});

test('CLI list-apis exits 0 and matches LIVE_APIS catalog', async () => {
  const res = await runBin(['list-apis']);
  assert.equal(res.code, 0, res.stderr);
  const parsed = JSON.parse(res.stdout);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.apis.length, LIVE_APIS.length);
});

test('MCP stdio server responds to initialize, tools/list, resources/list, and prompts/list', async () => {
  const requests = [
    { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'smoke-test', version: '1.0.0' } } },
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} },
    { jsonrpc: '2.0', id: 3, method: 'resources/list', params: {} },
    { jsonrpc: '2.0', id: 4, method: 'prompts/list', params: {} },
  ].map((msg) => JSON.stringify(msg)).join('\n') + '\n';

  const res = await runBin([], requests);
  assert.equal(res.code, 0, res.stderr);
  const replies = res.stdout.trim().split('\n').map((line) => JSON.parse(line));
  const byId = new Map(replies.map((r) => [r.id, r]));

  assert.equal(byId.get(1).result.serverInfo.version, PACKAGE_VERSION);
  assert.equal(byId.get(2).result.tools.length, TOOLS.length);
  assert.equal(byId.get(3).result.resources.length, RESOURCES.length);
  assert.equal(byId.get(4).result.prompts.length, PROMPTS.length);
});

test('offline TFPAK001 WASM Ed25519 + ML-DSA-65 verification passes valid pack and rejects tampered pack', async () => {
  const packPath = path.join(FIXTURES, 'sample.tfpak');
  const pinsPath = path.join(FIXTURES, 'publisher-pins.json');

  const okRes = await runBin(['verify-tfpak-offline', packPath, pinsPath]);
  assert.equal(okRes.code, 0, okRes.stderr);
  const okBody = JSON.parse(okRes.stdout);
  assert.equal(okBody.ok, true);
  assert.equal(okBody.code, 'verified');
  assert.equal(okBody.pinnedWasmSha256.length, 64);

  const tmp = mkdtempSync(path.join(tmpdir(), 'presencis-mcp-smoke-'));
  try {
    const raw = Buffer.from(readFileSync(packPath));
    raw[raw.length - 1] ^= 0x01;
    const badPath = path.join(tmp, 'tampered.tfpak');
    writeFileSync(badPath, raw);
    const badRes = await runBin(['verify-tfpak-offline', badPath, pinsPath]);
    assert.equal(badRes.code, 1);
    const badBody = JSON.parse(badRes.stdout);
    assert.equal(badBody.ok, false);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
