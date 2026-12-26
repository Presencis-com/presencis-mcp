#!/usr/bin/env node
import { runCli } from '../src/cli.mjs';

const isPipeClosedError = (err) => err?.code === 'EPIPE' || err?.code === 'ERR_STREAM_DESTROYED';
let settledExitCode = null;

// Preserve the exact verification exit code (0/1/2) if stdout or stderr closes early
// (e.g. piping failed verification output into `head`) — never turn failure into exit 0.
process.stdout.on('error', (err) => {
  if (isPipeClosedError(err)) {
    if (settledExitCode !== null) {
      process.exit(settledExitCode);
    }
    return;
  }
  throw err;
});

process.stderr.on('error', (err) => {
  if (isPipeClosedError(err)) return;
  throw err;
});

const exitCode = await runCli(process.argv.slice(2));
settledExitCode = exitCode;
if (exitCode !== 0) {
  process.exitCode = exitCode;
}
