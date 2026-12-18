#!/usr/bin/env node
import { createPlaywrightRuntime } from './lib/runtime.mjs';
import { PlaywrightAdapterSession } from './lib/session.mjs';
import { runNdjsonServer } from './lib/protocol.mjs';

// Protocol purity: never allow accidental console.* calls to pollute NDJSON stdout.
const stderrDiag = (...args) => {
  try {
    process.stderr.write(`[playwright-cdp] ${args.map(String).join(' ')}\n`);
  } catch {
    // ignore broken stderr
  }
};
console.log = stderrDiag;
console.info = stderrDiag;
console.debug = stderrDiag;
console.warn = stderrDiag;
console.error = stderrDiag;

const runtime = createPlaywrightRuntime();
const session = new PlaywrightAdapterSession({ runtime });

const cleanupAndExit = (code) => {
  session
    .dispose()
    .catch(() => {})
    .finally(() => {
      process.exit(code);
    });
};

process.on('SIGINT', () => cleanupAndExit(0));
process.on('SIGTERM', () => cleanupAndExit(0));

await runNdjsonServer({
  input: process.stdin,
  output: process.stdout,
  session,
});
