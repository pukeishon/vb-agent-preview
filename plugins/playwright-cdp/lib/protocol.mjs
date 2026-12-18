export const MAX_RPC_LINE_BYTES = 4 * 1024 * 1024;

function writeLine(output, obj) {
  const payload = `${JSON.stringify(obj)}\n`;
  if (Buffer.byteLength(payload, 'utf8') >= MAX_RPC_LINE_BYTES) {
    const fallback = `${JSON.stringify({
      id: obj?.id ?? null,
      ok: false,
      error: {
        code: 'adapter_unavailable',
        message: 'response exceeded 4 MiB NDJSON frame cap',
        retryable: false,
      },
    })}\n`;
    output.write(fallback);
    return;
  }
  output.write(payload);
}

/**
 * Strict bounded NDJSON-v1 stdio server:
 * - Never buffers more than MAX_RPC_LINE_BYTES bytes per line.
 * - Strictly alternating 1-request / 1-response serialization.
 * - Exits cleanly after browser.close or input EOF and disposes browser context.
 */
export async function runNdjsonServer({ input, output, session }) {
  let chunks = [];
  let lineBytes = 0;
  let oversized = false;
  let shouldExit = false;

  const processLine = async (rawLine) => {
    const trimmed = rawLine.trim();
    if (!trimmed) return;
    let req;
    try {
      req = JSON.parse(trimmed);
    } catch {
      writeLine(output, {
        id: null,
        ok: false,
        error: {
          code: 'invalid_args',
          message: 'malformed JSON request',
          retryable: false,
          network_events_summary: session.telemetry.drainDelta(),
        },
      });
      return;
    }

    const resp = await session.handleRequest(req);
    writeLine(output, resp);

    if (req?.method === 'browser.close' && resp?.ok === true) {
      shouldExit = true;
    }
  };

  try {
    for await (const chunk of input) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
      let start = 0;
      for (let i = 0; i < buf.length; i++) {
        if (buf[i] === 0x0a) {
          const slice = buf.subarray(start, i);
          if (oversized || lineBytes + slice.length > MAX_RPC_LINE_BYTES) {
            writeLine(output, {
              id: null,
              ok: false,
              error: {
                code: 'invalid_args',
                message: 'request line exceeded 4 MiB protocol cap',
                retryable: false,
                network_events_summary: session.telemetry.drainDelta(),
              },
            });
          } else {
            chunks.push(slice);
            const line = Buffer.concat(chunks).toString('utf8');
            await processLine(line);
          }
          chunks = [];
          lineBytes = 0;
          oversized = false;
          start = i + 1;
          if (shouldExit) break;
        }
      }
      if (shouldExit) break;
      if (start < buf.length) {
        const rem = buf.subarray(start);
        if (oversized || lineBytes + rem.length > MAX_RPC_LINE_BYTES) {
          oversized = true;
          chunks = [];
          lineBytes = MAX_RPC_LINE_BYTES + 1;
        } else {
          chunks.push(rem);
          lineBytes += rem.length;
        }
      }
    }

    // Handle trailing non-newline-terminated fragment on EOF
    if (!shouldExit && (oversized || lineBytes > 0)) {
      if (oversized) {
        writeLine(output, {
          id: null,
          ok: false,
          error: {
            code: 'invalid_args',
            message: 'request line exceeded 4 MiB protocol cap',
            retryable: false,
            network_events_summary: session.telemetry.drainDelta(),
          },
        });
      } else {
        const line = Buffer.concat(chunks).toString('utf8');
        await processLine(line);
      }
    }
  } finally {
    await session.dispose().catch(() => {});
  }
}
