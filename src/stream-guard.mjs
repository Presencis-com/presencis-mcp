// Stream lifecycle & EPIPE guard shared by CLI and MCP stdio transports.
// Handles synchronous/asynchronous EPIPE, stream.errored detection before nextTick,
// delayed Writable._destroy() errors (with emitClose true or false), autoDestroy:false
// 'finish' closure, pre-errored streams, synchronous write() throws, and pending-write destruction.

export function isPipeClosedError(err) {
  return err?.code === 'EPIPE' || err?.code === 'ERR_STREAM_DESTROYED';
}

export function isStreamTerminal(stream) {
  return Boolean(
    stream?.destroyed ||
    stream?.errored ||
    stream?.writableEnded ||
    stream?.writableFinished ||
    stream?.closed,
  );
}

export function createStreamGuard(stream, { onClosed = null } = {}) {
  const wasErroredAtInit = Boolean(stream?.errored);
  const wasClosedAtInit = Boolean(stream?.closed);
  let closed = isStreamTerminal(stream);
  let sawErrorEvent = false;
  let sawCloseEvent = wasClosedAtInit;
  let pipeErrorFromCallback = false;
  const pendingWrites = new Set();
  const settleCallbacks = new Set();
  const errorWaiters = new Set();
  const closeWaiters = new Set();

  const resolveSet = (set) => {
    for (const fn of [...set]) {
      set.delete(fn);
      fn();
    }
  };

  const settleAllPending = () => {
    for (const fn of [...settleCallbacks]) {
      settleCallbacks.delete(fn);
      fn();
    }
  };

  const markClosed = () => {
    const first = !closed;
    closed = true;
    settleAllPending();
    if (first && onClosed) onClosed();
  };

  const onError = (err) => {
    sawErrorEvent = true;
    resolveSet(errorWaiters);
    if (isPipeClosedError(err)) {
      markClosed();
      return;
    }
    throw err;
  };

  const onClose = () => {
    sawCloseEvent = true;
    resolveSet(errorWaiters);
    resolveSet(closeWaiters);
    markClosed();
  };

  const onFinish = () => {
    markClosed();
  };

  stream?.on?.('error', onError);
  stream?.on?.('close', onClose);
  stream?.on?.('finish', onFinish);

  function write(text) {
    if (closed || isStreamTerminal(stream)) {
      markClosed();
      return;
    }
    let settled = false;
    let resolveWrite;
    const done = new Promise((resolve) => { resolveWrite = resolve; });
    const markDone = () => {
      if (settled) return;
      settled = true;
      pendingWrites.delete(done);
      settleCallbacks.delete(markDone);
      resolveWrite();
    };
    pendingWrites.add(done);
    settleCallbacks.add(markDone);

    try {
      const ok = stream.write(text, (err) => {
        if (err && isPipeClosedError(err)) {
          pipeErrorFromCallback = true;
          markClosed();
        }
        markDone();
      });
      if (isStreamTerminal(stream)) {
        markClosed();
      }
      if (ok === false && stream.constructor?.name === 'PassThrough' && stream.listenerCount?.('data') === 0) {
        markDone();
      }
    } catch (err) {
      markDone();
      if (isPipeClosedError(err)) {
        // Synchronous throw from write() is already caught here; do not set
        // pipeErrorFromCallback so custom emitters that never emit 'error' cannot hang drain.
        markClosed();
        return;
      }
      throw err;
    }
  }

  async function drainAndDetach() {
    if (pendingWrites.size > 0) {
      await Promise.allSettled([...pendingWrites]);
    }
    // Yield one turn so any nextTick autoDestroy / errorOrDestroy starts and updates
    // stream.destroyed / stream.errored before we inspect pending destruction state.
    await new Promise((resolve) => setImmediate(resolve));

    let keepLatePipeGuard = false;
    if (typeof stream?.on === 'function' && !sawCloseEvent && !stream.closed) {
      const emitsClose = stream._writableState?.emitClose !== false;
      const newErrorPending = Boolean(
        (pipeErrorFromCallback || (stream.errored && !wasErroredAtInit)) && !sawErrorEvent,
      );

      if (stream.destroyed && emitsClose) {
        // Default emitClose:true destroying stream: Node guarantees 'close' after _destroy().
        await new Promise((resolve) => { closeWaiters.add(resolve); });
        await new Promise((resolve) => setImmediate(resolve));
      } else if (stream.destroyed && !emitsClose && !sawErrorEvent) {
        // emitClose:false destroying stream (handled BEFORE newErrorPending and regardless of
        // wasErroredAtInit): _destroy() may call cb(null) (zero events -> never hang) or
        // cb(EPIPE) later (one-shot EPIPE guard catches it cleanly without crashing).
        keepLatePipeGuard = true;
      } else if (newErrorPending) {
        // Non-destroying (autoDestroy:false) stream where _write() reported EPIPE:
        // Node queues emitErrorNT unconditionally without calling _destroy().
        await new Promise((resolve) => { errorWaiters.add(resolve); });
        await new Promise((resolve) => setImmediate(resolve));
      }
    }

    if (keepLatePipeGuard && typeof stream?.once === 'function') {
      stream.once('error', (err) => {
        if (isPipeClosedError(err)) return;
        throw err;
      });
    }
    stream?.off?.('error', onError);
    stream?.off?.('close', onClose);
    stream?.off?.('finish', onFinish);
  }

  return Object.freeze({
    get closed() {
      return closed || isStreamTerminal(stream);
    },
    write,
    drainAndDetach,
  });
}
