async function solveWork(token, difficulty, progress, signal) {
  const encoder = new TextEncoder(), start = performance.now(), batch = 128;
  let last = start, attempts = 0, nonce;
  while (nonce === undefined) {
    if (signal?.aborted) throw signal.reason;
    const hashes = await Promise.all(Array.from({length:batch}, (_,i) =>
      crypto.subtle.digest("SHA-256", encoder.encode(token + ":" + (attempts+i)))));
    const found = hashes.findIndex(hash => (new DataView(hash).getUint32(0) >>> (32-difficulty)) === 0);
    if (found >= 0) nonce = attempts + found;
    attempts += batch;
    const now = performance.now();
    if (now-last > 80 || found >= 0) {
      last = now;
      progress(attempts, now - start);
    }
  }
  return nonce;
}
