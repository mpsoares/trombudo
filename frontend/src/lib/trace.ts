function randomHex(byteCount: number): string {
  const bytes = new Uint8Array(byteCount)
  if (typeof globalThis.crypto?.getRandomValues === 'function') {
    globalThis.crypto.getRandomValues(bytes)
  } else {
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = Math.floor(Math.random() * 256)
    }
  }
  // W3C trace-id and parent-id must not be all zeros.
  if (bytes.every((b) => b === 0)) {
    bytes[bytes.length - 1] = 1
  }
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
}

/** Generates a W3C Trace Context `traceparent` header (`00-<traceId>-<spanId>-01`). */
export function createTraceParent(): string {
  return `00-${randomHex(16)}-${randomHex(8)}-01`
}
