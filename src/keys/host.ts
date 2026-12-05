/**
 * Starts the key worker and passes requests to it. Used by the offscreen document (Chrome, Edge)
 * and by the background page (Firefox). `lock` ends the worker, so the session's unlock key and
 * anything else in its memory go with it.
 */

import type { KeyResponse } from "./handler.js";

export class KeyWorkerHost {
  private worker: Worker | null = null;
  private next = 0;
  private readonly pending = new Map<number, (r: KeyResponse) => void>();

  constructor(private readonly url: string) {}

  call(request: unknown): Promise<KeyResponse> {
    if (typeof request === "object" && request !== null && (request as { op?: unknown }).op === "lock") {
      this.terminate();
      return Promise.resolve({ ok: true });
    }
    const w = this.start();
    const n = (this.next += 1);
    return new Promise((resolve) => {
      this.pending.set(n, resolve);
      w.postMessage({ n, request });
    });
  }

  terminate(): void {
    this.worker?.terminate();
    this.worker = null;
    for (const resolve of this.pending.values()) resolve({ ok: false, error: "failed" });
    this.pending.clear();
  }

  private start(): Worker {
    if (this.worker !== null) return this.worker;
    const w = new Worker(this.url, { type: "module" });
    w.onmessage = (e: MessageEvent<{ n: number; response: KeyResponse }>) => {
      const resolve = this.pending.get(e.data.n);
      this.pending.delete(e.data.n);
      resolve?.(e.data.response);
    };
    w.onerror = () => this.terminate();
    this.worker = w;
    return w;
  }
}
