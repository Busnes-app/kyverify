/**
 * The key worker: the only place KyVerify's private keys are ever decrypted. The offscreen
 * document (Chrome, Edge) or the background page (Firefox) starts it; nothing else can post to
 * it. Requests run one at a time, so two can never race on the store.
 */

import { WasmEngine } from "./engine.js";
import { handleKeyRequest } from "./handler.js";
import { openKeyDb } from "./idb.js";
import { KyDriveVault, loadKyDriveWasm } from "./kydrive.js";
import { KeyStore } from "./store.js";

const asset = (file: string): URL => new URL(`../wasm/${file}`, self.location.href);
const engine = new WasmEngine(asset);
const vault = new KyDriveVault(loadKyDriveWasm(asset));
const store = openKeyDb().then((db) => new KeyStore(db, (pass, salt, t, m, p) => engine.argon2id(pass, salt, t, m, p)));
let queue: Promise<void> = Promise.resolve();

self.onmessage = (e: MessageEvent<{ n: number; request: unknown }>) => {
  const { n, request } = e.data;
  queue = queue.then(async () => {
    const response = await store.then(
      (s) => handleKeyRequest(s, engine, request, vault),
      () => ({ ok: false, error: "failed" }) as const,
    );
    self.postMessage({ n, response });
  });
};
