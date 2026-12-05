/**
 * The key store's IndexedDB: database "kyverify-keys", store "meta" (the device CryptoKey and
 * the wrapped unlock key) and store "keys" (one encrypted record per private key, by id).
 */

import type { KeyDb, StoredKey, UnlockRecord } from "./store.js";

const DB_NAME = "kyverify-keys";

function done<T>(req: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("indexeddb request failed"));
  });
}

function finished(tx: IDBTransaction): Promise<void> {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new Error("indexeddb transaction failed"));
    tx.onabort = () => reject(tx.error ?? new Error("indexeddb transaction aborted"));
  });
}

export async function openKeyDb(factory: IDBFactory = indexedDB): Promise<KeyDb> {
  const req = factory.open(DB_NAME, 1);
  req.onupgradeneeded = () => {
    req.result.createObjectStore("meta");
    req.result.createObjectStore("keys", { keyPath: "id" });
  };
  const db = await done(req);
  const read = async <T>(store: string, key: IDBValidKey): Promise<T | undefined> =>
    (await done(db.transaction(store).objectStore(store).get(key))) as T | undefined;

  return {
    getDeviceKey: () => read<CryptoKey>("meta", "device"),
    async putDeviceKey(key) {
      const tx = db.transaction("meta", "readwrite");
      // add, not put: a second writer can never replace the key that encrypted the records.
      tx.objectStore("meta").add(key, "device");
      await finished(tx);
    },
    getUnlock: () => read<UnlockRecord>("meta", "unlock"),
    getKey: (id) => read<StoredKey>("keys", id),
    async allKeys() {
      return (await done(db.transaction("keys").objectStore("keys").getAll())) as StoredKey[];
    },
    async deleteKey(id) {
      const tx = db.transaction("keys", "readwrite");
      tx.objectStore("keys").delete(id);
      await finished(tx);
    },
    async commit({ unlock, keys }) {
      const tx = db.transaction(["meta", "keys"], "readwrite");
      if (unlock === null) tx.objectStore("meta").delete("unlock");
      else if (unlock !== undefined) tx.objectStore("meta").put(unlock, "unlock");
      for (const k of keys) tx.objectStore("keys").put(k);
      await finished(tx);
    },
  };
}
