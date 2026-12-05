/**
 * The background's way to the key worker (design §6, "Key storage"): through the offscreen
 * document on Chrome and Edge, and through a worker the background page starts itself on
 * Firefox. The background adds the managed policy to every request; replies never hold a key.
 */

import type { WebExtensionApi } from "../env/webextension.d.ts";
import { KEYCORE_TARGET, type KeyResponse } from "../keys/handler.js";
import { KeyWorkerHost } from "../keys/host.js";

const OFFSCREEN = "offscreen/keys.html";

export class KeyCoreClient {
  private firefoxHost: KeyWorkerHost | null = null;
  private creating: Promise<void> | null = null;

  constructor(
    private readonly api: WebExtensionApi,
    private readonly isFirefox: boolean,
    private readonly requirePassphrase: () => boolean,
  ) {}

  async call(request: Record<string, unknown>): Promise<KeyResponse> {
    const req: Record<string, unknown> = { ...request, policy: { requirePassphrase: this.requirePassphrase() } };
    if (this.isFirefox) {
      this.firefoxHost ??= new KeyWorkerHost(this.api.runtime.getURL("keys/worker.js"));
      return this.firefoxHost.call(req);
    }
    if (req["op"] === "lock") {
      // Closing the document ends the worker and everything in its memory.
      if (await this.hasDocument()) await this.api.offscreen?.closeDocument();
      return { ok: true };
    }
    await this.ensureDocument();
    const r = (await this.api.runtime.sendMessage({ target: KEYCORE_TARGET, request: req })) as KeyResponse | undefined;
    return r ?? { ok: false, error: "failed" };
  }

  private async hasDocument(): Promise<boolean> {
    const contexts = await this.api.runtime.getContexts?.({
      contextTypes: ["OFFSCREEN_DOCUMENT"],
      documentUrls: [this.api.runtime.getURL(OFFSCREEN)],
    });
    return (contexts?.length ?? 0) > 0;
  }

  private async ensureDocument(): Promise<void> {
    if (await this.hasDocument()) return;
    this.creating ??= (async () => {
      try {
        await this.api.offscreen?.createDocument({
          url: OFFSCREEN,
          reasons: ["WORKERS"],
          justification: "Runs the key store and its wasm crypto in a dedicated worker.",
        });
      } finally {
        this.creating = null;
      }
    })();
    await this.creating;
  }
}
