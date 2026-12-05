import assert from "node:assert/strict";
import test from "node:test";
import { KyVerifyController } from "../../src/background/controller.js";
import { PRODUCT_NAME } from "../../src/config/brand.js";
import { originToMatchPattern } from "../../src/config/origins.js";
import type { DnrRule, RegisteredContentScript, WebExtensionApi } from "../../src/env/webextension.d.ts";
import { renderSettings } from "../../src/ui/settings.js";
import { makeTestTrustFixture } from "../fixtures/test-keys.js";

class FakeClassList {
  private readonly classes = new Set<string>();

  add(...tokens: string[]): void {
    for (const token of tokens) this.classes.add(token);
  }

  remove(...tokens: string[]): void {
    for (const token of tokens) this.classes.delete(token);
  }

  contains(token: string): boolean {
    return this.classes.has(token);
  }
}

class FakeElement {
  readonly tagName: string;
  readonly classList = new FakeClassList();
  readonly children: FakeElement[] = [];
  className = "";
  type = "";
  value = "";
  onchange: (() => void) | null = null;
  private _textContent = "";
  private readonly listeners = new Map<string, Array<() => void>>();

  constructor(tagName: string) {
    this.tagName = tagName.toLowerCase();
  }

  get textContent(): string {
    return this._textContent;
  }

  set textContent(next: string) {
    this._textContent = next;
    if (next === "") {
      this.children.length = 0;
    }
  }

  append(...nodes: FakeElement[]): void {
    for (const node of nodes) {
      this.children.push(node);
    }
  }

  appendChild(node: FakeElement): FakeElement {
    this.children.push(node);
    return node;
  }

  addEventListener(event: string, listener: () => void): void {
    const list = this.listeners.get(event) ?? [];
    list.push(listener);
    this.listeners.set(event, list);
  }

  click(): void {
    for (const listener of this.listeners.get("click") ?? []) {
      listener();
    }
  }

  findButtons(): FakeElement[] {
    const out: FakeElement[] = [];
    const visit = (el: FakeElement): void => {
      if (el.tagName === "button") {
        out.push(el);
      }
      for (const child of el.children) {
        visit(child);
      }
    };
    visit(this);
    return out;
  }
}

function createSettingsDom(): {
  readonly doc: {
    getElementById(id: string): FakeElement | null;
    createElement(tag: string): FakeElement;
  };
  readonly elements: ReadonlyMap<string, FakeElement>;
} {
  const ids = [
    "version-label",
    "chrome-limit-card",
    "chrome-limit-text",
    "origins-tbody",
    "origin-form-status",
    "zentri-managed-off",
    "zentri-pref-controls",
    "zentri-pref-select",
    "zentri-pref-status",
    "managed-meta",
    "floors-meta",
  ];
  const elements = new Map<string, FakeElement>();
  for (const id of ids) {
    elements.set(id, new FakeElement(id === "origins-tbody" ? "tbody" : "div"));
  }
  return {
    elements,
    doc: {
      getElementById(id: string): FakeElement | null {
        return elements.get(id) ?? null;
      },
      createElement(tag: string): FakeElement {
        return new FakeElement(tag);
      },
    },
  };
}

function createFakeApiForSettings(options: {
  readonly initialLocalData: Record<string, unknown>;
  readonly managedData: Record<string, unknown>;
  readonly grantedOrigins: readonly string[];
  readonly throwContainsFor: ReadonlySet<string>;
}) {
  const localData: Record<string, unknown> = { ...options.initialLocalData };
  const grantedPatterns = new Set<string>([
    "https://drive.krotri.app/*",
    "https://mail.krotri.app/*",
    "https://messages.krotri.app/*",
    "https://notes.krotri.app/*",
    ...options.grantedOrigins.map((o) => originToMatchPattern(o) ?? o),
  ]);
  const dnrRules: DnrRule[] = [];
  let registeredScripts: RegisteredContentScript[] = [];

  const api: WebExtensionApi = {
    runtime: {
      id: "ext-test-id",
      getManifest: () => ({ version: "0.1.0", name: PRODUCT_NAME }),
      getURL: (p: string) => `chrome-extension://ext-test-id/${p}`,
      sendMessage: async () => null,
      connect: () => {
        throw new Error("not used in settings unit test");
      },
      onInstalled: { addListener: () => {} },
      onStartup: { addListener: () => {} },
      onMessage: { addListener: () => {} },
      onConnect: { addListener: () => {} },
    },
    storage: {
      local: {
        get: async (keys) => {
          if (typeof keys === "string") {
            return keys in localData ? { [keys]: localData[keys] } : {};
          }
          if (Array.isArray(keys)) {
            const out: Record<string, unknown> = {};
            for (const k of keys) {
              if (k in localData) out[k] = localData[k];
            }
            return out;
          }
          return { ...localData };
        },
        set: async (items) => {
          Object.assign(localData, items);
        },
        remove: async (keys) => {
          for (const k of Array.isArray(keys) ? keys : [keys]) {
            delete localData[k];
          }
        },
      },
      managed: {
        get: async () => ({ ...options.managedData }),
        set: async () => {},
        remove: async () => {},
      },
      onChanged: { addListener: () => {} },
    },
    action: {
      setBadgeText: async () => {},
      setBadgeBackgroundColor: async () => {},
      setTitle: async () => {},
      setIcon: async () => {},
    },
    tabs: {
      query: async () => [],
      create: async () => ({ id: 99 }),
      sendMessage: async () => undefined,
      onRemoved: { addListener: () => {} },
    },
    browsingData: {
      remove: async () => {},
    },
    permissions: {
      contains: async (perms) => {
        const origins = perms.origins ?? [];
        for (const pattern of origins) {
          if (options.throwContainsFor.has(pattern)) {
            throw new Error(`transient permissions.contains error for ${pattern}`);
          }
        }
        return origins.every((pattern) => grantedPatterns.has(pattern));
      },
      request: async () => false,
      remove: async (perms) => {
        for (const pattern of perms.origins ?? []) {
          grantedPatterns.delete(pattern);
        }
        return true;
      },
      onAdded: { addListener: () => {} },
      onRemoved: { addListener: () => {} },
    },
    scripting: {
      getRegisteredContentScripts: async () => [...registeredScripts],
      registerContentScripts: async (scripts) => {
        registeredScripts = [...registeredScripts, ...scripts];
      },
      unregisterContentScripts: async (filter) => {
        const ids = filter?.ids;
        if (ids === undefined) {
          registeredScripts = [];
          return;
        }
        const idSet = new Set(ids);
        registeredScripts = registeredScripts.filter((s) => !idSet.has(s.id));
      },
    },
    declarativeNetRequest: {
      getDynamicRules: async () => [...dnrRules],
      updateDynamicRules: async ({ removeRuleIds, addRules }) => {
        if (removeRuleIds) {
          const removeSet = new Set(removeRuleIds);
          for (let i = dnrRules.length - 1; i >= 0; i -= 1) {
            const rule = dnrRules[i];
            if (rule !== undefined && removeSet.has(rule.id)) {
              dnrRules.splice(i, 1);
            }
          }
        }
        if (addRules) {
          dnrRules.push(...addRules);
        }
      },
    },
  };

  return { api, localData };
}

function getRowByOrigin(tbody: FakeElement, origin: string): FakeElement | undefined {
  return tbody.children.find((row) => row.children[0]?.textContent === origin);
}

test("settings renders and runs Remove for saved user enrollment when permissions.contains throws while keeping managed rules unchanged", async () => {
  const fx = await makeTestTrustFixture();
  const erroredUserOrigin = "https://drive.saved-err.example";
  const grantedUserOrigin = "https://notes.saved-ok.example";
  const deniedManagedOrigin = "https://mail.managed-denied.example";
  const erroredManagedOrigin = "https://drive.managed-err.example";
  const grantedManagedOrigin = "https://messages.managed-ok.example";

  const fake = createFakeApiForSettings({
    initialLocalData: {
      "kyverify.userOrigins": [
        {
          origin: erroredUserOrigin,
          app: "kydrive-web",
          channel: "stable",
          source: "user",
        },
        {
          origin: grantedUserOrigin,
          app: "kynotes-web",
          channel: "stable",
          source: "user",
        },
      ],
    },
    managedData: {
      origins: [
        { origin: deniedManagedOrigin, app: "kypost-web", channel: "stable" },
        { origin: erroredManagedOrigin, app: "kydrive-web", channel: "stable" },
        { origin: grantedManagedOrigin, app: "kymessages-web", channel: "stable" },
      ],
    },
    grantedOrigins: [erroredUserOrigin, grantedUserOrigin, grantedManagedOrigin],
    throwContainsFor: new Set([`${erroredUserOrigin}/*`, `${erroredManagedOrigin}/*`]),
  });

  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async () => new Response("", { status: 404 }),
  });
  await controller.init();

  const settingsSender = {
    id: "ext-test-id",
    url: "chrome-extension://ext-test-id/ui/settings.html",
  };

  let waitForRefreshResolve: (() => void) | null = null;
  let sawRemoveCall = false;
  const uiApi: WebExtensionApi = {
    ...fake.api,
    runtime: {
      ...fake.api.runtime,
      sendMessage: async (message: unknown) => {
        const res = await controller.handleMessage(message, settingsSender);
        if (
          typeof message === "object" &&
          message !== null &&
          (message as { readonly type?: unknown }).type === "kyverify:ui:remove-origin"
        ) {
          sawRemoveCall = true;
        }
        if (
          sawRemoveCall &&
          typeof message === "object" &&
          message !== null &&
          (message as { readonly type?: unknown }).type === "kyverify:ui:get-settings-state"
        ) {
          // Let renderSettings finish draining its microtasks and updating tbody.
          setImmediate(() => waitForRefreshResolve?.());
        }
        return res;
      },
    },
  };

  const dom = createSettingsDom();
  const prevDocument = Object.getOwnPropertyDescriptor(globalThis, "document");
  Object.defineProperty(globalThis, "document", {
    value: dom.doc,
    configurable: true,
    writable: true,
  });

  try {
    await renderSettings(uiApi);
    const tbody = dom.elements.get("origins-tbody");
    assert.ok(tbody);

    // 1. Saved user enrollment with throwing permissions.contains: preserved as Not granted,
    //    MUST show both Grant permission and Remove.
    const erroredUserRow = getRowByOrigin(tbody, erroredUserOrigin);
    assert.ok(erroredUserRow, "saved user enrollment must remain rendered when permissions.contains throws");
    assert.equal(erroredUserRow.children[4]?.textContent, "Not granted");
    const erroredUserButtons = erroredUserRow.children[5]?.findButtons() ?? [];
    assert.deepEqual(
      erroredUserButtons.map((b) => b.textContent),
      ["Grant permission", "Remove"],
      "user enrollment with hostPermissionGranted=false must render both Grant permission and Remove",
    );

    // 2. Granted user enrollment: shows only Remove.
    const grantedUserRow = getRowByOrigin(tbody, grantedUserOrigin);
    assert.ok(grantedUserRow);
    assert.equal(grantedUserRow.children[4]?.textContent, "Granted");
    assert.deepEqual(
      (grantedUserRow.children[5]?.findButtons() ?? []).map((b) => b.textContent),
      ["Remove"],
    );

    // 3. Managed enrollment with denied permission: Grant permission only, never Remove.
    const deniedManagedRow = getRowByOrigin(tbody, deniedManagedOrigin);
    assert.ok(deniedManagedRow);
    assert.equal(deniedManagedRow.children[4]?.textContent, "Not granted");
    assert.deepEqual(
      (deniedManagedRow.children[5]?.findButtons() ?? []).map((b) => b.textContent),
      ["Grant permission"],
    );

    // 4. Managed enrollment with throwing permissions.contains: Grant permission only, never Remove.
    const erroredManagedRow = getRowByOrigin(tbody, erroredManagedOrigin);
    assert.ok(erroredManagedRow);
    assert.equal(erroredManagedRow.children[4]?.textContent, "Not granted");
    assert.deepEqual(
      (erroredManagedRow.children[5]?.findButtons() ?? []).map((b) => b.textContent),
      ["Grant permission"],
    );

    // 5. Granted managed enrollment: no action buttons.
    const grantedManagedRow = getRowByOrigin(tbody, grantedManagedOrigin);
    assert.ok(grantedManagedRow);
    assert.equal(grantedManagedRow.children[4]?.textContent, "Granted");
    assert.deepEqual(grantedManagedRow.children[5]?.findButtons() ?? [], []);

    // 6. Built-in enrollment: never shows Remove.
    const builtinRow = getRowByOrigin(tbody, "https://drive.krotri.app");
    assert.ok(builtinRow);
    assert.equal(
      (builtinRow.children[5]?.findButtons() ?? []).some((b) => b.textContent === "Remove"),
      false,
    );

    // 7. Click Remove on the errored user enrollment while permissions.contains is still throwing:
    //    enrollment must be deleted from storage/controller and removed from the re-rendered table.
    const removeBtn = erroredUserButtons.find((b) => b.textContent === "Remove");
    assert.ok(removeBtn, "Remove button must exist for errored user enrollment");
    const refreshDone = new Promise<void>((resolve) => {
      waitForRefreshResolve = resolve;
    });
    removeBtn.click();
    await refreshDone;

    assert.equal(
      getRowByOrigin(tbody, erroredUserOrigin),
      undefined,
      "removed user enrollment must disappear after clicking Remove",
    );
    assert.ok(
      getRowByOrigin(tbody, grantedUserOrigin),
      "other user enrollments must remain intact",
    );
    assert.ok(
      getRowByOrigin(tbody, deniedManagedOrigin),
      "managed enrollments must remain intact",
    );
    assert.ok(
      getRowByOrigin(tbody, erroredManagedOrigin),
      "errored managed enrollments must remain intact",
    );

    const savedOrigins = fake.localData["kyverify.userOrigins"] as ReadonlyArray<{
      readonly origin: string;
    }>;
    assert.deepEqual(
      savedOrigins.map((o) => o.origin),
      [grantedUserOrigin],
      "errored user enrollment must be deleted from persisted userOrigins",
    );

    // 8. Controller still refuses removing managed origins directly.
    const removeManagedRes = (await controller.handleMessage(
      { type: "kyverify:ui:remove-origin", origin: erroredManagedOrigin },
      settingsSender,
    )) as { readonly ok: boolean; readonly error?: string };
    assert.equal(removeManagedRes.ok, false);
    assert.equal(removeManagedRes.error, "origin-controlled-by-builtin-or-policy");
  } finally {
    if (prevDocument !== undefined) {
      Object.defineProperty(globalThis, "document", prevDocument);
    } else {
      delete (globalThis as { document?: unknown }).document;
    }
  }
});
