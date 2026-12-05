/**
 * Minimal, strictly typed WebExtension MV3 API declarations for Chrome, Edge,
 * and desktop Firefox. Only APIs justified in docs/permissions.md are declared.
 */

export interface ExtensionMessageSender {
  readonly id?: string;
  readonly url?: string;
  readonly origin?: string;
  readonly frameId?: number;
  readonly documentId?: string;
  readonly tab?: {
    readonly id?: number;
    readonly url?: string;
  };
}

export interface ExtensionPort {
  readonly name: string;
  readonly sender?: ExtensionMessageSender;
  postMessage(message: unknown): void;
  disconnect(): void;
  readonly onMessage: {
    addListener(cb: (message: unknown, port: ExtensionPort) => void): void;
    removeListener(cb: (message: unknown, port: ExtensionPort) => void): void;
  };
  readonly onDisconnect: {
    addListener(cb: (port: ExtensionPort) => void): void;
  };
}

export interface StorageArea {
  get(keys?: string | string[] | Record<string, unknown> | null): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(keys: string | string[]): Promise<void>;
}

export interface StorageChange {
  readonly oldValue?: unknown;
  readonly newValue?: unknown;
}

export interface DnrHeaderOperation {
  readonly header: string;
  readonly operation: "set" | "remove" | "append";
  readonly value?: string;
}

export interface DnrRule {
  readonly id: number;
  readonly priority: number;
  readonly action: {
    readonly type: "modifyHeaders";
    readonly responseHeaders: readonly DnrHeaderOperation[];
  };
  readonly condition: {
    readonly urlFilter?: string;
    readonly requestDomains?: readonly string[];
    readonly resourceTypes: readonly string[];
  };
}

export interface HttpHeader {
  readonly name: string;
  readonly value?: string;
}

export interface WebRequestDetails {
  readonly requestId: string;
  readonly url: string;
  readonly tabId: number;
  readonly frameId: number;
  readonly documentId?: string;
  readonly type: string;
  readonly statusCode?: number;
  readonly responseHeaders?: readonly HttpHeader[];
}

export interface StreamFilter {
  ondata: ((event: { readonly data: ArrayBuffer }) => void) | null;
  onstop: (() => void) | null;
  onerror: (() => void) | null;
  readonly error: string;
  write(data: Uint8Array | ArrayBuffer): void;
  close(): void;
  disconnect(): void;
}

export interface SecurityInfo {
  readonly state: "insecure" | "broken" | "weak" | "secure";
  readonly certificates?: ReadonlyArray<{
    readonly subjectPublicKeyInfoDigest?: {
      readonly sha256?: string;
    };
  }>;
}

export interface RegisteredContentScript {
  readonly id: string;
  readonly matches: readonly string[];
  readonly js: readonly string[];
  readonly runAt: "document_start" | "document_end" | "document_idle";
  readonly allFrames: boolean;
  readonly matchOriginAsFallback?: boolean;
  readonly persistAcrossSessions?: boolean;
}

export interface WebExtensionApi {
  readonly runtime: {
    readonly id: string;
    getManifest(): { readonly version: string; readonly name: string };
    getURL(path: string): string;
    sendMessage(message: unknown): Promise<unknown>;
    /** Chrome and Edge 116+: finds the key offscreen document. */
    getContexts?(filter: {
      readonly contextTypes: readonly string[];
      readonly documentUrls?: readonly string[];
    }): Promise<readonly unknown[]>;
    connect(connectInfo?: { readonly name?: string }): ExtensionPort;
    readonly onInstalled: {
      addListener(cb: (details: { readonly reason: string }) => void): void;
    };
    readonly onStartup: {
      addListener(cb: () => void): void;
    };
    readonly onMessage: {
      addListener(
        cb: (
          message: unknown,
          sender: ExtensionMessageSender,
          sendResponse: (response?: unknown) => void,
        ) => boolean | void,
      ): void;
    };
    readonly onConnect: {
      addListener(cb: (port: ExtensionPort) => void): void;
    };
  };
  /** Chrome and Edge only: the document that owns the key worker (docs/permissions.md). */
  readonly offscreen?: {
    createDocument(params: {
      readonly url: string;
      readonly reasons: readonly string[];
      readonly justification: string;
    }): Promise<void>;
    closeDocument(): Promise<void>;
  };
  readonly storage: {
    readonly local: StorageArea;
    readonly managed?: StorageArea;
    readonly onChanged: {
      addListener(
        cb: (changes: Record<string, StorageChange>, areaName: string) => void,
      ): void;
    };
  };
  readonly action: {
    setBadgeText(details: { readonly text: string; readonly tabId?: number }): Promise<void>;
    setBadgeBackgroundColor(details: {
      readonly color: string;
      readonly tabId?: number;
    }): Promise<void>;
    setTitle(details: { readonly title: string; readonly tabId?: number }): Promise<void>;
    setIcon(details: {
      readonly path: Record<string, string>;
      readonly tabId?: number;
    }): Promise<void>;
  };
  readonly tabs: {
    query(queryInfo: {
      readonly active?: boolean;
      readonly currentWindow?: boolean;
    }): Promise<Array<{ readonly id?: number; readonly url?: string }>>;
    create(createProperties: { readonly url: string }): Promise<{ readonly id?: number }>;
    sendMessage(
      tabId: number,
      message: unknown,
      options?: { readonly frameId?: number; readonly documentId?: string },
    ): Promise<unknown>;
    readonly onRemoved: {
      addListener(cb: (tabId: number) => void): void;
    };
  };
  readonly notifications?: {
    create(
      notificationId: string,
      options: {
        readonly type: "basic";
        readonly iconUrl: string;
        readonly title: string;
        readonly message: string;
      },
    ): Promise<string>;
    readonly onClicked: {
      addListener(cb: (notificationId: string) => void): void;
    };
  };
  readonly browsingData?: {
    remove(
      options: { readonly origins?: readonly string[] },
      dataToRemove: { readonly serviceWorkers?: boolean; readonly cache?: boolean },
    ): Promise<void>;
  };
  readonly permissions?: {
    contains(permissions: { readonly origins?: readonly string[] }): Promise<boolean>;
    request(permissions: { readonly origins?: readonly string[] }): Promise<boolean>;
    remove(permissions: { readonly origins?: readonly string[] }): Promise<boolean>;
    readonly onAdded?: {
      addListener(cb: (permissions: { readonly origins?: readonly string[] }) => void): void;
    };
    readonly onRemoved?: {
      addListener(cb: (permissions: { readonly origins?: readonly string[] }) => void): void;
    };
  };
  readonly scripting?: {
    getRegisteredContentScripts(): Promise<RegisteredContentScript[]>;
    registerContentScripts(scripts: readonly RegisteredContentScript[]): Promise<void>;
    unregisterContentScripts(filter?: { readonly ids?: readonly string[] }): Promise<void>;
  };
  readonly declarativeNetRequest?: {
    getDynamicRules(): Promise<DnrRule[]>;
    updateDynamicRules(options: {
      readonly removeRuleIds?: readonly number[];
      readonly addRules?: readonly DnrRule[];
    }): Promise<void>;
  };
  readonly webRequest?: {
    readonly onBeforeRequest: {
      addListener(
        cb: (
          details: WebRequestDetails,
        ) =>
          | void
          | { readonly cancel?: boolean }
          | Promise<void | { readonly cancel?: boolean }>,
        filter: { readonly urls: readonly string[]; readonly types?: readonly string[] },
        extraInfoSpec?: readonly string[],
      ): void;
    };
    readonly onHeadersReceived: {
      addListener(
        cb: (
          details: WebRequestDetails,
        ) =>
          | void
          | { readonly responseHeaders?: HttpHeader[] }
          | Promise<void | { readonly responseHeaders?: HttpHeader[] }>,
        filter: { readonly urls: readonly string[]; readonly types?: readonly string[] },
        extraInfoSpec?: readonly string[],
      ): void;
    };
    filterResponseData?(requestId: string): StreamFilter;
    getSecurityInfo?(
      requestId: string,
      options?: { readonly certificateChain?: boolean },
    ): Promise<SecurityInfo>;
  };
  readonly webNavigation?: {
    readonly onCommitted: {
      addListener(
        cb: (details: {
          readonly tabId: number;
          readonly frameId: number;
          readonly url: string;
          readonly documentId?: string;
        }) => void,
      ): void;
    };
    readonly onErrorOccurred?: {
      addListener(
        cb: (details: {
          readonly tabId: number;
          readonly frameId: number;
          readonly url?: string;
          readonly documentId?: string;
        }) => void,
      ): void;
    };
  };
}
