import { getExtensionApi } from "../background/api.js";
import type { WebExtensionApi } from "../env/webextension.d.ts";
import {
  KY_APP_LABELS,
  normalizeHttpsOrigin,
  originToMatchPattern,
  type EnrolledOrigin,
  type KyAppId,
  type ReleaseChannel,
} from "../config/origins.js";
import {
  CHROME_EDGE_FIRST_RUN_LIMIT_COPY,
  SETTINGS_ZENTRI_MANAGED_OFF_COPY,
  type SupportedBrowserKind,
} from "../core/copy.js";
import type { ManagedConfig } from "../core/managed-config.js";
import type { ZentriReportPreference } from "../core/report.js";

interface EnrolledOriginWithPermission extends EnrolledOrigin {
  readonly hostPermissionGranted: boolean;
}

interface SettingsStateResponse {
  readonly ok: boolean;
  readonly browser: { readonly name: SupportedBrowserKind; readonly majorVersion: string };
  readonly version: string;
  readonly enrolledOrigins: readonly EnrolledOriginWithPermission[];
  readonly managedConfig: ManagedConfig;
  readonly zentriPreference: ZentriReportPreference;
  readonly floors: Readonly<Record<string, number>>;
}

function addKv(dl: HTMLElement, key: string, value: string, mono = false): void {
  const dt = document.createElement("dt");
  dt.textContent = key;
  const dd = document.createElement("dd");
  dd.textContent = value;
  if (mono) dd.className = "mono";
  dl.append(dt, dd);
}

export async function renderSettings(api: WebExtensionApi = getExtensionApi()): Promise<void> {
  const resp = (await api.runtime.sendMessage({
    type: "kyverify:ui:get-settings-state",
  })) as SettingsStateResponse | null;
  if (resp?.ok !== true) {
    return;
  }

  const versionEl = document.getElementById("version-label");
  if (versionEl) {
    versionEl.textContent = `v${resp.version} (${resp.browser.name})`;
  }

  if (resp.browser.name !== "firefox") {
    const limitCard = document.getElementById("chrome-limit-card");
    const limitText = document.getElementById("chrome-limit-text");
    if (limitCard && limitText) {
      limitText.textContent = CHROME_EDGE_FIRST_RUN_LIMIT_COPY;
      limitCard.classList.remove("hidden");
    }
  }

  const tbody = document.getElementById("origins-tbody");
  if (tbody) {
    tbody.textContent = "";
    for (const item of resp.enrolledOrigins) {
      const tr = document.createElement("tr");
      const tdOrigin = document.createElement("td");
      tdOrigin.className = "mono";
      tdOrigin.textContent = item.origin;
      const tdApp = document.createElement("td");
      tdApp.textContent = KY_APP_LABELS[item.app];
      const tdChannel = document.createElement("td");
      tdChannel.textContent = item.channel;
      const tdSource = document.createElement("td");
      tdSource.textContent = item.source;
      const tdPerm = document.createElement("td");
      tdPerm.textContent = item.hostPermissionGranted ? "Granted" : "Not granted";
      const tdAction = document.createElement("td");
      const actionButtons: HTMLButtonElement[] = [];
      if (!item.hostPermissionGranted) {
        const grantBtn = document.createElement("button");
        grantBtn.type = "button";
        grantBtn.className = "primary";
        grantBtn.textContent = "Grant permission";
        grantBtn.addEventListener("click", () => {
          const matchPattern = originToMatchPattern(item.origin);
          const statusEl = document.getElementById("origin-form-status");
          if (matchPattern === null || api.permissions === undefined) {
            if (statusEl) {
              statusEl.textContent = "Can't verify: browser host permission API is unavailable.";
              statusEl.classList.remove("hidden");
            }
            return;
          }
          // Call permissions.request directly in the click handler (user gesture).
          void api.permissions
            .request({ origins: [matchPattern] })
            .then(async (granted) => {
              if (!granted) {
                if (statusEl) {
                  statusEl.textContent = `Can't verify: host permission was not granted for ${item.origin}.`;
                  statusEl.classList.remove("hidden");
                }
                return;
              }
              await api.runtime.sendMessage({
                type: "kyverify:ui:recheck-origin-permission",
                origin: item.origin,
              });
              if (statusEl) {
                statusEl.textContent = `Host permission granted for ${item.origin}. Reload open tabs to verify.`;
                statusEl.classList.remove("hidden");
              }
              await renderSettings(api);
            })
            .catch(() => {
              if (statusEl) {
                statusEl.textContent = "Can't verify: host permission request failed.";
                statusEl.classList.remove("hidden");
              }
            });
        });
        actionButtons.push(grantBtn);
      }
      if (item.source === "user") {
        const rmBtn = document.createElement("button");
        rmBtn.type = "button";
        rmBtn.textContent = "Remove";
        rmBtn.addEventListener("click", () => {
          void (async () => {
            const statusEl = document.getElementById("origin-form-status");
            try {
              const res = (await api.runtime.sendMessage({
                type: "kyverify:ui:remove-origin",
                origin: item.origin,
              })) as { readonly ok?: boolean; readonly error?: string } | null;
              if (res?.ok !== true && statusEl) {
                statusEl.textContent = `Could not remove ${item.origin}: ${res?.error ?? "unknown error"}`;
                statusEl.classList.remove("hidden");
              }
              await renderSettings(api);
            } catch {
              if (statusEl) {
                statusEl.textContent = `Could not remove ${item.origin}.`;
                statusEl.classList.remove("hidden");
              }
            }
          })();
        });
        actionButtons.push(rmBtn);
      }
      if (actionButtons.length > 0) {
        const actions = document.createElement("div");
        actions.className = "row";
        actions.append(...actionButtons);
        tdAction.appendChild(actions);
      }
      tr.append(tdOrigin, tdApp, tdChannel, tdSource, tdPerm, tdAction);
      tbody.appendChild(tr);
    }
  }

  const managedOffEl = document.getElementById("zentri-managed-off");
  const prefControls = document.getElementById("zentri-pref-controls");
  const prefSelect = document.getElementById("zentri-pref-select") as HTMLSelectElement | null;
  const prefStatus = document.getElementById("zentri-pref-status");

  if (resp.managedConfig.zentri_reports === "off") {
    if (managedOffEl) {
      managedOffEl.textContent = SETTINGS_ZENTRI_MANAGED_OFF_COPY;
      managedOffEl.classList.remove("hidden");
    }
    prefControls?.classList.add("hidden");
  } else if (prefSelect) {
    prefSelect.value = resp.zentriPreference;
    prefSelect.onchange = () => {
      void (async () => {
        const res = (await api.runtime.sendMessage({
          type: "kyverify:ui:set-zentri-preference",
          preference: prefSelect.value,
        })) as { readonly ok?: boolean } | null;
        if (prefStatus) {
          prefStatus.textContent = res?.ok === true ? "Saved." : "Could not save setting.";
          prefStatus.classList.remove("hidden");
        }
      })();
    };
  }

  const managedMeta = document.getElementById("managed-meta");
  if (managedMeta) {
    managedMeta.textContent = "";
    addKv(managedMeta, "require_verified", String(resp.managedConfig.require_verified), true);
    addKv(
      managedMeta,
      "require_unlock_passphrase",
      String(resp.managedConfig.require_unlock_passphrase),
      true,
    );
    addKv(
      managedMeta,
      "steward_fingerprint",
      resp.managedConfig.steward_fingerprint ?? "not set",
      true,
    );
    addKv(managedMeta, "report_endpoint", resp.managedConfig.report_endpoint ?? "not set", true);
    addKv(managedMeta, "zentri_reports", resp.managedConfig.zentri_reports ?? "user choice", true);
  }

  const floorsMeta = document.getElementById("floors-meta");
  if (floorsMeta) {
    floorsMeta.textContent = "";
    const entries = Object.entries(resp.floors).sort(([a], [b]) => a.localeCompare(b));
    if (entries.length === 0) {
      addKv(floorsMeta, "Floors", "No release floors recorded yet.");
    } else {
      for (const [k, v] of entries) {
        addKv(floorsMeta, k, String(v), true);
      }
    }
  }
}

function wireOriginForm(api: WebExtensionApi): void {
  const form = document.getElementById("add-origin-form");
  const originInput = document.getElementById("origin-input") as HTMLInputElement | null;
  const appSelect = document.getElementById("app-select") as HTMLSelectElement | null;
  const channelSelect = document.getElementById("channel-select") as HTMLSelectElement | null;
  const statusEl = document.getElementById("origin-form-status");

  form?.addEventListener("submit", (event) => {
    event.preventDefault();
    if (!originInput || !appSelect || !channelSelect || !statusEl) {
      return;
    }
    const normalized = normalizeHttpsOrigin(originInput.value.trim());
    if (normalized === null) {
      statusEl.textContent = "Enter an exact HTTPS origin (for example https://drive.example.com).";
      statusEl.classList.remove("hidden");
      return;
    }
    const matchPattern = originToMatchPattern(normalized);
    if (matchPattern === null) {
      statusEl.textContent = "Invalid HTTPS origin.";
      statusEl.classList.remove("hidden");
      return;
    }
    if (api.permissions === undefined) {
      statusEl.textContent = "Can't verify: browser host permission API is unavailable.";
      statusEl.classList.remove("hidden");
      return;
    }
    const selectedApp = appSelect.value as KyAppId;
    const selectedChannel = channelSelect.value as ReleaseChannel;
    // Call permissions.request directly from the submit gesture for this exact origin only.
    void api.permissions
      .request({ origins: [matchPattern] })
      .then(async (granted) => {
        if (!granted) {
          statusEl.textContent = `Can't verify: host permission was not granted for ${normalized}.`;
          statusEl.classList.remove("hidden");
          return;
        }
        const res = (await api.runtime.sendMessage({
          type: "kyverify:ui:enrol-origin",
          origin: normalized,
          app: selectedApp,
          channel: selectedChannel,
        })) as { readonly ok?: boolean; readonly error?: string } | null;

        if (res?.ok === true) {
          originInput.value = "";
          statusEl.textContent = `Enrolled ${normalized}.`;
          statusEl.classList.remove("hidden");
          await renderSettings(api);
        } else {
          statusEl.textContent = `Failed to enrol: ${res?.error ?? "unknown error"}`;
          statusEl.classList.remove("hidden");
        }
      })
      .catch(() => {
        statusEl.textContent = "Can't verify: host permission request failed.";
        statusEl.classList.remove("hidden");
      });
  });
}

interface KeysStatus {
  readonly ok: boolean;
  readonly passphraseSet?: boolean;
  readonly unlocked?: boolean;
  readonly required?: boolean;
  readonly error?: string;
}

const KEYS_ERRORS: Readonly<Record<string, string>> = {
  "bad-passphrase": "That passphrase is wrong.",
  invalid: "Use a passphrase of 12 to 1024 characters.",
  "passphrase-required": "Your organisation requires an unlock passphrase.",
};

/** The unlock passphrase card (design §6). Passphrases go to the key worker and nowhere else. */
export async function renderKeys(api: WebExtensionApi = getExtensionApi()): Promise<void> {
  const s = (await api.runtime.sendMessage({ type: "kyverify:ui:keys-status" })) as KeysStatus | null;
  const status = document.getElementById("keys-status");
  if (!status) return;
  if (s?.ok !== true) {
    status.textContent = "The key store is unavailable.";
    return;
  }
  const set = s.passphraseSet === true;
  status.textContent = set
    ? s.unlocked === true
      ? "A passphrase is set. Keys are unlocked for this session."
      : "A passphrase is set. Keys are locked."
    : s.required === true
      ? "Your organisation requires an unlock passphrase. Set one before linking this browser."
      : "No passphrase is set.";
  document.getElementById("unlock-form")?.classList.toggle("hidden", !set);
  document.getElementById("pass-current")?.classList.toggle("hidden", !set);
  document.getElementById("pass-remove")?.classList.toggle("hidden", !set || s.required === true);
  const submit = document.getElementById("pass-submit");
  if (submit) submit.textContent = set ? "Change passphrase" : "Set passphrase";
}

function wireKeys(api: WebExtensionApi): void {
  const field = (id: string): HTMLInputElement | null => document.getElementById(id) as HTMLInputElement | null;
  const say = (text: string): void => {
    const el = document.getElementById("keys-form-status");
    if (el) {
      el.textContent = text;
      el.classList.remove("hidden");
    }
  };
  const send = async (message: Record<string, unknown>, done: string): Promise<void> => {
    say("Working...");
    const r = (await api.runtime.sendMessage(message)) as KeysStatus | null;
    for (const id of ["unlock-input", "pass-current", "pass-new", "pass-confirm"]) {
      const f = field(id);
      if (f) f.value = "";
    }
    say(r?.ok === true ? done : (KEYS_ERRORS[r?.error ?? ""] ?? "That didn't work."));
    await renderKeys(api);
  };
  document.getElementById("unlock-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    void send({ type: "kyverify:ui:keys-unlock", passphrase: field("unlock-input")?.value ?? "" }, "Unlocked.");
  });
  document.getElementById("lock-button")?.addEventListener("click", () => {
    void send({ type: "kyverify:ui:keys-lock" }, "Locked.");
  });
  document.getElementById("passphrase-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    const next = field("pass-new")?.value ?? "";
    if (next !== field("pass-confirm")?.value) {
      say("The two new passphrases differ.");
      return;
    }
    const current = field("pass-current");
    void send(
      {
        type: "kyverify:ui:keys-set-passphrase",
        passphrase: next,
        ...(current && !current.classList.contains("hidden") ? { current: current.value } : {}),
      },
      "Passphrase saved.",
    );
  });
  document.getElementById("pass-remove")?.addEventListener("click", () => {
    void send({ type: "kyverify:ui:keys-remove-passphrase", current: field("pass-current")?.value ?? "" }, "Passphrase removed.");
  });
}

export function initSettingsPage(api: WebExtensionApi = getExtensionApi()): void {
  wireOriginForm(api);
  wireKeys(api);
  void renderKeys(api);
  document.getElementById("refresh-manifests")?.addEventListener("click", () => {
    void (async () => {
      const status = document.getElementById("refresh-status");
      if (status) status.textContent = "Refreshing...";
      const res = (await api.runtime.sendMessage({
        type: "kyverify:ui:refresh-manifests",
      })) as { readonly ok?: boolean; readonly changed?: boolean } | null;
      if (status) {
        status.textContent =
          res?.ok === true
            ? res.changed
              ? "Updated accepted releases."
              : "Manifests are up to date."
            : "Refresh failed.";
      }
      await renderSettings(api);
    })();
  });
  void renderSettings(api);
}

if (typeof document !== "undefined") {
  initSettingsPage();
}
