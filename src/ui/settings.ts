import { getExtensionApi } from "../background/api.js";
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

interface SettingsStateResponse {
  readonly ok: boolean;
  readonly browser: { readonly name: SupportedBrowserKind; readonly majorVersion: string };
  readonly version: string;
  readonly enrolledOrigins: readonly EnrolledOrigin[];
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

async function renderSettings(): Promise<void> {
  const api = getExtensionApi();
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
      const tdAction = document.createElement("td");
      if (item.source === "user") {
        const rmBtn = document.createElement("button");
        rmBtn.type = "button";
        rmBtn.textContent = "Remove";
        rmBtn.addEventListener("click", () => {
          void (async () => {
            await api.runtime.sendMessage({
              type: "kyverify:ui:remove-origin",
              origin: item.origin,
            });
            await renderSettings();
          })();
        });
        tdAction.appendChild(rmBtn);
      }
      tr.append(tdOrigin, tdApp, tdChannel, tdSource, tdAction);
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

function wireOriginForm(): void {
  const api = getExtensionApi();
  const form = document.getElementById("add-origin-form");
  const originInput = document.getElementById("origin-input") as HTMLInputElement | null;
  const appSelect = document.getElementById("app-select") as HTMLSelectElement | null;
  const channelSelect = document.getElementById("channel-select") as HTMLSelectElement | null;
  const statusEl = document.getElementById("origin-form-status");

  form?.addEventListener("submit", (event) => {
    event.preventDefault();
    void (async () => {
      if (!originInput || !appSelect || !channelSelect || !statusEl) {
        return;
      }
      const normalized = normalizeHttpsOrigin(originInput.value.trim());
      if (normalized === null) {
        statusEl.textContent = "Enter an exact HTTPS origin (for example https://drive.example.com).";
        statusEl.classList.remove("hidden");
        return;
      }
      if (api.permissions !== undefined) {
        const matchPattern = originToMatchPattern(normalized);
        if (matchPattern === null) {
          statusEl.textContent = "Invalid HTTPS origin.";
          statusEl.classList.remove("hidden");
          return;
        }
        const granted = await api.permissions.request({ origins: [matchPattern] });
        if (!granted) {
          statusEl.textContent = "Host permission was not granted.";
          statusEl.classList.remove("hidden");
          return;
        }
      }
      const res = (await api.runtime.sendMessage({
        type: "kyverify:ui:enrol-origin",
        origin: normalized,
        app: appSelect.value as KyAppId,
        channel: channelSelect.value as ReleaseChannel,
      })) as { readonly ok?: boolean; readonly error?: string } | null;

      if (res?.ok === true) {
        originInput.value = "";
        statusEl.textContent = `Enrolled ${normalized}.`;
        statusEl.classList.remove("hidden");
        await renderSettings();
      } else {
        statusEl.textContent = `Failed to enrol: ${res?.error ?? "unknown error"}`;
        statusEl.classList.remove("hidden");
      }
    })();
  });
}

wireOriginForm();
document.getElementById("refresh-manifests")?.addEventListener("click", () => {
  void (async () => {
    const api = getExtensionApi();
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
    await renderSettings();
  })();
});
void renderSettings();
