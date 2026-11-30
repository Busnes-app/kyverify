import { getExtensionApi } from "../background/api.js";
import {
  KY_APP_LABELS,
  originToMatchPattern,
  type EnrolledOrigin,
  type KyAppId,
} from "../config/origins.js";
import type { DocumentVerdictState } from "../core/boundary.js";
import {
  CHROME_EDGE_FIRST_RUN_LIMIT_COPY,
  getPopupVerifiedCopy,
  type SupportedBrowserKind,
} from "../core/copy.js";

interface PopupStateResponse {
  readonly ok: boolean;
  readonly browser: { readonly name: SupportedBrowserKind; readonly majorVersion: string };
  readonly version: string;
  readonly origin: string | null;
  readonly enrolled: EnrolledOrigin | null;
  readonly verdict: DocumentVerdictState | null;
  readonly firstRunDismissed: boolean;
}

function addMetaRow(dl: HTMLElement, label: string, value: string, mono = false): void {
  const dt = document.createElement("dt");
  dt.textContent = label;
  const dd = document.createElement("dd");
  dd.textContent = value;
  if (mono) {
    dd.className = "mono";
  }
  dl.appendChild(dt);
  dl.appendChild(dd);
}

async function initPopup(): Promise<void> {
  const api = getExtensionApi();

  const openSettingsBtn = document.getElementById("open-settings");
  openSettingsBtn?.addEventListener("click", () => {
    void api.tabs.create({ url: api.runtime.getURL("ui/settings.html") });
  });

  const resp = (await api.runtime.sendMessage({
    type: "kyverify:ui:get-popup-state",
  })) as PopupStateResponse | null;

  if (resp?.ok !== true) {
    return;
  }

  const brandIcon = document.getElementById("brand-icon") as HTMLImageElement | null;
  const firstRunBanner = document.getElementById("first-run-banner");
  const firstRunCopy = document.getElementById("first-run-copy");
  const dismissFirstRunBtn = document.getElementById("dismiss-first-run");
  const verdictBanner = document.getElementById("verdict-banner");
  const verdictHeading = document.getElementById("verdict-heading");
  const verdictCopy = document.getElementById("verdict-copy");
  const verdictMeta = document.getElementById("verdict-meta");
  const mismatchActions = document.getElementById("mismatch-actions");
  const openMismatchBtn = document.getElementById("open-mismatch");
  const enrolCard = document.getElementById("enrol-card");
  const enrolPrompt = document.getElementById("enrol-prompt");
  const enrolAppSelect = document.getElementById("enrol-app") as HTMLSelectElement | null;
  const enrolButton = document.getElementById("enrol-button");
  const enrolStatus = document.getElementById("enrol-status");

  if (!resp.firstRunDismissed && resp.browser.name !== "firefox" && firstRunBanner && firstRunCopy) {
    firstRunCopy.textContent = CHROME_EDGE_FIRST_RUN_LIMIT_COPY;
    firstRunBanner.classList.remove("hidden");
    dismissFirstRunBtn?.addEventListener("click", () => {
      void api.runtime.sendMessage({ type: "kyverify:ui:dismiss-first-run" });
      firstRunBanner.classList.add("hidden");
    });
  }

  if (verdictBanner && verdictHeading && verdictCopy && verdictMeta) {
    verdictMeta.textContent = "";
    const verdict = resp.verdict;

    if (resp.enrolled === null) {
      verdictBanner.className = "banner";
      if (brandIcon) brandIcon.src = "../icons/shield-grey-32.png";
      verdictHeading.textContent = "Site not enrolled";
      verdictCopy.textContent =
        "Zentri Verify only checks enrolled Ky web app origins. Other sites receive no signal.";
    } else if (verdict?.kind === "verified") {
      verdictBanner.className = "banner banner-ok";
      if (brandIcon) brandIcon.src = "../icons/shield-green-32.png";
      verdictHeading.textContent =
        resp.browser.name === "firefox" ? "Verified" : "Scripts verified";
      verdictCopy.textContent = getPopupVerifiedCopy({
        browserKind: resp.browser.name,
        app: verdict.app,
        version: verdict.version,
      });
      addMetaRow(verdictMeta, "App", KY_APP_LABELS[verdict.app]);
      addMetaRow(verdictMeta, "Release", `${verdict.version} (${verdict.channel} #${verdict.sequence})`);
      addMetaRow(verdictMeta, "Commit", verdict.commit.slice(0, 12), true);
      addMetaRow(verdictMeta, "Origin", verdict.origin, true);
      verdictMeta.classList.remove("hidden");
    } else if (verdict?.kind === "outdated-release") {
      verdictBanner.className = "banner banner-warn";
      if (brandIcon) brandIcon.src = "../icons/shield-amber-32.png";
      verdictHeading.textContent = "Release retired (unverified)";
      verdictCopy.textContent =
        "This server is serving an older release below the minimum allowed sequence. Key operations are blocked until the install updates.";
      addMetaRow(verdictMeta, "App", KY_APP_LABELS[verdict.app]);
      addMetaRow(verdictMeta, "Sequence", `${verdict.sequence} (min ${verdict.effectiveFloor})`);
      addMetaRow(verdictMeta, "Origin", verdict.origin, true);
      verdictMeta.classList.remove("hidden");
    } else if (verdict?.kind === "mismatch") {
      verdictBanner.className = "banner banner-danger";
      if (brandIcon) brandIcon.src = "../icons/shield-red-32.png";
      verdictHeading.textContent = "Verification failed";
      verdictCopy.textContent =
        "Zentri Verify blocked unverified code on this tab. No keys or plaintext are shared with this page.";
      addMetaRow(verdictMeta, "Kind", verdict.mismatchKind, true);
      addMetaRow(verdictMeta, "Origin", verdict.origin, true);
      verdictMeta.classList.remove("hidden");
      mismatchActions?.classList.remove("hidden");
      openMismatchBtn?.addEventListener("click", () => {
        const url = api.runtime.getURL(`ui/mismatch.html?id=${encodeURIComponent(verdict.recordId)}`);
        void api.tabs.create({ url });
      });
    } else {
      verdictBanner.className = "banner banner-warn";
      if (brandIcon) brandIcon.src = "../icons/shield-amber-32.png";
      verdictHeading.textContent = "Not yet verified";
      verdictCopy.textContent = "Reload this tab to verify it against a signed release manifest.";
      addMetaRow(verdictMeta, "App", KY_APP_LABELS[resp.enrolled.app]);
      addMetaRow(verdictMeta, "Origin", resp.enrolled.origin, true);
      verdictMeta.classList.remove("hidden");
    }
  }

  // Offer explicit user enrolment for non-enrolled HTTPS origins (spec §1).
  if (resp.origin !== null && resp.enrolled === null && enrolCard && enrolPrompt && enrolAppSelect && enrolButton) {
    enrolCard.classList.remove("hidden");
    const updatePrompt = (): void => {
      const app = enrolAppSelect.value as KyAppId;
      enrolPrompt.textContent = `Treat ${resp.origin} as ${KY_APP_LABELS[app]}?`;
    };
    updatePrompt();
    enrolAppSelect.addEventListener("change", updatePrompt);

    enrolButton.addEventListener("click", () => {
      void (async () => {
        const app = enrolAppSelect.value as KyAppId;
        if (api.permissions !== undefined && resp.origin !== null) {
          const matchPattern = originToMatchPattern(resp.origin);
          if (matchPattern === null) {
            if (enrolStatus) {
              enrolStatus.textContent = "Invalid HTTPS origin.";
              enrolStatus.classList.remove("hidden");
            }
            return;
          }
          const granted = await api.permissions.request({ origins: [matchPattern] });
          if (!granted) {
            if (enrolStatus) {
              enrolStatus.textContent = "Host permission was not granted.";
              enrolStatus.classList.remove("hidden");
            }
            return;
          }
        }
        const res = (await api.runtime.sendMessage({
          type: "kyverify:ui:enrol-origin",
          origin: resp.origin,
          app,
          channel: "stable",
        })) as { readonly ok?: boolean; readonly error?: string } | null;
        if (enrolStatus) {
          enrolStatus.textContent =
            res?.ok === true
              ? "Origin enrolled. Reload the tab to verify it."
              : `Could not enrol origin: ${res?.error ?? "unknown error"}`;
          enrolStatus.classList.remove("hidden");
        }
      })();
    });
  }
}

void initPopup();
