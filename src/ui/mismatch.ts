import { getExtensionApi } from "../background/api.js";
import { SUITE_NAME } from "../config/brand.js";
import { KY_APP_LABELS } from "../config/origins.js";
import {
  MISMATCH_ZENTRI_PROMPT_BODY,
  MISMATCH_ZENTRI_PROMPT_HEADING,
  MISMATCH_ZENTRI_RATE_LIMITED_COPY,
  MISMATCH_ZENTRI_SENT_COPY,
} from "../core/copy.js";
import type { ManagedConfig } from "../core/managed-config.js";
import type { LocalMismatchRecord, ZentriReportPayload } from "../core/report.js";

interface MismatchResponse {
  readonly ok: boolean;
  readonly record: LocalMismatchRecord | null;
  readonly enterprisePending?: boolean;
  readonly zentriPending?: boolean;
  readonly managedConfig?: ManagedConfig;
  readonly zentriEligible?: boolean;
  readonly previewPayload?: ZentriReportPayload | null;
}

function addMeta(dl: HTMLElement, label: string, value: string, mono = false): void {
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

function downloadLocalRecord(record: LocalMismatchRecord): void {
  const blob = new Blob([`${JSON.stringify(record, null, 2)}\n`], {
    type: "application/json",
  });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `kyverify-mismatch-${record.id}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function initMismatchPage(): Promise<void> {
  const api = getExtensionApi();
  document.getElementById("open-settings")?.addEventListener("click", () => {
    void api.tabs.create({ url: api.runtime.getURL("ui/settings.html") });
  });

  const params = new URLSearchParams(window.location.search);
  const id = params.get("id");

  const resp = (await api.runtime.sendMessage({
    type: "kyverify:ui:get-mismatch",
    id,
  })) as MismatchResponse | null;

  const emptyState = document.getElementById("empty-state");
  const detailMain = document.getElementById("detail-main");
  if (resp?.ok !== true || resp.record === null) {
    emptyState?.classList.remove("hidden");
    return;
  }

  let currentRecord = resp.record;
  const record = currentRecord;
  detailMain?.classList.remove("hidden");

  const titleEl = document.getElementById("mismatch-title");
  if (titleEl) {
    titleEl.textContent = `Verification failed (${record.kind})`;
  }

  const metaEl = document.getElementById("record-meta");
  if (metaEl) {
    metaEl.textContent = "";
    addMeta(metaEl, "Origin", record.origin, true);
    addMeta(metaEl, "App", KY_APP_LABELS[record.app]);
    addMeta(
      metaEl,
      "Release",
      record.releaseVersion !== null
        ? `${record.releaseVersion} (${record.channel} #${record.sequence ?? "?"})`
        : `${record.channel} (no verified release)`,
    );
    addMeta(metaEl, "Kind", record.kind, true);
    addMeta(metaEl, "Reason", record.detail);
    addMeta(metaEl, "Time (local)", record.createdAt, true);
  }

  const tbody = document.getElementById("resources-tbody");
  if (tbody) {
    tbody.textContent = "";
    for (const r of record.resources) {
      const tr = document.createElement("tr");
      const tdPath = document.createElement("td");
      tdPath.className = "mono";
      tdPath.textContent = r.path;
      const tdExp = document.createElement("td");
      tdExp.className = "mono";
      tdExp.textContent = r.expected ?? "—";
      const tdObs = document.createElement("td");
      tdObs.className = "mono";
      tdObs.textContent = r.observed ?? "—";
      tr.append(tdPath, tdExp, tdObs);
      tbody.appendChild(tr);
    }
  }

  document.getElementById("export-json")?.addEventListener("click", () => {
    downloadLocalRecord(currentRecord);
  });

  const enterpriseEl = document.getElementById("enterprise-status");
  const renderEnterpriseStatus = (rec: LocalMismatchRecord, pending: boolean): void => {
    if (!enterpriseEl || !resp.managedConfig?.report_endpoint) {
      return;
    }
    if (rec.enterpriseSent) {
      enterpriseEl.textContent = "Sent to your organisation's managed report endpoint.";
    } else if (pending) {
      enterpriseEl.textContent = "Sending report to your organisation's managed endpoint...";
    } else {
      enterpriseEl.textContent =
        "Configured to report to your organisation's managed endpoint (delivery failed; kept locally).";
    }
  };
  renderEnterpriseStatus(currentRecord, resp.enterprisePending === true);

  let updateZentriStatusUi:
    | ((status: LocalMismatchRecord["zentriStatus"], pending?: boolean) => void)
    | null = null;
  let pollingActive = false;
  let pollTimerId: number | null = null;
  let pageUnloaded = false;
  window.addEventListener("pagehide", () => {
    pageUnloaded = true;
    if (pollTimerId !== null) {
      window.clearTimeout(pollTimerId);
      pollTimerId = null;
    }
    pollingActive = false;
  });

  const startPolling = (): void => {
    if (pollingActive || pageUnloaded) {
      return;
    }
    pollingActive = true;
    let attempts = 0;
    const poll = (): void => {
      pollTimerId = null;
      if (pageUnloaded) {
        pollingActive = false;
        return;
      }
      attempts += 1;
      void api.runtime
        .sendMessage({
          type: "kyverify:ui:get-mismatch",
          id: currentRecord.id,
        })
        .then((res) => {
          if (pageUnloaded) {
            pollingActive = false;
            return;
          }
          const latest = res as MismatchResponse | null;
          if (latest?.ok !== true || latest.record === null) {
            pollingActive = false;
            return;
          }
          currentRecord = latest.record;
          const stillEnterprisePending = latest.enterprisePending === true;
          const stillZentriPending = latest.zentriPending === true;
          renderEnterpriseStatus(currentRecord, stillEnterprisePending);
          updateZentriStatusUi?.(currentRecord.zentriStatus, stillZentriPending);
          if (stillEnterprisePending || stillZentriPending) {
            const delayMs = Math.min(5000, 500 + attempts * 250);
            pollTimerId = window.setTimeout(poll, delayMs);
          } else {
            pollingActive = false;
          }
        })
        .catch(() => {
          pollingActive = false;
        });
    };
    pollTimerId = window.setTimeout(poll, 500);
  };
  if (resp.enterprisePending === true || resp.zentriPending === true) {
    startPolling();
  }

  // Opt-in Zentri security report prompt (ONLY when eligible and not disabled by managed config).
  const zentriCard = document.getElementById("zentri-report-card");
  const zentriHeading = document.getElementById("zentri-heading");
  const zentriBody = document.getElementById("zentri-body");
  const zentriPayloadEl = document.getElementById("zentri-payload");
  const rememberBox = document.getElementById("remember-choice") as HTMLInputElement | null;
  const sendBtn = document.getElementById("send-zentri") as HTMLButtonElement | null;
  const declineBtn = document.getElementById("decline-zentri") as HTMLButtonElement | null;
  const resultEl = document.getElementById("zentri-result");

  if (
    resp.zentriEligible === true &&
    resp.managedConfig?.zentri_reports !== "off" &&
    resp.previewPayload !== null &&
    resp.previewPayload !== undefined &&
    zentriCard &&
    zentriHeading &&
    zentriBody &&
    zentriPayloadEl
  ) {
    zentriCard.classList.remove("hidden");
    zentriHeading.textContent = MISMATCH_ZENTRI_PROMPT_HEADING;
    zentriBody.textContent = MISMATCH_ZENTRI_PROMPT_BODY;
    zentriPayloadEl.textContent = JSON.stringify(resp.previewPayload, null, 2);

    const showStatus = (
      status: LocalMismatchRecord["zentriStatus"],
      pending = false,
    ): void => {
      if (!resultEl) return;
      if (status === "pending-ask") {
        if (pending) {
          resultEl.classList.remove("hidden");
          resultEl.textContent = `Sending report to ${SUITE_NAME}...`;
          if (sendBtn) sendBtn.disabled = true;
        } else {
          resultEl.classList.add("hidden");
          resultEl.textContent = "";
          if (sendBtn) sendBtn.disabled = false;
          if (declineBtn) declineBtn.disabled = false;
        }
        return;
      }
      resultEl.classList.remove("hidden");
      if (status === "sent") {
        resultEl.textContent = MISMATCH_ZENTRI_SENT_COPY;
      } else if (status === "rate-limited") {
        resultEl.textContent = MISMATCH_ZENTRI_RATE_LIMITED_COPY;
      } else if (status === "declined") {
        resultEl.textContent = "Report kept locally only.";
      } else if (status === "not-offered") {
        resultEl.textContent =
          `Reporting to ${SUITE_NAME} is unavailable for this release. A local copy stays here.`;
      } else if (status === "failed") {
        resultEl.textContent = "Could not send report. A local copy stays here.";
      }
      if (
        status === "sent" ||
        status === "rate-limited" ||
        status === "declined" ||
        status === "not-offered"
      ) {
        if (sendBtn) sendBtn.disabled = true;
        if (declineBtn) declineBtn.disabled = true;
      } else if (status === "failed") {
        if (sendBtn) sendBtn.disabled = false;
        if (declineBtn) declineBtn.disabled = false;
      }
    };
    updateZentriStatusUi = showStatus;

    if (
      record.zentriStatus !== "pending-ask" ||
      resp.zentriPending === true
    ) {
      showStatus(record.zentriStatus, resp.zentriPending === true);
    }

    interface RespondZentriResult {
      readonly ok?: boolean;
      readonly status?: LocalMismatchRecord["zentriStatus"] | "sending";
      readonly error?: string;
      readonly record?: LocalMismatchRecord;
    }

    const handleAction = async (action: "send" | "decline"): Promise<void> => {
      if (sendBtn) sendBtn.disabled = true;
      if (declineBtn) declineBtn.disabled = true;
      let out: RespondZentriResult | null;
      try {
        out = (await api.runtime.sendMessage({
          type: "kyverify:ui:respond-zentri-report",
          id: record.id,
          action,
          remember: rememberBox?.checked === true,
        })) as RespondZentriResult | null;
      } catch {
        showStatus("failed");
        return;
      }
      if (out?.ok !== true) {
        if (out?.error === "already-dispatched") {
          if (resultEl) {
            resultEl.classList.remove("hidden");
            resultEl.textContent =
              out.status === "sent"
                ? MISMATCH_ZENTRI_SENT_COPY
                : `Report was already being sent to ${SUITE_NAME} before decline.`;
          }
          if (out.status !== "sent") {
            startPolling();
          }
          return;
        }
        showStatus("failed");
        return;
      }
      if (out.record !== undefined) {
        currentRecord = out.record;
      }
      if (out.status === "sending") {
        showStatus("pending-ask", true);
        startPolling();
        return;
      }
      if (out.status === undefined) {
        showStatus("failed");
        return;
      }
      showStatus(out.status);
    };

    sendBtn?.addEventListener("click", () => {
      void handleAction("send");
    });
    declineBtn?.addEventListener("click", () => {
      void handleAction("decline");
    });
  }
}

void initMismatchPage();
