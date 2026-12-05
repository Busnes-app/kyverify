/**
 * KyVerify's KyDrive link page (design §6): opened from the pop-up for a verified KyDrive tab
 * (`link.html?tab=<id>`). It only sends steps; the background builds every request and the
 * key worker holds every key. The recovery key is shown here once and nowhere else.
 */

import { getExtensionApi } from "../background/api.js";
import { PRODUCT_NAME, productTitle } from "../config/brand.js";

type Reply = { readonly ok: boolean; readonly error?: string; readonly [k: string]: unknown };

const api = getExtensionApi();
const tabId = Number(new URLSearchParams(location.search).get("tab"));
const KYDRIVE = productTitle("kydrive");

const ERRORS: Record<string, string> = {
  "not-verified": `That tab isn't showing a verified ${KYDRIVE} page any more. Open ${KYDRIVE}, then open this page again from the toolbar.`,
  "signed-out": `Sign in to ${KYDRIVE} in that tab, then try again.`,
  "passphrase-required": "Your organisation requires an unlock passphrase. Set one in Settings first.",
  "key-mismatch": `${KYDRIVE} holds a different vault key for this account. Nothing was saved.`,
  "no-link": "Start the link again.",
  relay: `Couldn't reach ${KYDRIVE} through that tab. Reload it and try again.`,
};

const $ = (id: string): HTMLElement => {
  const el = document.getElementById(id);
  if (el === null) throw new Error(id);
  return el;
};
const show = (id: string, on: boolean): void => void $(id).classList.toggle("hidden", !on);
const cards = ["unlock-card", "start-card", "confirm-card", "recovery-card", "page-card"];
const only = (id: string | null): void => cards.forEach((c) => show(c, c === id));

function say(text: string): void {
  $("message").textContent = text;
  show("message", text !== "");
}

function explain(r: Reply): string {
  if (r.error === "step-up") {
    return r["method"] === "password"
      ? `${KYDRIVE} needs you to confirm it's you. In that tab, open Devices and confirm with your password, then try again within 5 minutes.`
      : `${KYDRIVE} needs you to confirm it's you. In that tab, sign in again, then try again within 5 minutes.`;
  }
  if (r.error === "kydrive" && typeof r["message"] === "string") return r["message"];
  if (r.error === "server" && typeof r["status"] === "number") return `${KYDRIVE} refused the request (${r["status"]}).`;
  return ERRORS[r.error ?? ""] ?? "Something went wrong. Try again.";
}

let retry: (() => Promise<void>) | null = null;

/** Sends one step; a locked key store shows the unlock prompt and runs the step again after. */
async function step(name: string, extra: Record<string, unknown> = {}, again?: () => Promise<void>): Promise<Reply | null> {
  const r = ((await api.runtime.sendMessage({ type: "kyverify:ui:kydrive", tabId, step: name, ...extra })) as Reply | null) ?? {
    ok: false,
    error: "failed",
  };
  if (r.ok) return r;
  if (r.error === "locked" && again !== undefined) {
    retry = again;
    only("unlock-card");
    say("");
    return null;
  }
  say(explain(r));
  return null;
}

async function refresh(): Promise<void> {
  const r = await step("status", {}, refresh);
  if (r === null) return;
  $("origin").textContent = String(r["origin"]);
  const list = $("accounts");
  list.replaceChildren();
  const accounts = Array.isArray(r["accounts"]) ? (r["accounts"] as { account: string }[]) : [];
  for (const a of accounts) {
    const li = document.createElement("li");
    li.textContent = `Linked: ${a.account} `;
    const b = document.createElement("button");
    b.type = "button";
    b.textContent = `Remove from this browser`;
    b.addEventListener("click", () => void forget(a.account));
    li.append(b);
    list.append(li);
  }
  only("start-card");
}

async function forget(account: string): Promise<void> {
  if ((await step("forget", { account })) === null) return;
  await refresh();
  say(`Removed. Also remove this browser's device from ${KYDRIVE}'s Devices page.`);
}

let account = "";

async function start(): Promise<void> {
  say("Linking…");
  const r = await step("start", {}, start);
  if (r === null) return;
  say("");
  account = String(r["account"]);
  $("confirm-name").textContent = String(r["name"]);
  $("confirm-id").textContent = account;
  $("confirm-origin").textContent = String(r["origin"]);
  const existing = r["existing"] === true;
  show("confirm-new", !existing);
  show("create", !existing);
  show("restore-form", existing);
  only("confirm-card");
}

async function create(): Promise<void> {
  say("Making your vault key…");
  const r = await step("create", {}, create);
  if (r === null) return;
  say("");
  $("recovery-key").textContent = String(r["recovery"]);
  $("fingerprint").textContent = String(r["fingerprint"]);
  only("recovery-card");
}

async function restore(): Promise<void> {
  const input = $("recovery-input") as HTMLInputElement;
  say("Opening your vault key…");
  const r = await step("restore", { recovery: input.value }, restore);
  if (r === null) return;
  input.value = "";
  await offerPageDevice(`Linked. Key fingerprint ${String(r["fingerprint"])}.`);
}

/** Step 5: offer to remove the page's own device, if the page held a key in this browser. */
async function offerPageDevice(done: string): Promise<void> {
  const r = await step("page-devices", { account });
  const devices = Array.isArray(r?.["devices"]) ? (r["devices"] as { id: string; name: string; created: string }[]) : [];
  if (r === null || r["pageKey"] !== true || devices.length === 0) {
    await refresh();
    say(done);
    return;
  }
  const list = $("page-devices");
  list.replaceChildren();
  for (const d of devices) {
    const li = document.createElement("li");
    li.textContent = `${d.name}, linked ${d.created} `;
    const b = document.createElement("button");
    b.type = "button";
    b.className = "primary";
    b.textContent = "Remove";
    b.addEventListener("click", () => {
      void step("remove-page-device", { account, id: d.id }).then(async (x) => {
        if (x === null) return;
        await refresh();
        say(`${done} The page's device is removed.`);
      });
    });
    li.append(b);
    list.append(li);
  }
  say(done);
  only("page-card");
}

$("start").addEventListener("click", () => void start());
$("create").addEventListener("click", () => void create());
$("cancel").addEventListener("click", () => {
  void step("cancel").then(async () => {
    await refresh();
    say(`Cancelled. Remove the "${PRODUCT_NAME}" device from ${KYDRIVE}'s Devices page.`);
  });
});
$("restore-form").addEventListener("submit", (e) => {
  e.preventDefault();
  void restore();
});
$("recovery-done").addEventListener("click", () => {
  $("recovery-key").textContent = "";
  void offerPageDevice("Linked.");
});
$("page-skip").addEventListener("click", () => void refresh());
$("unlock-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const input = $("unlock-input") as HTMLInputElement;
  void (api.runtime.sendMessage({ type: "kyverify:ui:keys-unlock", passphrase: input.value }) as Promise<Reply | null>).then((r) => {
    input.value = "";
    if (r?.ok !== true) {
      say(r?.error === "bad-passphrase" ? "That passphrase is wrong." : "Couldn't unlock.");
      return;
    }
    say("");
    const again = retry;
    retry = null;
    void (again ?? refresh)();
  });
});

if (!Number.isInteger(tabId) || tabId < 0) {
  say(`Open this page from the toolbar while a verified ${KYDRIVE} page is showing.`);
} else {
  void refresh();
}
