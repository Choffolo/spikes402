import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { SAME_PAGE_MS } from "./guard";
import { buildInvoiceForTest, encodeBolt11ForTest } from "./invoice";
import { maxFeeSatsFor } from "./spark-util";
import type { PendingPayment, Reservation } from "./types";

type Listener = (msg: unknown, sender: unknown, send: (r: unknown) => void) => boolean | void;
type Reply = Record<string, unknown>;

let store: Record<string, unknown>;
let listener: Listener;
let walletSend: (msg: Record<string, unknown>) => Promise<Reply>;
let walletLookup: (msg: Record<string, unknown>) => Promise<Reply>;
let sends: Record<string, unknown>[];
let walletOther: (msg: Record<string, unknown>) => Reply;
let hostUnlocked: boolean;
let walletCalls: Record<string, unknown>[];
let badges: Record<number, { text?: string; color?: string; title?: string }>;
let icons: { tabId: number; path: Record<string, string> }[];
let tabUpdated: ((tabId: number, info: { url?: string }, tab?: { url?: string }) => void) | undefined;

const OK = (feeSats?: number): Reply => ({ preimage: "00".repeat(32), detail: "ok", ...(feeSats === undefined ? {} : { feeSats }) });
const PENDING_REPLY: Reply = { error: "Timed out waiting for the Lightning payment preimage.", uncertain: true, requestId: "req-1" };

function installChrome() {
  store = {};
  sends = [];
  walletSend = async () => OK();
  walletLookup = async () => ({ state: "pending" });
  walletOther = () => ({});
  hostUnlocked = true;
  walletCalls = [];
  badges = {};
  icons = [];
  tabUpdated = undefined;
  const noop = async () => undefined;
  const badge = (tabId: number) => (badges[tabId] ??= {});
  (globalThis as unknown as { chrome: unknown }).chrome = {
    runtime: {
      onInstalled: { addListener: () => undefined },
      onStartup: { addListener: () => undefined },
      onMessage: { addListener: (l: Listener) => (listener = l) },
      getURL: () => "chrome-extension://abc/",
      getContexts: async () => [{}], // the wallet host is already running
      lastError: undefined,
      sendMessage: (msg: Record<string, unknown>, cb: (r: unknown) => void) => {
        if (msg.target !== "wallet") return;
        const done = (r: unknown) => queueMicrotask(() => cb(r));
        walletCalls.push(msg);
        if (msg.type === "status") return done({ unlocked: hostUnlocked });
        if (msg.type === "send") {
          sends.push(msg);
          void walletSend(msg).then(done);
          return;
        }
        if (msg.type === "lookupSend") {
          void walletLookup(msg).then(done);
          return;
        }
        done(walletOther(msg));
      },
    },
    offscreen: { createDocument: noop, Reason: { WORKERS: "WORKERS" } },
    tabs: {
      onRemoved: { addListener: () => undefined },
      onUpdated: { addListener: (l: typeof tabUpdated) => (tabUpdated = l) },
    },
    storage: {
      local: {
        get: async (k: string) => ({ [k]: structuredClone(store[k]) }),
        set: async (o: Record<string, unknown>) => {
          Object.assign(store, structuredClone(o));
        },
      },
    },
    action: {
      setBadgeText: async (o: { tabId: number; text: string }) => {
        badge(o.tabId).text = o.text;
      },
      setTitle: async (o: { tabId: number; title: string }) => {
        badge(o.tabId).title = o.title;
      },
      setBadgeBackgroundColor: async (o: { tabId: number; color: string }) => {
        badge(o.tabId).color = o.color;
      },
      setIcon: async (o: { tabId: number; path: Record<string, string> }) => {
        icons.push(o);
      },
      openPopup: noop,
    },
    notifications: { create: noop },
  };
}

const pageSender = (origin: string, tab = 1) => ({ origin, url: origin + "/", tab: { id: tab, url: origin + "/" } });
const ext = { url: "chrome-extension://abc/index.html" };
const call = (msg: unknown, sender: unknown) =>
  new Promise<{ error?: string } & Record<string, unknown>>((res) => listener(msg, sender, res as (r: unknown) => void));
const pay = (origin: string, invoice: string, tab = 1) =>
  call({ type: "webln", method: "sendPayment", origin, invoice }, pageSender(origin, tab));
const answer = (id: string, choice: "once" | "always" | "refuse") => call({ type: "confirmPayment", id, choice }, ext);

type Stored = {
  spend?: { day?: string; globalSats: number; perSite: Record<string, number> };
  history?: { result: string; detail: string; amountSats: number; priceSats?: number; feeSats?: number; origin?: string }[];
  vault?: unknown;
  backupPending?: boolean;
  prompts?: PendingPayment[];
  reservations?: Reservation[];
  settings?: { siteAllowances: Record<string, number>; maxSatsPerSitePerDay: number };
};
const state = () => (store["spikes402"] ?? {}) as Stored;
const tick = (ms = 20) => new Promise((r) => setTimeout(r, ms));

// A whole invoice with its own payment hash, so no two are the same one.
let seed = 0;
const hashOf = (n: number) => new Uint8Array(32).map((_, i) => (i < 4 ? (n >> (8 * i)) & 255 : 7));
const inv = (amount: string, o: { prefix?: string; timestampSec?: number; expirySec?: number; hash?: Uint8Array } = {}) =>
  buildInvoiceForTest({ amount, hash: hashOf(++seed), ...o });
const small = () => inv("50n"); // 5 sats, fee cap 5: costs 10, fits the default caps
const big = () => inv("2500n"); // 250 sats: above the 10 sat cap, asks the user

async function boot() {
  vi.resetModules();
  await import("./background");
  await tick(1);
}

const SITES = ["a.example", "one.example", "two.example", "evil.example", "example.com", "hold.example", "other.example"];
const trustedSites = (dailySats = 100) =>
  Object.fromEntries(SITES.map((d) => [d, { trusted: true, dailySats, since: "2026-11-01T00:00:00.000Z" }]));

beforeEach(async () => {
  installChrome();
  // The sites these tests pay from are trusted already; trust itself is tested at the end.
  store["spikes402"] = { settings: { sites: trustedSites() } };
  await boot();
});

afterEach(() => {
  vi.useRealTimers();
});

describe("a payment that does not finish in time", () => {
  it("stays counted in the budget as unconfirmed, not failed", async () => {
    walletSend = async () => PENDING_REPLY;
    const r = await pay("https://evil.example", small());
    expect(r.error).toMatch(/not been confirmed/);
    const s = state();
    expect(s.spend?.globalSats).toBe(10); // amount + fee cap are still reserved
    expect(s.reservations).toHaveLength(1);
    expect(s.reservations?.[0]).toMatchObject({ state: "uncertain", requestId: "req-1" });
    expect(s.history?.[0].result).toBe("pending");

    walletSend = async () => OK();
    expect((await pay("https://a.example", small())).error).toBeUndefined(); // another site: no cooldown
    expect(state().spend?.globalSats).toBe(20); // the first payment was not forgotten
  });

  it("is released only when the wallet confirms the payment failed", async () => {
    walletSend = async () => PENDING_REPLY;
    await pay("https://evil.example", small());

    await call({ type: "getState" }, ext); // still pending: nothing changes
    await tick();
    expect(state().spend?.globalSats).toBe(10);
    expect(state().reservations).toHaveLength(1);

    walletLookup = async () => ({ state: "failed" });
    await call({ type: "getState" }, ext);
    await vi.waitFor(() => expect(state().reservations).toHaveLength(0));
    expect(state().spend?.globalSats).toBe(0);
    expect(state().history?.at(-1)?.result).toBe("failed");
  });

  it("is booked at the real cost when the wallet confirms it settled", async () => {
    walletSend = async () => PENDING_REPLY;
    await pay("https://evil.example", small());
    walletLookup = async () => ({ state: "settled", feeSats: 1 });
    await call({ type: "getState" }, ext);
    await vi.waitFor(() => expect(state().reservations).toHaveLength(0));
    expect(state().spend?.globalSats).toBe(6); // 5 sats + 1 sat real fee
    expect(state().history?.at(-1)).toMatchObject({ result: "sent", amountSats: 6 });
  });

  it("an unknown SSP outcome keeps the reservation and the transfer id", async () => {
    walletSend = async () => ({
      error: "The payment may have been paid. Do not pay this invoice again.",
      uncertain: true,
      transferId: "swap-1",
    });
    const r = await pay("https://evil.example", small());
    expect(r.error).toMatch(/Do not pay this invoice again/);
    expect(state().spend?.globalSats).toBe(10);
    expect(state().reservations?.[0]).toMatchObject({ state: "uncertain", transferId: "swap-1" });
    expect(state().history?.[0].result).toBe("pending");
  });

  it("a popup send with an unknown outcome warns not to pay again", async () => {
    walletSend = async () => ({ error: "Failed to contact SSP", uncertain: true });
    const invoice = small();
    const r = await call({ type: "send", destination: invoice }, ext);
    expect(r.error).toMatch(/Do not pay this invoice again/);
    expect(r.error).not.toMatch(/budget/);
    expect(state().history?.at(-1)).toMatchObject({ result: "pending", origin: "popup" });
    expect(state().reservations?.[0]?.transferId).toBeTruthy();
    expect(sends[0]?.transferId).toBe(state().reservations?.[0]?.transferId);
    const again = await call({ type: "send", destination: invoice }, ext);
    expect(again.error).toMatch(/already paid|being paid/);
    walletLookup = async () => ({ state: "settled", feeSats: 0 });
    await call({ type: "getState" }, ext);
    await vi.waitFor(() => expect(state().reservations).toHaveLength(0));
    expect(state().history?.at(-1)?.result).toBe("sent");
  });

  it("stores a transfer id on the reservation before the wallet is asked to pay", async () => {
    let release: (v: Reply) => void = () => undefined;
    walletSend = () => new Promise((resolve) => (release = resolve));
    const p = pay("https://evil.example", small());
    await vi.waitFor(() => expect(sends).toHaveLength(1));
    expect(state().reservations?.[0]?.transferId).toBe(sends[0].transferId);
    release(OK());
    expect((await p).error).toBeUndefined();
  });

  it("a GraphQL error while waiting for the preimage leaves the reservation uncertain", async () => {
    const invoice = small();
    walletSend = async (msg) => ({
      error: "Timed out waiting for the Lightning payment preimage.",
      uncertain: true,
      requestId: "req-1",
      transferId: msg.transferId,
    });
    const r = await pay("https://evil.example", invoice);
    expect(r.error).toMatch(/Do not pay this invoice again/);
    expect(state().spend?.globalSats).toBe(10);
    expect(state().reservations?.[0]).toMatchObject({ state: "uncertain", requestId: "req-1" });
    expect(state().reservations?.[0]?.transferId).toBe(sends[0].transferId);
    const again = await pay("https://other.example", invoice);
    expect(again.error).toMatch(/already paid|being paid/);
    expect(sends).toHaveLength(1);
  });

  it("two popup sends of the same invoice pay it once", async () => {
    let release: (v: Reply) => void = () => undefined;
    walletSend = () => new Promise((resolve) => (release = resolve));
    const invoice = small();
    const first = call({ type: "send", destination: invoice }, ext);
    const second = call({ type: "send", destination: invoice }, ext);
    await vi.waitFor(() => expect(sends.length).toBeGreaterThan(0));
    const refused = await Promise.race([
      first.then((r) => r.error),
      second.then((r) => r.error),
      tick(50).then(() => undefined),
    ]);
    expect(refused).toMatch(/already paid|being paid/);
    expect(sends).toHaveLength(1);
    release(OK());
    const results = await Promise.all([first, second]);
    expect(results.filter((r) => !r.error)).toHaveLength(1);
  });

  it("a popup send cannot pay an invoice a page payment is already sending", async () => {
    let release: (v: Reply) => void = () => undefined;
    walletSend = () => new Promise((resolve) => (release = resolve));
    const invoice = small();
    const page = pay("https://evil.example", invoice);
    await vi.waitFor(() => expect(sends).toHaveLength(1));
    const popup = await call({ type: "send", destination: invoice }, ext);
    expect(popup.error).toMatch(/already paid|being paid/);
    expect(sends).toHaveLength(1);
    release(OK());
    expect((await page).error).toBeUndefined();
  });

  it("a GraphQL error after the send keeps the reservation", async () => {
    walletSend = async (msg) => ({
      error: "Failed to execute GraphQL query",
      uncertain: true,
      transferId: msg.transferId,
    });
    const r = await pay("https://evil.example", small());
    expect(r.error).toMatch(/Do not pay this invoice again/);
    expect(state().spend?.globalSats).toBe(10);
    expect(state().reservations?.[0]?.state).toBe("uncertain");
    expect(state().reservations?.[0]?.transferId).toBe(sends[0].transferId);
  });

  it("a clear wallet failure releases the reservation at once", async () => {
    walletSend = async () => ({ error: "Insufficient balance" });
    const r = await pay("https://evil.example", small());
    expect(r.error).toMatch(/Insufficient/);
    expect(state().spend?.globalSats).toBe(0);
    expect(state().reservations).toHaveLength(0);
    expect(state().history?.[0].result).toBe("failed");
  });

  it("a restart marks payments that were being sent as unconfirmed, and drops waiting prompts", async () => {
    store["spikes402"] = {
      spend: { day: "2026-11-21", globalSats: 10, perSite: {} },
      prompts: [{ id: "p", origin: "https://a.example", invoice: "x", amountSats: 1, costSats: 6, reason: "r", createdAt: 1 }],
      reservations: [
        { id: "r", origin: "https://a.example", day: "2026-11-21", amountSats: 5, feeSats: 5, invoice: "x", state: "in_flight", time: "t" },
      ],
    };
    await boot();
    expect(state().prompts).toEqual([]);
    expect(state().reservations?.[0].state).toBe("uncertain");
  });
});

describe("locking", () => {
  it("a hold invoice does not stall other payments, and caps stay race-free", async () => {
    let release!: () => void;
    walletSend = () => new Promise((res) => (release = () => res(OK())));
    const first = pay("https://hold.example", small(), 1);
    await tick();
    expect(sends).toHaveLength(1);

    walletSend = async () => OK();
    const second = await pay("https://other.example", small(), 2); // returns while the first is still pending
    expect(second.error).toBeUndefined();
    expect(state().reservations).toHaveLength(1);
    release();
    expect((await first).error).toBeUndefined();
    expect(state().spend?.globalSats).toBe(20);
    expect(state().reservations).toHaveLength(0);
  });

  it("two payments cannot both pass a cap that fits only one", async () => {
    store["spikes402"] = {
      settings: { maxSatsPerPayment: 10, maxSatsPerSitePerDay: 15, maxSatsPerDay: 500, siteAllowances: {}, sites: trustedSites(15), network: "mainnet" },
    };
    await boot();
    walletSend = () => new Promise(() => undefined); // both would be in flight together
    void pay("https://a.example", small(), 1);
    void pay("https://a.example", small(), 2);
    await tick();
    expect(sends).toHaveLength(1); // the second one is asked about, not paid
    expect(state().prompts).toHaveLength(1);
    expect(state().spend?.globalSats).toBe(10);
  });
});

describe("confirmation prompts", () => {
  it("queues prompts instead of overwriting one slot", async () => {
    const p1 = pay("https://one.example", big(), 1);
    const p2 = pay("https://two.example", big(), 2);
    await tick();
    const prompts = state().prompts ?? [];
    expect(prompts.map((p) => p.origin).sort()).toEqual(["https://one.example", "https://two.example"]);

    const snap = (await call({ type: "getState" }, ext)) as unknown as { pending?: PendingPayment; pendingCount: number };
    expect(snap.pendingCount).toBe(2);

    const first = prompts.find((p) => p.origin === "https://one.example")!;
    expect((await answer(first.id, "once")).error).toBeUndefined();
    expect((await p1).error).toBeUndefined();
    expect(state().prompts?.map((p) => p.origin)).toEqual(["https://two.example"]); // the other is still waiting

    expect((await answer(prompts.find((p) => p.origin === "https://two.example")!.id, "refuse")).error).toBeUndefined();
    expect((await p2).error).toMatch(/declined/);
  });

  it("an expiry timer only removes its own prompt", async () => {
    vi.useFakeTimers();
    const p1 = pay("https://one.example", big(), 1);
    await vi.advanceTimersByTimeAsync(10);
    await vi.advanceTimersByTimeAsync(2 * 60 * 1000);
    const p2 = pay("https://two.example", big(), 2);
    await vi.advanceTimersByTimeAsync(10);
    expect(state().prompts).toHaveLength(2);

    await vi.advanceTimersByTimeAsync(3 * 60 * 1000 + 100); // the 1st prompt (5 min old) expires, the 2nd is 3 min old
    expect((await p1).error).toMatch(/declined/);
    expect(state().prompts?.map((p) => p.origin)).toEqual(["https://two.example"]);

    const second = state().prompts![0];
    expect((await answer(second.id, "once")).error).toBeUndefined();
    expect((await p2).error).toBeUndefined();
  });

  it("an expired or answered prompt cannot be answered again or store an 'always' allowance", async () => {
    vi.useFakeTimers();
    const p = pay("https://one.example", big(), 1);
    await vi.advanceTimersByTimeAsync(10);
    const id = state().prompts![0].id;
    await vi.advanceTimersByTimeAsync(5 * 60 * 1000 + 100);
    await p.catch(() => undefined);
    expect(state().prompts).toEqual([]);

    expect((await answer(id, "always")).error).toMatch(/expired/);
    expect(state().settings?.siteAllowances ?? {}).toEqual({});
    expect(sends).toHaveLength(0);

    vi.useRealTimers();
    const q = pay("https://two.example", big(), 2);
    await tick();
    const id2 = state().prompts![0].id;
    expect((await answer(id2, "refuse")).error).toBeUndefined();
    await q.catch(() => undefined);
    expect((await answer(id2, "always")).error).toMatch(/expired/); // a declined prompt cannot be revived
    expect(state().settings?.siteAllowances ?? {}).toEqual({});
  });
});

describe("fee cap", () => {
  it("gives the wallet the same fee cap the budget counted", async () => {
    const q = pay("https://one.example", big(), 1);
    await tick();
    await answer(state().prompts![0].id, "once");
    await q;
    expect(sends[0].maxFeeSats).toBe(maxFeeSatsFor(250)); // 25, not the SDK default of 5
    expect(state().spend?.globalSats).toBe(250 + 25); // fee not reported: the cap is what was counted

    await pay("https://two.example", small(), 2);
    expect(sends[1].maxFeeSats).toBe(maxFeeSatsFor(5));
  });
});

describe("history and prompts show the fee", () => {
  it("records price, real fee and total of a paid page, without the preimage", async () => {
    walletSend = async () => OK(4);
    expect((await pay("https://a.example", inv("20n"))).error).toBeUndefined(); // 2 sats
    expect(state().history?.at(-1)).toMatchObject({ result: "sent", priceSats: 2, feeSats: 4, amountSats: 6, origin: "https://a.example" });
    expect(JSON.stringify(state().history)).not.toMatch(/preimage|0000/);
  });

  it("the page price and the biggest fee must fit the per-page cap together", async () => {
    // 6 sats + fee cap 5 = 11 > 10: asks, and the prompt carries both numbers.
    const p = pay("https://a.example", inv("60n"));
    await tick();
    const prompt = state().prompts![0];
    expect(prompt).toMatchObject({ amountSats: 6, costSats: 11 });
    expect(prompt.reason).toMatch(/more than your limit for one page \(10 sats, fee included\)/);
    expect(sends).toHaveLength(0);
    await answer(prompt.id, "refuse");
    await p;
    // 5 sats + 5 = 10 fits exactly: paid without asking.
    expect((await pay("https://a.example", small())).error).toBeUndefined();
  });
});

describe("a new wallet is not usable until the words are confirmed", () => {
  const PW = "correct horse battery";

  it("creating keeps it locked, remembers the pending backup, and refuses to unlock", async () => {
    const r = await call({ type: "createWallet", password: PW }, ext);
    expect(r.error).toBeUndefined();
    expect(String(r.mnemonic).split(" ")).toHaveLength(12);
    expect(state().backupPending).toBe(true);
    expect(state().vault).toBeTruthy();
    expect(JSON.stringify(store)).not.toContain(String(r.mnemonic)); // only the encrypted vault is stored
    expect(walletCalls.some((m) => m.type === "connect")).toBe(false);

    expect((await call({ type: "unlock", password: PW }, ext)).error).toMatch(/12 words/);
    expect(walletCalls.some((m) => m.type === "connect")).toBe(false);
    const snap = (await call({ type: "getState" }, ext)) as unknown as { info: { backupPending: boolean } };
    expect(snap.info.backupPending).toBe(true); // reopening the popup resumes the backup step
  });

  it("a wrong quiz keeps it locked; a right one clears the flag and unlocks", async () => {
    await call({ type: "createWallet", password: PW }, ext);
    const answers = [{ index: 0, word: "a" }, { index: 3, word: "b" }, { index: 7, word: "c" }];

    walletOther = (m) => (m.type === "checkWords" ? { error: "Those words do not match your recovery phrase." } : {});
    expect((await call({ type: "confirmBackup", password: PW, answers }, ext)).error).toMatch(/do not match/);
    expect(state().backupPending).toBe(true);
    expect(walletCalls.some((m) => m.type === "connect")).toBe(false);

    walletOther = () => ({});
    expect((await call({ type: "confirmBackup", password: PW, answers }, ext)).error).toBeUndefined();
    expect(state().backupPending).toBe(false);
    expect(walletCalls.some((m) => m.type === "connect")).toBe(true);
    expect(walletCalls.find((m) => m.type === "checkWords")).toMatchObject({ answers, password: PW });
  });

  it("confirming and revealing are only for the popup, and revealing needs a wallet", async () => {
    expect((await call({ type: "confirmBackup", password: PW, answers: [] }, pageSender("https://evil.example"))).error).toMatch(/only available/);
    expect((await call({ type: "revealPhrase", password: PW }, pageSender("https://evil.example"))).error).toMatch(/only available/);
    expect((await call({ type: "revealPhrase", password: PW }, ext)).error).toMatch(/No wallet/);
    expect((await call({ type: "confirmBackup", password: PW, answers: [] }, ext)).error).toMatch(/nothing to confirm/);
  });

  it("the phrase is decrypted in the wallet host, never in the service worker", async () => {
    await call({ type: "createWallet", password: PW }, ext);
    walletOther = (m) => (m.type === "reveal" ? { mnemonic: "one two three" } : {});
    const r = await call({ type: "revealPhrase", password: PW }, ext);
    expect(r.mnemonic).toBe("one two three");
    expect(walletCalls.find((m) => m.type === "reveal")).toMatchObject({ password: PW });
  });

  it("restoring from known words needs no quiz", async () => {
    const words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    expect((await call({ type: "restoreWallet", mnemonic: words, password: PW }, ext)).error).toBeUndefined();
    expect(state().backupPending).toBeFalsy();
    expect(walletCalls.some((m) => m.type === "connect")).toBe(true);
  });
});

describe("will this page be paid without asking? (the Paying… notice)", () => {
  const check = (invoice: string, origin = "https://a.example") => call({ type: "autoPayCheck", invoice }, pageSender(origin));

  it("says yes for a page that fits, no for one that needs a confirmation, and pays nothing", async () => {
    expect(await check(small())).toEqual({ willPay: true, amountSats: 5 });
    expect(await check(big())).toEqual({ willPay: false });
    expect(await check("junk")).toEqual({ willPay: false });
    expect(sends).toHaveLength(0);
    expect(state().reservations ?? []).toHaveLength(0);
    expect(state().spend?.globalSats ?? 0).toBe(0);
  });

  it("says no while the wallet is locked", async () => {
    hostUnlocked = false;
    expect(await check(small())).toEqual({ willPay: false });
  });
});

describe("sending from the popup", () => {
  it("tells how much was sent and the fee, gives the wallet the fee cap, and keeps no preimage", async () => {
    walletSend = async () => OK(3);
    const r = await call({ type: "send", destination: big() }, ext);
    expect(r.detail).toBe("Sent 250 sats (fee 3).");
    expect(sends[0].maxFeeSats).toBe(maxFeeSatsFor(250));
    expect(state().history?.at(-1)).toMatchObject({ result: "sent", priceSats: 250, feeSats: 3, amountSats: 253, detail: "Sent." });
  });

  it("a Lightning address is turned into an invoice for the typed amount, then paid with the fee cap", async () => {
    const invoice = inv("210n"); // 21 sats
    const calls: string[] = [];
    vi.stubGlobal("fetch", async (url: string) => {
      calls.push(String(url));
      const body = String(url).includes("/.well-known/")
        ? { tag: "payRequest", callback: "https://example.com/cb", minSendable: 1000, maxSendable: 1_000_000 }
        : { pr: invoice };
      return new Response(JSON.stringify(body));
    });
    try {
      walletSend = async () => OK(1);
      const r = await call({ type: "send", destination: "₿bob@example.com", amountSats: 21 }, ext);
      expect(r.detail).toBe("Sent 21 sats (fee 1).");
      expect(calls).toEqual(["https://example.com/.well-known/lnurlp/bob", "https://example.com/cb?amount=21000"]);
      expect(sends[0]).toMatchObject({ destination: invoice, maxFeeSats: maxFeeSatsFor(21) });
      expect(state().history?.at(-1)).toMatchObject({ result: "sent", priceSats: 21, feeSats: 1 });
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("an invoice for another amount is never paid, and a BOLT12-only address gets a clear message", async () => {
    vi.stubGlobal("fetch", async (url: string) =>
      String(url).includes("/.well-known/")
        ? new Response(JSON.stringify({ tag: "payRequest", callback: "https://example.com/cb", minSendable: 1000, maxSendable: 1_000_000 }))
        : new Response(JSON.stringify({ pr: encodeBolt11ForTest("lnbc2100n") })),
    );
    try {
      expect((await call({ type: "send", destination: "bob@example.com", amountSats: 21 }, ext)).error).toMatch(/different amount/);
      expect(sends).toHaveLength(0);
      vi.stubGlobal("fetch", async () => {
        throw new TypeError("Failed to fetch");
      });
      expect((await call({ type: "send", destination: "chromescar71@phoenixwallet.me", amountSats: 21 }, ext)).error).toBe(
        "This address type isn't supported yet. Paste an invoice instead.",
      );
      expect(sends).toHaveLength(0);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe("toolbar badge after a page is paid", () => {
  const url = "https://a.example/premium/a";
  const sender = (href = url, tab = 1) => ({
    origin: "https://a.example",
    url: href,
    tab: { id: tab, url: href },
  });
  const report = (amount: number | null, href = url, tab = 1) =>
    call({ type: "pagePrice", amountSats: amount }, sender(href, tab));
  const payHere = () =>
    call({ type: "webln", method: "sendPayment", origin: "https://a.example", invoice: inv("20n") }, sender());

  it("shows the muted price on the 402 page, then keeps a teal paid badge after the unlock reload", async () => {
    await report(2);
    expect(badges[1]).toMatchObject({ text: "2", color: "#44403c" });

    expect((await payHere()).error).toBeUndefined();
    expect(badges[1]).toMatchObject({ text: "2", color: "#0f766e", title: expect.stringMatching(/^Paid 2 sats/) });

    // The page reloads on the same URL; the content script reports no invoice
    // (and Chrome has cleared the tab badge). Write the paid badge again.
    badges[1] = {}; // as Chrome does on navigation
    await report(null);
    expect(badges[1]).toMatchObject({ text: "2", color: "#0f766e" });
  });

  it("clears the badge when the tab leaves that URL", async () => {
    await report(2);
    await payHere();
    await report(null);
    expect(badges[1].text).toBe("2");

    await report(null, "https://a.example/blog");
    expect(badges[1]).toMatchObject({ text: "", title: "Spikes402 Wallet" });
  });

  it("clears the badge when the tab navigates to another URL (tabs.onUpdated)", async () => {
    await report(2);
    await payHere();
    expect(tabUpdated).toBeDefined();
    tabUpdated!(1, { url: "https://a.example/blog" });
    await tick();
    expect(badges[1]).toMatchObject({ text: "", title: "Spikes402 Wallet" });
  });

  it("does not clear the badge on a same-URL reload event", async () => {
    await report(2);
    await payHere();
    tabUpdated!(1, { url });
    await tick();
    expect(badges[1]).toMatchObject({ text: "2", color: "#0f766e" });
  });

  it("flashes the yellow toolbar icon when the payment succeeds", async () => {
    vi.useFakeTimers();
    try {
      const pending = payHere();
      await vi.advanceTimersByTimeAsync(20);
      await pending;
      await vi.advanceTimersByTimeAsync(0);
      expect(icons.some((i) => i.path["16"] === "icons/icon-flash-16.png")).toBe(true);
      await vi.advanceTimersByTimeAsync(1500);
      expect(icons.at(-1)?.path["16"]).toBe("icons/icon-16.png");
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("trusted sites", () => {
  const enable = (origin: string, tab = 1) => call({ type: "webln", method: "enable", origin }, pageSender(origin, tab));
  const answerTrust = (id: string, choice: "once" | "always" | "refuse", dailySats?: number) =>
    call({ type: "confirmPayment", id, choice, dailySats }, ext);
  const sites = () => (state().settings as unknown as { sites: Record<string, { trusted: boolean; dailySats: number }> }).sites ?? {};

  beforeEach(async () => {
    store["spikes402"] = {}; // no site is trusted yet
    await boot();
  });

  it("asks the first time a site calls enable, and only then enables it", async () => {
    let settled = false;
    const p = enable("https://shop.example.org").then((r) => ((settled = true), r));
    await tick();
    expect(settled).toBe(false);
    const prompt = state().prompts?.[0];
    expect(prompt).toMatchObject({ kind: "trust", site: "example.org", origin: "https://shop.example.org" });
    expect(prompt?.reason).toMatch(/Allow example\.org to pay automatically\? It may make several small payments on its own, without asking each time, up to 100 sats a day \(fees included\)\./);

    expect((await answerTrust(prompt!.id, "always", 25)).error).toBeUndefined();
    expect(await p).toEqual({ enabled: true });
    expect(sites()["example.org"]).toMatchObject({ trusted: true, dailySats: 25 });

    // Asked once: another subdomain of the same site is already trusted.
    expect(await enable("https://pay.example.org", 2)).toEqual({ enabled: true });
    expect(state().prompts ?? []).toHaveLength(0);
  });

  it("rejects, and remembers, a site the user turns down", async () => {
    const p = enable("https://bad.example");
    await tick();
    await answerTrust(state().prompts![0].id, "refuse");
    expect((await p).error).toMatch(/not allowed/);
    expect(sites()["bad.example"]).toMatchObject({ trusted: false });

    // No new question, no payment, nothing sent to the wallet.
    expect((await enable("https://bad.example")).error).toMatch(/not allowed/);
    expect((await pay("https://bad.example", small())).error).toMatch(/not allowed/);
    expect(state().prompts ?? []).toHaveLength(0);
    expect(sends).toHaveLength(0);
  });

  it("asks on a first sendPayment too, and pays only after approval", async () => {
    const p = pay("https://new.example", small());
    await tick();
    expect(sends).toHaveLength(0);
    await answerTrust(state().prompts![0].id, "always");
    expect((await p).error).toBeUndefined();
    expect(sends).toHaveLength(1);
  });

  it("behaves the same whether or not the wallet is unlocked (no lock-state leak)", async () => {
    hostUnlocked = false;
    const p = enable("https://probe.example");
    await tick();
    expect(state().prompts?.[0]).toMatchObject({ kind: "trust" }); // asked, not "wallet is locked"
    await answerTrust(state().prompts![0].id, "refuse");
    expect((await p).error).not.toMatch(/locked/);
  });

  it("one question per site, however many calls arrive", async () => {
    const calls = [enable("https://spam.example", 1), enable("https://www.spam.example", 2), pay("https://x.spam.example", small(), 3)];
    await tick();
    expect(state().prompts).toHaveLength(1);
    await answerTrust(state().prompts![0].id, "refuse");
    for (const r of await Promise.all(calls)) expect(r.error).toMatch(/not allowed/);
  });

  it("a trust question needs allow or refuse, and a sane limit", async () => {
    void enable("https://odd.example");
    await tick();
    const id = state().prompts![0].id;
    expect((await answerTrust(id, "once")).error).toBeTruthy();
    expect((await answerTrust(id, "always", 0)).error).toBeTruthy();
    expect(state().prompts).toHaveLength(1); // still waiting
    expect(sites()["odd.example"]).toBeUndefined();
    await answerTrust(id, "refuse");
  });

  it("does not answer when nobody answers, and stores nothing", async () => {
    vi.useFakeTimers();
    const p = enable("https://silent.example");
    await vi.advanceTimersByTimeAsync(5 * 60 * 1000 + 10);
    expect((await p).error).toMatch(/not allowed/);
    expect(sites()["silent.example"]).toBeUndefined();
  });

  it("only https pages (and http://localhost for development) may use the wallet", async () => {
    for (const o of ["http://example.com", "http://192.168.0.2", "http://localhost.evil.com"]) {
      expect((await enable(o)).error).toMatch(/only works on https/);
    }
    expect(state().prompts ?? []).toHaveLength(0);
    const p = enable("http://localhost:3000");
    await tick();
    expect(state().prompts?.[0]).toMatchObject({ kind: "trust", site: "localhost:3000" });
    await answerTrust(state().prompts![0].id, "always");
    expect(await p).toEqual({ enabled: true });
  });

  it("subdomains share one daily cap: minting subdomains does not buy more", async () => {
    store["spikes402"] = { settings: { sites: { "evil.example": { trusted: true, dailySats: 100, since: "2026-11-01T00:00:00.000Z" } } } };
    await boot();
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-11-26T12:00:00")); // noon: the 11 minutes below never cross midnight (a new daily budget)
    for (let i = 0; i < 10; i++) {
      await vi.advanceTimersByTimeAsync(SAME_PAGE_MS + 1); // past the same-page and rate cooldowns
      expect((await pay(`https://sub${i}.evil.example`, small(), 1 + i)).error).toBeUndefined();
    }
    expect(sends).toHaveLength(10); // 10 x (5 + fee cap 5) = the 100 sat cap
    await vi.advanceTimersByTimeAsync(SAME_PAGE_MS + 1);
    void pay("https://sub10.evil.example", small(), 20);
    await vi.advanceTimersByTimeAsync(20);
    expect(sends).toHaveLength(10); // the 11th is asked about, not paid
    expect(state().prompts?.[0]).toMatchObject({ origin: "https://sub10.evil.example" });
    expect(state().spend?.perSite).toEqual({ "evil.example": 100 });
  });

  it("revoking a site makes it ask again; a page cannot do it", async () => {
    store["spikes402"] = { settings: { sites: { "a.example": { trusted: true, dailySats: 100, since: "2026-11-01T00:00:00.000Z" } } } };
    await boot();
    expect((await call({ type: "forgetSite", site: "a.example" }, pageSender("https://a.example"))).error).toBeTruthy();
    expect(sites()["a.example"]).toBeDefined();
    expect((await call({ type: "forgetSite", site: "a.example" }, ext)).error).toBeUndefined();
    expect(sites()["a.example"]).toBeUndefined();
    void enable("https://a.example");
    await tick();
    expect(state().prompts?.[0]).toMatchObject({ kind: "trust", site: "a.example" });
    await answerTrust(state().prompts![0].id, "refuse");
  });

  it("a page is never covered by the Paying notice unless its site is trusted", async () => {
    const check = (origin: string) => call({ type: "autoPayCheck", invoice: small() }, pageSender(origin));
    expect(await check("https://unknown.example")).toEqual({ willPay: false });
    store["spikes402"] = { settings: { sites: { "ok.example": { trusted: true, dailySats: 100, since: "2026-11-01T00:00:00.000Z" } } } };
    expect(await check("https://ok.example")).toMatchObject({ willPay: true });
    expect(await check("http://ok.example")).toEqual({ willPay: false });
  });
});

describe("repeat payments from one page", () => {
  const NOON = new Date("2026-11-26T12:00:00");
  const at = (origin: string, path: string, tab = 1) => ({ origin, url: origin + path, tab: { id: tab, url: origin + path } });
  const payAt = (origin: string, path: string, invoice: string, tab = 1) =>
    call({ type: "webln", method: "sendPayment", origin, invoice }, at(origin, path, tab));
  const later = (ms: number) => vi.advanceTimersByTimeAsync(ms);
  /** Ask for a payment that must wait for the user; answer "no" and return the question. */
  async function asked(origin: string, path: string, invoice: string) {
    const p = payAt(origin, path, invoice);
    await later(20);
    const prompt = state().prompts!.at(-1)!;
    await answer(prompt.id, "refuse");
    await p;
    return prompt;
  }

  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(NOON);
  });

  it("does not pay the same page again for 60 seconds: it asks, and pays by itself after that", async () => {
    expect((await payAt("https://a.example", "/p", small())).error).toBeUndefined();
    await later(10_000); // past the rate limit, inside the page window
    const before = sends.length;
    const prompt = await asked("https://a.example", "/p", small());
    expect(prompt.reason).toMatch(/paid a moment ago/);
    expect(prompt.cause).toBe("same_page");
    expect(sends).toHaveLength(before);
    await later(51_000);
    expect((await payAt("https://a.example", "/p", small())).error).toBeUndefined();
  });

  it("rejects 'always allow' on a repeat or rate-limit prompt, stores no allowance, and later checks still ask", async () => {
    expect((await payAt("https://a.example", "/p", small())).error).toBeUndefined();
    await later(10_000);
    const again = payAt("https://a.example", "/p", small());
    await later(20);
    const prompt = state().prompts![0];
    expect(prompt.cause).toBe("same_page");
    expect((await answer(prompt.id, "always")).error).toMatch(/this time/);
    expect(state().settings?.siteAllowances ?? {}).toEqual({});
    expect(state().prompts).toHaveLength(1); // the question stays open
    await answer(prompt.id, "once");
    expect((await again).error).toBeUndefined();
    // Paying once did not disable the guard: the same page still asks.
    const third = payAt("https://a.example", "/p", small());
    await later(20);
    expect(state().prompts![0].cause).toBe("same_page");
    expect((await answer(state().prompts![0].id, "always")).error).toMatch(/this time/);
    await answer(state().prompts![0].id, "refuse");
    await third;

    await later(61_000);
    expect((await payAt("https://a.example", "/one", small())).error).toBeUndefined();
    await later(2_000);
    const fast = payAt("https://a.example", "/two", small());
    await later(20);
    expect(state().prompts![0].cause).toBe("rate_limit");
    expect((await answer(state().prompts![0].id, "always")).error).toMatch(/this time/);
    expect(state().settings?.siteAllowances ?? {}).toEqual({});
    await answer(state().prompts![0].id, "refuse");
    await fast;
  });

  it("'always allow' on a per-page cap raises that cap, but does not skip later repeat or rate-limit checks", async () => {
    const over = inv("70n"); // 7 sats + 5 fee = 12, just over the 10 sat per-page cap, under the daily cap
    const first = payAt("https://a.example", "/p", over);
    await later(20);
    const prompt = state().prompts![0];
    expect(prompt.cause).toBe("over_payment_cap");
    expect((await answer(prompt.id, "always")).error).toBeUndefined();
    expect((await first).error).toBeUndefined();
    expect(state().settings?.siteAllowances?.["a.example"]).toBe(prompt.costSats);
    // Same page, still inside the 60s window: must ask, even with the new cap.
    const again = payAt("https://a.example", "/p", inv("70n"));
    await later(20);
    expect(state().prompts![0].cause).toBe("same_page");
    expect((await answer(state().prompts![0].id, "always")).error).toMatch(/this time/);
    expect(state().settings?.siteAllowances?.["a.example"]).toBe(prompt.costSats); // unchanged
    await answer(state().prompts![0].id, "refuse");
    await again;
  });

  it("does not store an allowance when the question is a daily cap", async () => {
    await call({ type: "saveSettings", settings: { maxSatsPerDay: 15 } }, ext);
    expect((await payAt("https://a.example", "/p", small())).error).toBeUndefined(); // costs 10
    await later(6_000);
    const second = payAt("https://one.example", "/q", small(), 2); // 10+10 would be 20
    await later(20);
    expect(state().prompts![0].cause).toBe("over_global_day");
    expect((await answer(state().prompts![0].id, "always")).error).toMatch(/this time/);
    expect(state().settings?.siteAllowances ?? {}).toEqual({});
    await answer(state().prompts![0].id, "refuse");
    await second;
  });

  it("allows one automatic payment per site every 5 seconds, whatever the page", async () => {
    expect((await payAt("https://a.example", "/one", small())).error).toBeUndefined();
    await later(2_000);
    const rate = await asked("https://a.example", "/two", small());
    expect(rate.reason).toMatch(/too fast/);
    expect(rate.cause).toBe("rate_limit");
    expect(sends).toHaveLength(1);
    await later(4_000);
    expect((await payAt("https://a.example", "/two", small())).error).toBeUndefined();
    expect((await payAt("https://other.example", "/two", small(), 2)).error).toBeUndefined(); // another site is not slowed
  });

  it("100 requests for the same content cost one payment", async () => {
    let paid = 0;
    for (let i = 0; i < 100; i++) {
      const p = payAt("https://evil.example", "/same", small());
      await later(20);
      const prompt = state().prompts?.[0];
      if (prompt) await answer(prompt.id, "refuse");
      if (!(await p).error) paid++;
      await later(500);
    }
    expect(paid).toBe(1);
    expect(sends).toHaveLength(1);
  });

  it("never pays an invoice twice: not after it was paid, not while it is in flight, but again after a certain failure", async () => {
    const once = small();
    expect((await payAt("https://a.example", "/p", once)).error).toBeUndefined();
    await later(61_000);
    expect((await payAt("https://a.example", "/p", once)).error).toMatch(/already paid/);
    expect(sends).toHaveLength(1);

    const stuck = small();
    walletSend = async () => PENDING_REPLY;
    expect((await payAt("https://one.example", "/p", stuck, 2)).error).toMatch(/not been confirmed/);
    await later(61_000);
    expect((await payAt("https://one.example", "/p", stuck, 2)).error).toMatch(/already paid, or is being paid/);

    const failing = small();
    walletSend = async () => ({ error: "Insufficient balance" });
    expect((await payAt("https://two.example", "/p", failing, 3)).error).toMatch(/Insufficient/);
    walletSend = async () => OK();
    await later(6_000); // the site's rate limit stays after a failure
    expect((await payAt("https://two.example", "/p", failing, 3)).error).toBeUndefined();
  });

  it("is not even asked about an invoice that was already paid: the user cannot say yes to it", async () => {
    const once = small();
    await payAt("https://a.example", "/p", once);
    await later(61_000);
    await payAt("https://a.example", "/p", once);
    expect(state().prompts).toEqual([]);
  });

  it("refuses an invoice for the wrong network and an expired one, and does not cover the page", async () => {
    const wrong = inv("50n", { prefix: "bcrt" });
    expect((await payAt("https://a.example", "/p", wrong)).error).toMatch(/another Bitcoin network/);
    const old = inv("50n", { timestampSec: Math.floor(Date.now() / 1000) - 7_200 });
    expect((await payAt("https://one.example", "/p", old, 2)).error).toMatch(/expired/);
    expect(sends).toHaveLength(0);
    expect(state().prompts).toEqual([]);
    const check = (invoice: string) => call({ type: "autoPayCheck", invoice }, at("https://two.example", "/p", 3));
    expect(await check(wrong)).toEqual({ willPay: false });
    expect(await check(old)).toEqual({ willPay: false });
    expect(await check(small())).toEqual({ willPay: true, amountSats: 5 });
  });

  it("an invoice that expires while the question is open is refused after the yes", async () => {
    await call({ type: "saveSettings", settings: { maxSatsPerPayment: 1 } }, ext); // cost 10 > 1: the user is asked
    const soon = inv("50n", { timestampSec: Math.floor(Date.now() / 1000), expirySec: 60 });
    const q = payAt("https://a.example", "/p", soon);
    await later(20);
    const prompt = state().prompts![0];
    await later(120_000); // longer than the invoice lives
    await answer(prompt.id, "once");
    expect((await q).error).toMatch(/expired/);
    expect(sends).toHaveLength(0);
  });

  it("the 'Paying' notice is not shown for a page that was just paid", async () => {
    await payAt("https://a.example", "/p", small());
    await later(10_000);
    expect(await call({ type: "autoPayCheck", invoice: small() }, at("https://a.example", "/p"))).toEqual({ willPay: false });
    await later(51_000);
    expect(await call({ type: "autoPayCheck", invoice: small() }, at("https://a.example", "/p"))).toEqual({ willPay: true, amountSats: 5 });
  });
});

describe("the system clock moved", () => {
  const NOON = new Date("2026-11-26T12:00:00");
  const DAY = 24 * 3600_000;
  const later = (ms: number) => vi.advanceTimersByTimeAsync(ms);
  const at = (origin: string, path: string, tab = 1) => ({ origin, url: origin + path, tab: { id: tab, url: origin + path } });
  const payAt = (origin: string, path: string, invoice: string, tab = 1) =>
    call({ type: "webln", method: "sendPayment", origin, invoice }, at(origin, path, tab));
  // Invoices come from a server whose clock is right, whatever this computer's clock says.
  const fresh = () => inv("50n", { timestampSec: Math.floor(NOON.getTime() / 1000) - 100, expirySec: 600_000 });
  const restartWorker = async () => {
    vi.resetModules();
    await import("./background");
    await later(1);
  };

  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(NOON);
  });

  it("a clock set back does not give a fresh daily budget, and automatic payments pause", async () => {
    expect((await payAt("https://a.example", "/p", fresh())).error).toBeUndefined();
    const day = state().spend?.day;
    expect(state().spend?.globalSats).toBe(10);

    vi.setSystemTime(new Date(NOON.getTime() - 3 * DAY)); // three days back
    await later(61_000);
    const q = payAt("https://one.example", "/p", fresh(), 2);
    await later(20);
    const prompt = state().prompts![0];
    expect(prompt.reason).toMatch(/clock of this computer moved backwards/);
    expect(prompt.cause).toBe("clock_rollback");
    expect(sends).toHaveLength(1); // not paid by itself
    expect(await call({ type: "autoPayCheck", invoice: fresh() }, at("https://one.example", "/p", 2))).toEqual({ willPay: false });
    expect((await answer(prompt.id, "always")).error).toMatch(/this time/);
    expect(state().settings?.siteAllowances ?? {}).toEqual({});
    expect(state().prompts).toHaveLength(1);

    await answer(prompt.id, "once"); // the user says yes
    expect((await q).error).toBeUndefined();
    expect(state().spend?.day).toBe(day); // still the latest bucket
    expect(state().spend?.globalSats).toBe(20); // counted on top, not from zero
  });

  it("a clock set back cannot end the cooldown of a page, also after the service worker restarted", async () => {
    await payAt("https://a.example", "/p", fresh());
    vi.setSystemTime(new Date(NOON.getTime() - 3600_000));
    await restartWorker(); // the monotonic clock is gone; only the saved time is left
    await later(20_000);
    const q = payAt("https://a.example", "/p", fresh());
    await later(20);
    expect(state().prompts![0].reason).toMatch(/moved backwards/);
    await answer(state().prompts![0].id, "refuse");
    await q;
    expect(sends).toHaveLength(1);
  });

  it("a clock set forward cannot end a cooldown while the worker keeps running, and resets the day at most once", async () => {
    await payAt("https://a.example", "/p", fresh());
    vi.setSystemTime(new Date(NOON.getTime() + 2 * DAY)); // two days ahead, 0.02 s later by the monotonic clock
    await later(20);
    const q = payAt("https://a.example", "/p", fresh());
    await later(20);
    expect(state().prompts![0].reason).toMatch(/paid a moment ago|too fast/); // the monotonic clock still counts
    await answer(state().prompts![0].id, "refuse");
    await q;
    expect(sends).toHaveLength(1);
    // The day did move on the wall clock, so the daily budget starts again once (documented residual risk).
    await later(61_000);
    expect((await payAt("https://one.example", "/p", fresh(), 2)).error).toBeUndefined();
    expect(state().spend?.globalSats).toBe(10);
    // Going back to the real date does not reset it again.
    const day = state().spend?.day;
    vi.setSystemTime(NOON);
    await later(61_000);
    const r = payAt("https://two.example", "/p", fresh(), 3);
    await later(20);
    await answer(state().prompts![0].id, "once");
    await r;
    expect(state().spend?.day).toBe(day);
    expect(state().spend?.globalSats).toBe(20);
  });
});
