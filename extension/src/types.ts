import type { BudgetSettings, ConfirmCause, SpendState } from "./budget";
import type { EncryptedVault } from "./crypto";
import type { GuardState } from "./guard";

export type Network = "regtest" | "mainnet";

export type Settings = BudgetSettings & {
  network: Network;
};

export const defaultSettings = (): Settings => ({
  maxSatsPerPayment: 10,
  maxSatsPerSitePerDay: 100,
  maxSatsPerDay: 500,
  siteAllowances: {},
  sites: {},
  network: "mainnet",
});

export type PaymentRecord = {
  time: string; // ISO
  origin: string;
  amountSats: number;
  destination: string; // invoice or address, may be truncated when stored
  result: "sent" | "failed" | "refused" | "pending";
  detail: string;
  priceSats?: number; // what the page asked for
  feeSats?: number; // the fee that was paid (the fee cap if the wallet did not report one)
};

export type PendingPayment = {
  id: string;
  /** "trust": the first request from a site, asking whether it may pay automatically. */
  kind?: "trust";
  /** Site key of the origin (see site.ts). */
  site?: string;
  origin: string;
  invoice: string;
  amountSats: number;
  costSats: number;
  reason: string;
  /** Why the wallet is asking; omitted on the first-time site-trust prompt. */
  cause?: ConfirmCause;
  createdAt: number;
  tabId?: number;
};

/**
 * A payment that was booked into the budget before it was sent. Its full
 * cost (amount plus the fee cap) is already counted in `spend` until the
 * payment is confirmed settled (cost becomes the real one) or confirmed
 * failed (cost is released). "uncertain" means we do not know yet.
 */
export type Reservation = {
  id: string;
  origin: string;
  day: string; // the budget day it was counted in
  /** Page (site + path) and payment hash, for the repeat-payment guard. Absent on older records. */
  page?: string;
  hash?: string;
  amountSats: number;
  feeSats: number; // fee cap that was counted and given to the wallet
  invoice: string;
  state: "in_flight" | "uncertain";
  requestId?: string; // Spark Lightning send request id, once known
  transferId?: string; // Spark swap id, chosen before the send so it can be looked up
  /** False for a popup send: it is tracked and reconciled, but not counted in the page budget. */
  budgeted?: boolean;
  time: string; // ISO
};

export type StoredState = {
  vault?: EncryptedVault;
  settings: Settings;
  spend: SpendState;
  history: PaymentRecord[];
  /** Payment confirmations waiting for the user, oldest first. */
  prompts: PendingPayment[];
  reservations: Reservation[];
  /** Repeat-payment and clock guard (see guard.ts). */
  guard: GuardState;
  /**
   * A wallet was created but its owner has not yet proved they saved the
   * words. The wallet cannot be unlocked until they do. The words
   * themselves stay in the encrypted vault; this is only the flag.
   */
  backupPending?: boolean;
};

export type WalletInfo = {
  unlocked: boolean;
  hasVault: boolean;
  backupPending: boolean;
  network: Network;
  balanceSats?: number;
  pubkey?: string;
  lightningReady: boolean;
  lightningHint: string;
};
