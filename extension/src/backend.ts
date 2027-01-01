import type { Network } from "./types";

/** The wallet implementation the rest of the extension talks to. */
export type WalletBackend = {
  connect(opts: { mnemonic: string; network: Network }): Promise<void>;
  disconnect(): Promise<void>;
  getInfo(): Promise<{ balanceSats: number; pubkey: string }>;
  /** Create a BOLT11 invoice for the given amount. */
  receiveLightning(amountSats: number): Promise<{ invoice: string; feeSats: number }>;
  /**
   * Pay a BOLT11 invoice or a Spark address.
   * amountSats is required when the destination has no amount of its own.
   */
  send(
    destination: string,
    amountSats?: number,
    opts?: { maxFeeSats?: number; transferId?: string },
  ): Promise<{ preimage?: string; detail: string; feeSats?: number }>;
  /**
   * Ask the wallet what became of a Lightning payment that did not finish in time.
   * requestId is the Spark send request when we have one; transferId is the
   * swap id from SparkSendOutcomeUnknownError when the SSP never answered.
   */
  lookupSend(
    requestId: string,
    invoice: string,
    opts?: { transferId?: string; maxFeeSats?: number },
  ): Promise<{ state: "settled" | "failed" | "pending"; feeSats?: number; requestId?: string }>;
};

export class WalletError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "WalletError";
  }
}

/**
 * The payment was handed to the network but we did not see it settle or fail
 * in time. It may still go through, so it must stay counted until looked up.
 */
export class PaymentPendingError extends WalletError {
  constructor(
    message: string,
    readonly requestId: string,
    readonly transferId?: string,
  ) {
    super(message);
    this.name = "PaymentPendingError";
  }
}

/**
 * True when a Lightning send may already have started and the invoice may
 * have been paid. Clear refusals (bad invoice, fee, balance) stay failures.
 */
export function isUnknownLightningSend(e: unknown): boolean {
  if (!e || typeof e !== "object") return false;
  const name = (e as { name?: string }).name ?? "";
  const msg = e instanceof Error ? e.message : String((e as { message?: unknown }).message ?? "");
  if (name === "SparkSendOutcomeUnknownError" || name === "SparkLightningSendRefusedError") return true;
  if (/Failed to contact SSP|Failed to execute GraphQL query/i.test(msg)) return true;
  if (isClearSendRefusal(name, msg)) return false;
  // The swap may already exist: anything that is not a clear refusal is unknown.
  return true;
}

function isClearSendRefusal(name: string, msg: string): boolean {
  if (name === "SparkValidationError" || name === "WalletError" || name === "InvoiceError") return true;
  return /insufficient|not enough|balance|locked|expired|checksum|malformed|another Bitcoin network|fee (cap|too)|maxFeeSats/i.test(msg);
}

export function unknownSendTransferId(e: unknown): string | undefined {
  if (!e || typeof e !== "object") return undefined;
  const id = (e as { transferId?: unknown }).transferId;
  return typeof id === "string" && id ? id : undefined;
}

export { lightningHint } from "./spark-util";
