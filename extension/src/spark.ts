import { SparkWallet } from "@buildonspark/spark-sdk";
import type { WalletBackend } from "./backend";
import { PaymentPendingError, WalletError, isUnknownLightningSend, unknownSendTransferId } from "./backend";
import { assertPreimageMatchesInvoice, isBolt11, parseBolt11AmountSats } from "./invoice";
import {
  feeSatsFromSendRequest,
  lightningHint,
  looksLikeSparkAddress,
  maxFeeSatsFor,
  sendRequestHasPreimage,
  toSparkNetwork,
} from "./spark-util";

/**
 * Official Spark SDK adapter. Keys stay in this page (the offscreen / host
 * document). The SDK is bundled into the extension; no remote script or WASM
 * is fetched. Lightning invoices go through the default public SSP (no API key).
 */
// Look often at first (most payments settle within a few seconds), then every second.
// About 60 seconds in all.
const FAST_POLL_MS = 250;
const FAST_POLL_ATTEMPTS = 20;
const SLOW_POLL_MS = 1000;
const PREIMAGE_POLL_ATTEMPTS = FAST_POLL_ATTEMPTS + 55;

let wallet: SparkWallet | undefined;
let lastNetwork: "regtest" | "mainnet" = "mainnet";

export const sparkBackend: WalletBackend = {
  async connect({ mnemonic, network }) {
    lastNetwork = network;
    if (wallet) {
      try {
        await wallet.cleanup();
      } catch {
        /* already gone */
      }
      wallet = undefined;
    }
    const result = await SparkWallet.initialize({
      mnemonicOrSeed: mnemonic,
      options: { network: toSparkNetwork(network) },
    });
    wallet = result.wallet;
  },

  async disconnect() {
    if (!wallet) return;
    try {
      await wallet.cleanup();
    } finally {
      wallet = undefined;
    }
  },

  async getInfo() {
    const w = need();
    const [balance, pubkey] = await Promise.all([w.getBalance(), w.getIdentityPublicKey()]);
    const sats = Number(balance.satsBalance?.available ?? balance.balance);
    return { balanceSats: Number.isFinite(sats) ? sats : 0, pubkey };
  },

  async lookupSend(requestId, invoice, opts) {
    const w = need();
    let id = requestId;
    if (!id && opts?.transferId) {
      const resumed = await resumeUnknownSend(w, invoice, opts.transferId, opts.maxFeeSats);
      if (resumed.state !== "pending" || !resumed.requestId) return resumed;
      id = resumed.requestId;
    }
    if (!id) return { state: "pending" };
    const req = await w.getLightningSendRequest(id);
    const preimage = sendRequestHasPreimage(req);
    if (preimage) {
      await assertPreimageMatchesInvoice(invoice, preimage);
      return { state: "settled", feeSats: feeSatsFromSendRequest(req), requestId: id };
    }
    // Status alone never releases the payment. Only resolveSendOutcome notSent does.
    if (opts?.transferId) {
      const outcome = await sendOutcome(w, opts.transferId);
      if (outcome === "failed") return { state: "failed", requestId: id };
    }
    return { state: "pending", requestId: id };
  },

  async receiveLightning(amountSats) {
    const hint = lightningHint(lastNetwork);
    if (!hint.ready) throw new WalletError(hint.hint);
    if (!Number.isInteger(amountSats) || amountSats < 1) {
      throw new WalletError("Enter an amount of at least 1 sat.");
    }
    const request = await need().createLightningInvoice({
      amountSats,
      memo: "Spikes402 wallet top-up",
      expirySeconds: 3600,
    });
    const invoice = request.invoice?.encodedInvoice;
    if (!invoice) throw new WalletError("The Spark SDK did not return a Lightning invoice.");
    return { invoice, feeSats: 0 };
  },

  async send(destination, amountSats, opts) {
    const w = need();
    const dest = destination.trim();
    if (!dest) throw new WalletError("Enter an invoice or address.");

    if (isBolt11(dest)) {
      const hint = lightningHint(lastNetwork);
      if (!hint.ready) throw new WalletError(hint.hint);
      const amount = amountSats !== undefined && amountSats > 0 ? amountSats : undefined;
      // The same fee rule the budget uses, from the amount that will be paid.
      const maxFeeSats = opts?.maxFeeSats ?? maxFeeSatsFor(amount ?? parseBolt11AmountSats(dest) ?? 10);
      const transferId = opts?.transferId;
      let payment;
      try {
        payment = await w.payLightningInvoice({
          invoice: dest,
          maxFeeSats,
          ...(transferId ? { transferId } : {}),
          ...(amount !== undefined ? { amountSatsToSend: amount } : {}),
        });
      } catch (e) {
        if (isUnknownLightningSend(e)) {
          throw new PaymentPendingError(
            "The payment may have been paid. Do not pay this invoice again.",
            "",
            unknownSendTransferId(e) ?? transferId,
          );
        }
        throw e;
      }
      if (!payment || !("id" in payment) || !payment.id) {
        throw new WalletError("The payment did not return a Lightning send request (no preimage).");
      }
      const settled = await waitForPreimage(w, payment.id, transferId);
      await assertPreimageMatchesInvoice(dest, settled.preimage);
      return {
        preimage: settled.preimage,
        detail: `preimage ${settled.preimage}`,
        feeSats: settled.feeSats ?? maxFeeSats,
      };
    }

    if (looksLikeSparkAddress(dest)) {
      if (!amountSats || amountSats < 1) {
        throw new WalletError("Sending to a Spark address needs an amount in sats.");
      }
      const transfer = await w.transfer({
        receiverSparkAddress: dest,
        amountSats,
      });
      const id = transfer && "id" in transfer ? String(transfer.id) : "";
      return { detail: id ? `Spark transfer ${id}` : "sent" };
    }

    throw new WalletError("Enter a Lightning invoice (lnbc…) or a Spark address (sp1… / spark1…).");
  },
};

function need(): SparkWallet {
  if (!wallet) throw new WalletError("The wallet is not unlocked.");
  return wallet;
}

async function waitForPreimage(
  w: SparkWallet,
  id: string,
  transferId?: string,
): Promise<{ preimage: string; feeSats?: number }> {
  for (let i = 0; i < PREIMAGE_POLL_ATTEMPTS; i++) {
    try {
      const req = await w.getLightningSendRequest(id);
      const preimage = sendRequestHasPreimage(req);
      if (preimage) return { preimage, feeSats: feeSatsFromSendRequest(req) };
    } catch {
      // A lookup error, including a GraphQL failure, does not mean the payment failed.
    }
    // PREIMAGE_PROVIDING_FAILED and TRANSFER_FAILED can follow a paid invoice.
    // A failed-looking status can also settle later, so keep waiting for the preimage.
    await new Promise((r) => setTimeout(r, i < FAST_POLL_ATTEMPTS ? FAST_POLL_MS : SLOW_POLL_MS));
  }
  throw new PaymentPendingError("Timed out waiting for the Lightning payment preimage.", id, transferId);
}

type ResumeWallet = SparkWallet & {
  resumeLightningSend?: (p: { invoice: string; transferId: string; maxFeeSats: number }) => Promise<{
    id?: string;
    status?: string;
    paymentPreimage?: string;
    fee?: { originalValue?: number; originalUnit?: string };
  }>;
  resolveSendOutcome?: (transferId: string) => Promise<{ kind: string }>;
};

/** Ask the SDK about a send whose SSP answer never arrived. 0.17 has resumeLightningSend; 0.16 only resolveSendOutcome. */
async function resumeUnknownSend(
  w: SparkWallet,
  invoice: string,
  transferId: string,
  maxFeeSats?: number,
): Promise<{ state: "settled" | "failed" | "pending"; feeSats?: number; requestId?: string }> {
  const wallet = w as ResumeWallet;
  if (typeof wallet.resumeLightningSend === "function") {
    try {
      const req = await wallet.resumeLightningSend({
        invoice,
        transferId,
        maxFeeSats: maxFeeSats ?? maxFeeSatsFor(parseBolt11AmountSats(invoice) ?? 10),
      });
      const preimage = sendRequestHasPreimage(req);
      if (preimage) {
        await assertPreimageMatchesInvoice(invoice, preimage);
        return { state: "settled", feeSats: feeSatsFromSendRequest(req), requestId: req.id };
      }
      const outcome = await sendOutcome(w, transferId);
      if (outcome === "failed") return { state: "failed", requestId: req.id };
      return { state: "pending", requestId: req.id };
    } catch (e) {
      if (isUnknownLightningSend(e)) return { state: "pending" };
      // Fall through: resolveSendOutcome is the only answer that can release it.
    }
  }
  const outcome = await sendOutcome(w, transferId);
  if (outcome === "failed") return { state: "failed" };
  return { state: "pending" };
}

/** notSent is the only result that means the invoice was not paid. */
async function sendOutcome(w: SparkWallet, transferId: string): Promise<"failed" | "pending"> {
  const wallet = w as ResumeWallet;
  if (typeof wallet.resolveSendOutcome !== "function") return "pending";
  const outcome = await wallet.resolveSendOutcome(transferId);
  return outcome?.kind === "notSent" ? "failed" : "pending";
}
