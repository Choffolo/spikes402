import type { WalletBackend } from "./backend";
import { PaymentPendingError, WalletError, isUnknownLightningSend, unknownSendTransferId } from "./backend";
import { assertPreimageMatchesInvoice, isBolt11, parseBolt11PaymentHash } from "./invoice";

/**
 * Test-only wallet. Never imported by the shipped build.
 * Pays a local test invoice by reading the preimage stored in its description.
 * Unit tests force unknown outcomes by calling send after setting the mode.
 */
export type FakePayMode = "ok" | "unknown" | "ssp" | "graphql" | "refused";

const paid = new Map<string, { preimage: string; transferId: string }>();
let unlocked = false;
let balanceSats = 10_000;
let payMode: FakePayMode = "ok";

/** Unit tests only. */
export function setFakePayMode(mode: FakePayMode): void {
  payMode = mode;
}

export const fakeWallet: WalletBackend = {
  async connect() {
    unlocked = true;
  },
  async disconnect() {
    unlocked = false;
  },
  async getInfo() {
    need();
    return { balanceSats, pubkey: "02" + "11".repeat(32) };
  },
  async receiveLightning(amountSats) {
    need();
    if (!Number.isInteger(amountSats) || amountSats < 1) throw new WalletError("Enter an amount of at least 1 sat.");
    return { invoice: "lnbcrt" + amountSats + "n1fake", feeSats: 0 };
  },
  async lookupSend(_requestId, invoice, opts) {
    need();
    const hash = isBolt11(invoice) ? parseBolt11PaymentHash(invoice) : "";
    const rec = hash ? paid.get(hash) : undefined;
    if (rec && (!opts?.transferId || rec.transferId === opts.transferId)) {
      return { state: "settled", feeSats: 0, requestId: rec.transferId };
    }
    return { state: "pending" };
  },
  async send(destination, _amountSats, opts) {
    need();
    const dest = destination.trim();
    if (!isBolt11(dest)) throw new WalletError("Enter a Lightning invoice (lnbc…) or a Spark address (sp1… / spark1…).");
    const transferId = opts?.transferId ?? crypto.randomUUID();
    if (payMode !== "ok") {
      const err = fakeError(payMode, transferId);
      if (isUnknownLightningSend(err)) {
        throw new PaymentPendingError(
          "The payment may have been paid. Do not pay this invoice again.",
          "",
          unknownSendTransferId(err) ?? transferId,
        );
      }
      throw err;
    }
    const preimage = preimageFromInvoice(dest);
    await assertPreimageMatchesInvoice(dest, preimage);
    const hash = parseBolt11PaymentHash(dest);
    if (paid.has(hash)) throw new WalletError("This invoice was already paid. It is not paid twice.");
    paid.set(hash, { preimage, transferId });
    balanceSats = Math.max(0, balanceSats - 1);
    return { preimage, detail: "fake", feeSats: 0 };
  },
};

function need() {
  if (!unlocked) throw new WalletError("The wallet is not unlocked.");
}

function fakeError(mode: FakePayMode, transferId: string): Error {
  if (mode === "unknown") {
    return Object.assign(new Error("Send outcome unknown."), { name: "SparkSendOutcomeUnknownError", transferId });
  }
  if (mode === "ssp") return new Error("Failed to contact SSP");
  if (mode === "graphql") {
    return Object.assign(new Error("Failed to execute GraphQL query"), { name: "SparkRequestError" });
  }
  return Object.assign(new Error("Lightning send refused."), { name: "SparkLightningSendRefusedError", transferId });
}

/** Test invoices carry `p:<64 hex preimage>` in the description. */
function preimageFromInvoice(invoice: string): string {
  const desc = invoiceDescription(invoice);
  const m = desc.match(/^p:([0-9a-f]{64})$/i);
  if (!m) throw new WalletError("This test invoice has no preimage.");
  return m[1].toLowerCase();
}

function invoiceDescription(invoice: string): string {
  const raw = invoice.trim().toLowerCase();
  const sep = raw.lastIndexOf("1");
  if (sep < 0) return "";
  const data = raw.slice(sep + 1, raw.length - 6);
  const bech = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
  const words = [...data].map((c) => bech.indexOf(c));
  if (words.some((w) => w < 0) || words.length < 7 + 104) return "";
  let i = 7;
  const taggedEnd = words.length - 104;
  while (i + 3 <= taggedEnd) {
    const type = words[i];
    const len = words[i + 1] * 32 + words[i + 2];
    i += 3;
    if (i + len > taggedEnd) return "";
    if (type === 13) return new TextDecoder().decode(wordsToBytes(words.slice(i, i + len)));
    i += len;
  }
  return "";
}

function wordsToBytes(words: number[]): Uint8Array {
  let acc = 0;
  let bits = 0;
  const out: number[] = [];
  for (const w of words) {
    acc = (acc << 5) | w;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >> bits) & 0xff);
    }
  }
  return new Uint8Array(out);
}
