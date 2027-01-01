import { beforeEach, describe, expect, it } from "vitest";
import { createHash } from "node:crypto";
import { buildInvoiceForTest } from "./invoice";
import { PaymentPendingError } from "./backend";
import { fakeWallet, setFakePayMode } from "./fake-wallet";

function invoiceWithPreimage(preimage: Uint8Array, amount = "20n") {
  const hash = new Uint8Array(createHash("sha256").update(preimage).digest());
  // Description is not part of buildInvoiceForTest; the fake wallet needs it.
  // Build a matching invoice the same way the e2e node does, via the test helper
  // plus a manual description is unnecessary if we call the wallet with a
  // hand-built invoice. Use the helper invoice and expect a missing preimage
  // unless the description is present. The funded e2e covers the real invoice.
  return buildInvoiceForTest({ prefix: "bcrt", amount, hash });
}

beforeEach(async () => {
  setFakePayMode("ok");
  await fakeWallet.connect({ mnemonic: "x", network: "regtest" });
});

describe("fake wallet", () => {
  it("refuses a test invoice that has no preimage in the description", async () => {
    const inv = invoiceWithPreimage(new Uint8Array(32).fill(3));
    const err = await fakeWallet.send(inv).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(Error);
  });

  it("can force the unknown, SSP and GraphQL outcomes", async () => {
    const inv = invoiceWithPreimage(new Uint8Array(32).fill(4));
    for (const mode of ["unknown", "ssp", "graphql"] as const) {
      setFakePayMode(mode);
      const err = await fakeWallet.send(inv, undefined, { transferId: "t-" + mode }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(PaymentPendingError);
      expect((err as PaymentPendingError).transferId).toBe("t-" + mode);
    }
  });
});
