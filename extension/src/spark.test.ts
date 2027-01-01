import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { encodeBolt11ForTest } from "./invoice";
import { PaymentPendingError } from "./backend";
import { maxFeeSatsFor } from "./spark-util";

const wallet = {
  payLightningInvoice: vi.fn(),
  getLightningSendRequest: vi.fn(),
  resumeLightningSend: vi.fn(),
  resolveSendOutcome: vi.fn(),
  cleanup: vi.fn(async () => undefined),
};
vi.mock("@buildonspark/spark-sdk", () => ({
  SparkWallet: { initialize: async () => ({ wallet }) },
}));

const invoice = encodeBolt11ForTest("lnbc2500n"); // 250 sats

beforeEach(async () => {
  wallet.payLightningInvoice.mockReset().mockResolvedValue({ id: "req-1" });
  wallet.getLightningSendRequest.mockReset().mockResolvedValue({ status: "LIGHTNING_PAYMENT_INITIATED" });
  wallet.resumeLightningSend.mockReset();
  wallet.resolveSendOutcome.mockReset();
  const { sparkBackend } = await import("./spark");
  await sparkBackend.connect({ mnemonic: "x", network: "regtest" });
});

afterEach(() => {
  vi.useRealTimers();
});

describe("spark backend send", () => {
  it("passes the fee cap it was given, or the shared rule from the invoice amount", async () => {
    vi.useFakeTimers();
    const { sparkBackend } = await import("./spark");
    const run = (opts?: { maxFeeSats?: number }) => {
      const p = sparkBackend.send(invoice, undefined, opts).catch((e: unknown) => e);
      return vi.advanceTimersByTimeAsync(61_000).then(() => p);
    };
    await run({ maxFeeSats: 25 });
    expect(wallet.payLightningInvoice.mock.calls[0][0].maxFeeSats).toBe(25);
    await run();
    expect(wallet.payLightningInvoice.mock.calls[1][0].maxFeeSats).toBe(maxFeeSatsFor(250));
  });

  it("reports a timeout as pending, with the request id, not as a plain failure", async () => {
    vi.useFakeTimers();
    const { sparkBackend } = await import("./spark");
    const p = sparkBackend.send(invoice, undefined, { maxFeeSats: 25 }).catch((e: unknown) => e);
    await vi.advanceTimersByTimeAsync(61_000);
    const err = await p;
    expect(err).toBeInstanceOf(PaymentPendingError);
    expect((err as PaymentPendingError).requestId).toBe("req-1");
  });

  it("a GraphQL error while waiting for the preimage stays pending and keeps both ids", async () => {
    vi.useFakeTimers();
    wallet.getLightningSendRequest.mockRejectedValue(
      Object.assign(new Error("Failed to execute GraphQL query"), { name: "SparkRequestError" }),
    );
    const { sparkBackend } = await import("./spark");
    const p = sparkBackend.send(invoice, undefined, { maxFeeSats: 25, transferId: "ours" }).catch((e: unknown) => e);
    await vi.advanceTimersByTimeAsync(61_000);
    const err = await p;
    expect(err).toBeInstanceOf(PaymentPendingError);
    expect((err as PaymentPendingError).requestId).toBe("req-1");
    expect((err as PaymentPendingError).transferId).toBe("ours");
  });

  it("a failed-looking SSP status stays pending, because the payment can still settle", async () => {
    vi.useFakeTimers();
    wallet.getLightningSendRequest.mockResolvedValue({ status: "LIGHTNING_PAYMENT_FAILED" });
    const { sparkBackend } = await import("./spark");
    const p = sparkBackend.send(invoice, undefined, { maxFeeSats: 25, transferId: "ours" }).catch((e: unknown) => e);
    await vi.advanceTimersByTimeAsync(61_000);
    const err = await p;
    expect(err).toBeInstanceOf(PaymentPendingError);
    expect((err as PaymentPendingError).requestId).toBe("req-1");
  });

  it("PREIMAGE_PROVIDING_FAILED and TRANSFER_FAILED stay pending", async () => {
    vi.useFakeTimers();
    for (const status of ["PREIMAGE_PROVIDING_FAILED", "TRANSFER_FAILED"]) {
      wallet.getLightningSendRequest.mockResolvedValue({ status });
      const { sparkBackend } = await import("./spark");
      const p = sparkBackend.send(invoice, undefined, { maxFeeSats: 25, transferId: "ours" }).catch((e: unknown) => e);
      await vi.advanceTimersByTimeAsync(61_000);
      expect(await p).toBeInstanceOf(PaymentPendingError);
    }
  });

  it("treats SparkSendOutcomeUnknownError as pending and keeps the transfer id", async () => {
    const unknown = Object.assign(new Error("Send outcome unknown for transfer swap-1."), {
      name: "SparkSendOutcomeUnknownError",
      transferId: "swap-1",
    });
    wallet.payLightningInvoice.mockRejectedValue(unknown);
    const { sparkBackend } = await import("./spark");
    const err = await sparkBackend.send(invoice, undefined, { maxFeeSats: 25 }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(PaymentPendingError);
    expect((err as PaymentPendingError).transferId).toBe("swap-1");
  });

  it("treats the 0.16 'Failed to contact SSP' error as pending, not as a plain failure", async () => {
    wallet.payLightningInvoice.mockRejectedValue(new Error("Failed to contact SSP"));
    const { sparkBackend } = await import("./spark");
    const err = await sparkBackend.send(invoice, undefined, { maxFeeSats: 25, transferId: "ours" }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(PaymentPendingError);
    expect((err as PaymentPendingError).transferId).toBe("ours");
    expect(wallet.payLightningInvoice.mock.calls[0][0].transferId).toBe("ours");
  });

  it("treats a GraphQL error after the send started as pending", async () => {
    wallet.payLightningInvoice.mockRejectedValue(Object.assign(new Error("Failed to execute GraphQL query"), { name: "SparkRequestError" }));
    const { sparkBackend } = await import("./spark");
    const err = await sparkBackend.send(invoice, undefined, { maxFeeSats: 25, transferId: "ours" }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(PaymentPendingError);
    expect((err as PaymentPendingError).transferId).toBe("ours");
  });

  it("treats SparkLightningSendRefusedError as pending and keeps the transfer id", async () => {
    wallet.payLightningInvoice.mockRejectedValue(
      Object.assign(new Error("refused"), { name: "SparkLightningSendRefusedError", transferId: "swap-r" }),
    );
    const { sparkBackend } = await import("./spark");
    const err = await sparkBackend.send(invoice, undefined, { maxFeeSats: 25, transferId: "ours" }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(PaymentPendingError);
    expect((err as PaymentPendingError).transferId).toBe("swap-r");
  });

  it("a clear refusal before the swap stays a plain failure", async () => {
    wallet.payLightningInvoice.mockRejectedValue(Object.assign(new Error("Insufficient balance"), { name: "SparkValidationError" }));
    const { sparkBackend } = await import("./spark");
    const err = await sparkBackend.send(invoice, undefined, { maxFeeSats: 25, transferId: "ours" }).catch((e: unknown) => e);
    expect(err).not.toBeInstanceOf(PaymentPendingError);
  });
});

describe("spark backend send speed", () => {
  it("looks for the preimage every quarter second at first, so a quick payment is not held back", async () => {
    vi.useFakeTimers();
    wallet.getLightningSendRequest
      .mockReset()
      .mockResolvedValueOnce({ status: "LIGHTNING_PAYMENT_INITIATED" })
      .mockResolvedValueOnce({ status: "LIGHTNING_PAYMENT_INITIATED" })
      .mockResolvedValue({ status: "LIGHTNING_PAYMENT_SUCCEEDED", paymentPreimage: "00".repeat(32) });
    const { sparkBackend } = await import("./spark");
    let settled = false;
    const p = sparkBackend.send(invoice, undefined, { maxFeeSats: 25 }).catch(() => undefined).then(() => (settled = true));
    await vi.advanceTimersByTimeAsync(600); // two polls at 250 ms, the third finds it
    expect(wallet.getLightningSendRequest).toHaveBeenCalledTimes(3);
    await vi.advanceTimersByTimeAsync(1);
    await p;
    expect(settled).toBe(true);
  });
});

describe("spark backend lookupSend", () => {
  it("tells settled, failed and pending apart", async () => {
    const { sparkBackend } = await import("./spark");
    expect(await sparkBackend.lookupSend("req-1", invoice)).toEqual({ state: "pending", requestId: "req-1" });
    wallet.getLightningSendRequest.mockResolvedValue({ status: "TRANSFER_FAILED" });
    expect(await sparkBackend.lookupSend("req-1", invoice)).toEqual({ state: "pending", requestId: "req-1" });
    wallet.getLightningSendRequest.mockResolvedValue({ status: "LIGHTNING_PAYMENT_FAILED" });
    expect(await sparkBackend.lookupSend("req-1", invoice)).toEqual({ state: "pending", requestId: "req-1" });
    wallet.resolveSendOutcome.mockResolvedValue({ kind: "notSent" });
    expect(await sparkBackend.lookupSend("req-1", invoice, { transferId: "swap-1" })).toEqual({ state: "failed", requestId: "req-1" });
  });

  it("resumes an unknown send by transfer id without paying again", async () => {
    wallet.resumeLightningSend.mockResolvedValue({ id: "req-9", status: "LIGHTNING_PAYMENT_INITIATED" });
    const { sparkBackend } = await import("./spark");
    expect(await sparkBackend.lookupSend("", invoice, { transferId: "swap-1", maxFeeSats: 25 })).toEqual({
      state: "pending",
      requestId: "req-9",
    });
    expect(wallet.resumeLightningSend).toHaveBeenCalledWith({ invoice, transferId: "swap-1", maxFeeSats: 25 });
    expect(wallet.payLightningInvoice).not.toHaveBeenCalled();
  });

  it("does not treat TRANSFER_FAILED as unpaid when resuming an unknown send", async () => {
    wallet.resumeLightningSend.mockResolvedValue({ id: "req-9", status: "TRANSFER_FAILED" });
    wallet.getLightningSendRequest.mockResolvedValue({ status: "TRANSFER_FAILED" });
    const { sparkBackend } = await import("./spark");
    expect(await sparkBackend.lookupSend("", invoice, { transferId: "swap-1", maxFeeSats: 25 })).toEqual({
      state: "pending",
      requestId: "req-9",
    });
  });

  it("does not release a resumed send until resolveSendOutcome says notSent", async () => {
    wallet.resumeLightningSend.mockResolvedValue({ id: "req-9", status: "USER_SWAP_RETURNED" });
    wallet.resolveSendOutcome.mockResolvedValue({ kind: "unknown" });
    const { sparkBackend } = await import("./spark");
    expect(await sparkBackend.lookupSend("", invoice, { transferId: "swap-1" })).toEqual({ state: "pending", requestId: "req-9" });
    wallet.resolveSendOutcome.mockResolvedValue({ kind: "notSent" });
    expect(await sparkBackend.lookupSend("", invoice, { transferId: "swap-1" })).toEqual({ state: "failed", requestId: "req-9" });
  });

  it("asks resolveSendOutcome when resume is missing, and treats notSent as failed", async () => {
    (wallet as { resumeLightningSend?: unknown }).resumeLightningSend = undefined;
    wallet.resolveSendOutcome.mockResolvedValue({ kind: "notSent" });
    const { sparkBackend } = await import("./spark");
    expect(await sparkBackend.lookupSend("", invoice, { transferId: "swap-1" })).toEqual({ state: "failed" });
    wallet.resumeLightningSend = vi.fn();
  });
});
