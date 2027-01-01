// Local phoenixd stand-in for development e2e: Spark REGTEST invoices,
// spoken on the same HTTP API Spikes402 already uses (createinvoice and
// payments/incoming). Listens on loopback only. Never for mainnet.
import { createServer } from "node:http";
import { timingSafeEqual } from "node:crypto";
import { SparkWallet } from "@buildonspark/spark-sdk";

const listen = process.env.SPARK_PHOENIXD_LISTEN ?? "127.0.0.1:9740";
const password = process.env.SPARK_PHOENIXD_PASSWORD ?? "";
const mnemonic = process.env.SPARK_PHOENIXD_MNEMONIC ?? "";
if (!password || password.length < 8) {
  console.error("SPARK_PHOENIXD_PASSWORD must be at least 8 characters");
  process.exit(1);
}

const { wallet } = await SparkWallet.initialize({
  ...(mnemonic ? { mnemonicOrSeed: mnemonic } : {}),
  options: { network: "REGTEST" },
});
if (!mnemonic) {
  // First start: the caller asked for a fresh operator wallet. The phrase
  // stays in this process; it is not printed.
}

/** @type {Map<string, { id: string, amountSat: number, expiresAt: number }>} */
const invoices = new Map();

function unauthorized(res) {
  res.writeHead(401, { "WWW-Authenticate": 'Basic realm="spark-phoenixd"' }).end();
}

function checkAuth(req) {
  const h = req.headers.authorization ?? "";
  if (!h.startsWith("Basic ")) return false;
  const decoded = Buffer.from(h.slice(6), "base64").toString("utf8");
  const pass = decoded.includes(":") ? decoded.slice(decoded.indexOf(":") + 1) : decoded;
  const a = Buffer.from(pass);
  const b = Buffer.from(password);
  return a.length === b.length && timingSafeEqual(a, b);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let n = 0;
    req.on("data", (c) => {
      n += c.length;
      if (n > 64 << 10) {
        reject(new Error("body too large"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

async function lookup(hashHex) {
  const rec = invoices.get(hashHex);
  if (!rec) return null;
  const req = await wallet.getLightningReceiveRequest(rec.id);
  const preimage = req?.paymentPreimage?.trim() ?? "";
  const paid = !!preimage && preimage.length === 64;
  const expired = !paid && Date.now() > rec.expiresAt;
  return {
    paymentHash: hashHex,
    preimage: paid ? preimage : "",
    isPaid: paid,
    isExpired: expired,
    receivedSat: paid ? rec.amountSat : 0,
    requestedSat: rec.amountSat,
    fees: 0,
  };
}

const server = createServer(async (req, res) => {
  try {
    if (!checkAuth(req)) return unauthorized(res);
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    if (req.method === "POST" && url.pathname === "/createinvoice") {
      const form = new URLSearchParams(await readBody(req));
      const amountSat = Number(form.get("amountSat"));
      const memo = (form.get("description") ?? "Spikes402").slice(0, 120);
      const expirySeconds = Math.max(60, Number(form.get("expirySeconds") || 600));
      if (!Number.isInteger(amountSat) || amountSat < 1) {
        res.writeHead(400).end("amountSat required");
        return;
      }
      const created = await wallet.createLightningInvoice({ amountSats: amountSat, memo, expirySeconds });
      const encoded = created.invoice?.encodedInvoice;
      const hash = (created.invoice?.paymentHash ?? "").toLowerCase();
      if (!encoded || hash.length !== 64) {
        res.writeHead(502).end("spark invoice missing");
        return;
      }
      invoices.set(hash, { id: created.id, amountSat, expiresAt: Date.now() + expirySeconds * 1000 });
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ paymentHash: hash, serialized: encoded }));
      return;
    }
    const incoming = url.pathname.match(/^\/payments\/incoming\/([0-9a-fA-F]{64})$/);
    if (req.method === "GET" && incoming) {
      const pay = await lookup(incoming[1].toLowerCase());
      if (!pay) {
        res.writeHead(404).end();
        return;
      }
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(pay));
      return;
    }
    if (req.method === "GET" && url.pathname === "/getinfo") {
      const pubkey = await wallet.getIdentityPublicKey();
      res.writeHead(200, { "content-type": "application/json" }).end(
        JSON.stringify({ nodeId: pubkey, chain: "regtest", version: "spark-phoenixd", channels: [] }),
      );
      return;
    }
    if (req.method === "GET" && url.pathname === "/getbalance") {
      const bal = await wallet.getBalance();
      const sats = Number(bal.satsBalance?.available ?? bal.balance ?? 0);
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ balanceSat: sats, feeCreditSat: 0 }));
      return;
    }
    res.writeHead(404).end();
  } catch (e) {
    res.writeHead(500).end(e instanceof Error ? e.message : "error");
  }
});

const [host, port] = listen.split(":");
server.listen(Number(port), host, () => {
  console.log(`spark-phoenixd listening on ${listen} (Spark REGTEST, loopback only)`);
});

async function shutdown() {
  server.close();
  try {
    await wallet.cleanup();
  } catch {
    /* already gone */
  }
  process.exit(0);
}
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
