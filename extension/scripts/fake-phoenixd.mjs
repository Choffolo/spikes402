// Test-only phoenixd stand-in. Issues local BOLT11-shaped invoices whose
// description carries the preimage, so the fake wallet can pay them without
// a Lightning node or the public faucet. Loopback only. Never for mainnet.
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";

const listen = process.env.FAKE_PHOENIXD_LISTEN ?? "127.0.0.1:9740";
const password = process.env.FAKE_PHOENIXD_PASSWORD ?? "";
if (!password || password.length < 8) {
  console.error("FAKE_PHOENIXD_PASSWORD must be at least 8 characters");
  process.exit(1);
}

const BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

/** @type {Map<string, { preimage: string, amountSat: number, expiresAt: number }>} */
const invoices = new Map();

function unauthorized(res) {
  res.writeHead(401, { "WWW-Authenticate": 'Basic realm="fake-phoenixd"' }).end();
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

function wordsFromBytes(bytes) {
  let acc = 0;
  let n = 0;
  const bits = [];
  for (const b of bytes) {
    acc = (acc << 8) | b;
    n += 8;
    while (n >= 5) {
      n -= 5;
      bits.push((acc >> n) & 31);
    }
  }
  if (n > 0) bits.push((acc << (5 - n)) & 31);
  return bits;
}

function numWords(n, count) {
  const out = [];
  for (let k = 0; k < count; k++) {
    out.unshift(n % 32);
    n = Math.floor(n / 32);
  }
  return out;
}

function bech32Polymod(values) {
  let chk = 1;
  for (const v of values) {
    const b = chk >> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((b >> i) & 1) chk ^= BECH32_GEN[i];
  }
  return chk;
}

function encodeInvoice(amountSat, hash, preimageHex, expirySec) {
  const hrp = `lnbcrt${amountSat * 10}n`;
  const bits = [];
  bits.push(...numWords(Math.floor(Date.now() / 1000), 7));
  bits.push(6, 0, 4, ...numWords(expirySec, 4));
  bits.push(1, 1, 20, ...wordsFromBytes(hash));
  const desc = Buffer.from(`p:${preimageHex}`, "utf8");
  const descWords = wordsFromBytes(desc);
  bits.push(13, Math.floor(descWords.length / 32), descWords.length % 32, ...descWords);
  bits.push(...Array(104).fill(0));
  const hrpExpand = [...hrp].map((c) => c.charCodeAt(0));
  const values = [...hrpExpand.map((c) => c >> 5), 0, ...hrpExpand.map((c) => c & 31), ...bits, 0, 0, 0, 0, 0, 0];
  const polymod = bech32Polymod(values) ^ 1;
  const checksum = [];
  for (let i = 0; i < 6; i++) checksum.push((polymod >> (5 * (5 - i))) & 31);
  return hrp + "1" + [...bits, ...checksum].map((w) => BECH32[w]).join("");
}

const server = createServer(async (req, res) => {
  try {
    if (!checkAuth(req)) return unauthorized(res);
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    if (req.method === "POST" && url.pathname === "/createinvoice") {
      const form = new URLSearchParams(await readBody(req));
      const amountSat = Number(form.get("amountSat"));
      const expirySeconds = Math.max(60, Number(form.get("expirySeconds") || 600));
      if (!Number.isInteger(amountSat) || amountSat < 1) {
        res.writeHead(400).end("amountSat required");
        return;
      }
      const preimage = randomBytes(32);
      const preimageHex = preimage.toString("hex");
      const hash = createHash("sha256").update(preimage).digest();
      const hashHex = hash.toString("hex");
      const encoded = encodeInvoice(amountSat, hash, preimageHex, expirySeconds);
      invoices.set(hashHex, { preimage: preimageHex, amountSat, expiresAt: Date.now() + expirySeconds * 1000 });
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ paymentHash: hashHex, serialized: encoded }));
      return;
    }
    const incoming = url.pathname.match(/^\/payments\/incoming\/([0-9a-fA-F]{64})$/);
    if (req.method === "GET" && incoming) {
      const rec = invoices.get(incoming[1].toLowerCase());
      if (!rec) {
        res.writeHead(404).end();
        return;
      }
      res.writeHead(200, { "content-type": "application/json" }).end(
        JSON.stringify({
          paymentHash: incoming[1].toLowerCase(),
          preimage: "",
          isPaid: false,
          isExpired: Date.now() > rec.expiresAt,
          receivedSat: 0,
          requestedSat: rec.amountSat,
          fees: 0,
        }),
      );
      return;
    }
    if (req.method === "GET" && url.pathname === "/getinfo") {
      res.writeHead(200, { "content-type": "application/json" }).end(
        JSON.stringify({ nodeId: "02" + "22".repeat(32), chain: "regtest", version: "fake-phoenixd", channels: [] }),
      );
      return;
    }
    if (req.method === "GET" && url.pathname === "/getbalance") {
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ balanceSat: 0, feeCreditSat: 0 }));
      return;
    }
    res.writeHead(404).end();
  } catch (e) {
    res.writeHead(500).end(e instanceof Error ? e.message : "error");
  }
});

const [host, port] = listen.split(":");
server.listen(Number(port), host, () => {
  console.error(`fake-phoenixd listening on ${listen}`);
});
