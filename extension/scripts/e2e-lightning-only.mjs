// Repeatable Lightning-only e2e: local wall (pow_enabled false) + Spark
// REGTEST invoices + the built Chrome extension. Not run in CI: it needs
// Chrome, a display or headless Chrome with extensions, and a funded
// Spark REGTEST wallet (the public Lightspark faucet).
//
//   cd extension && npm ci && npm run build
//   npm i --no-save playwright-core
//   node scripts/e2e-lightning-only.mjs
//
// Optional env:
//   CHROME                 Chrome binary (default /usr/bin/google-chrome)
//   SPIKES402_E2E_MNEMONIC funded payer phrase (never printed)
//   SPIKES402_BIN          spikes402 binary (default: go run from repo root)
//
// Secrets stay in a 0700 temp dir and are deleted on exit. REGTEST only.
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, existsSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { randomBytes } from "node:crypto";
import { SparkWallet } from "@buildonspark/spark-sdk";
import playwright from "playwright-core";

const { chromium } = playwright;
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const repo = join(root, "..");
const dist = join(root, "dist");
const chrome = process.env.CHROME ?? "/usr/bin/google-chrome";
const password = "e2e-test-password";
const phoenixPass = randomBytes(16).toString("hex");
const secret = randomBytes(32).toString("hex");

const results = [];
function record(name, ok, detail = "") {
  results.push({ name, ok, detail });
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? " — " + detail : ""}`);
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

/** Drive the real action popup. Playwright does not attach to it, so we use CDP. */
async function connectPopup(debugPort, extId) {
  const list = await (await fetch(`http://127.0.0.1:${debugPort}/json`)).json();
  const target = list.find((t) => t.url === `chrome-extension://${extId}/index.html`);
  if (!target?.webSocketDebuggerUrl) throw new Error("extension popup target missing");
  const ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    ws.addEventListener("open", resolve);
    ws.addEventListener("error", reject);
  });
  let next = 0;
  const pending = new Map();
  ws.addEventListener("message", (ev) => {
    const msg = JSON.parse(String(ev.data));
    if (msg.id && pending.has(msg.id)) {
      pending.get(msg.id)(msg);
      pending.delete(msg.id);
    }
  });
  const send = (method, params = {}) =>
    new Promise((resolve, reject) => {
      const id = ++next;
      pending.set(id, (msg) => (msg.error ? reject(new Error(msg.error.message)) : resolve(msg.result)));
      ws.send(JSON.stringify({ id, method, params }));
    });
  await send("Runtime.enable");
  await send("Page.enable");
  return {
    async eval(expression) {
      const r = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
      if (r.exceptionDetails) throw new Error(r.exceptionDetails.text ?? "popup evaluate failed");
      return r.result?.value;
    },
    async png() {
      const r = await send("Page.captureScreenshot", { format: "png" });
      return Buffer.from(r.data, "base64");
    },
    close() {
      ws.close();
    },
  };
}

async function composeShot(pagePng, popupPng, title, lines, outPath) {
  const { chromium } = playwright;
  const browser = await chromium.launch({ executablePath: chrome, headless: true, args: ["--no-sandbox"] });
  const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  const popupImg = popupPng
    ? `<img class="pop" src="data:image/png;base64,${popupPng.toString("base64")}">`
    : "";
  await page.setContent(`<!doctype html><meta charset="utf-8"><style>
html,body{margin:0}body{width:1280px;height:800px;background:#fafaf9;color:#1c1917;font:18px/1.45 system-ui,sans-serif;display:flex;align-items:center;gap:28px;padding:28px 36px;box-sizing:border-box}
.t{width:280px;flex:none}.brand{color:#0f766e;font-weight:700;font-size:14px;letter-spacing:.04em;text-transform:uppercase}
h1{font-size:28px;line-height:1.15;margin:10px 0 16px}ul{padding-left:1.1em;margin:0;color:#44403c}li{margin:8px 0}
.page{flex:1;border:1px solid #d6d3d1;border-radius:12px;overflow:hidden;box-shadow:0 10px 40px rgba(0,0,0,.12)}
.page img{display:block;width:100%}
.pop{position:absolute;right:48px;bottom:36px;width:280px;border:1px solid #d6d3d1;border-radius:12px;box-shadow:0 10px 30px rgba(0,0,0,.18)}
.foot{position:absolute;left:36px;bottom:16px;font-size:13px;color:#57534e}</style>
<div class="t"><div class="brand">Spikes402 Wallet</div><h1>${title}</h1><ul>${lines.map((l) => `<li>${l}</li>`).join("")}</ul></div>
<div class="page"><img src="data:image/png;base64,${pagePng.toString("base64")}"></div>
${popupImg}
<div class="foot">Early prototype · test network · no real money</div>`);
  await page.screenshot({ path: outPath, clip: { x: 0, y: 0, width: 1280, height: 800 } });
  await browser.close();
}

async function waitHTTP(url, ms = 20000) {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) {
    try {
      const r = await fetch(url);
      if (r.ok || r.status === 402 || r.status === 503) return;
    } catch {
      /* not up yet */
    }
    await sleep(150);
  }
  throw new Error("timeout waiting for " + url);
}

function startOrigin(port) {
  const server = createServer((req, res) => {
    const path = new URL(req.url ?? "/", "http://x").pathname;
    if (path === "/login" && req.method === "POST") {
      res.writeHead(302, { Location: "/account" }).end();
      return;
    }
    if (path.startsWith("/premium/")) {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(`<!doctype html><title>Premium</title><h1>Premium ${path}</h1><p id="paid">paid content</p>`);
      return;
    }
    if (path === "/login") {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(`<!doctype html><title>Login</title><form method="post" action="/login"><input name="username"><input name="password" type="password"><button>Log in</button></form><script src="/.spikes402/login.js" data-field="username" defer></script>`);
      return;
    }
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end(`<!doctype html><title>Free</title><h1>Free page</h1><p><a href="/premium/cheap">cheap</a></p>`);
  });
  return new Promise((resolve) => server.listen(port, "127.0.0.1", () => resolve(server)));
}

function spawnLogged(cmd, args, opts) {
  const child = spawn(cmd, args, { ...opts, stdio: ["ignore", "pipe", "pipe"] });
  child.stdout.on("data", (d) => process.env.E2E_VERBOSE && process.stdout.write(d));
  child.stderr.on("data", (d) => process.env.E2E_VERBOSE && process.stderr.write(d));
  return child;
}

async function fundIfNeeded(mnemonic) {
  const { wallet } = await SparkWallet.initialize({ mnemonicOrSeed: mnemonic, options: { network: "REGTEST" } });
  try {
    let bal = Number((await wallet.getBalance()).satsBalance?.available ?? 0);
    if (bal >= 200) return { wallet, bal };
    const addr = await wallet.getSparkAddress();
    console.log("Payer Spark REGTEST address (fund with the public faucet if this run cannot):", addr);
    // Best-effort: the public faucet often refuses automated browsers.
    bal = Number((await wallet.getBalance()).satsBalance?.available ?? 0);
    return { wallet, bal };
  } catch (e) {
    await wallet.cleanup();
    throw e;
  }
}

async function html(url) {
  const r = await fetch(url, { headers: { Accept: "text/html" } });
  return { status: r.status, headers: r.headers, body: await r.text() };
}

async function json(url, init) {
  const r = await fetch(url, init);
  const text = await r.text();
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    body = text;
  }
  return { status: r.status, headers: r.headers, body };
}

if (!existsSync(join(dist, "manifest.json"))) {
  console.error("Build the extension first: npm run build");
  process.exit(1);
}

const work = mkdtempSync(join(tmpdir(), "spikes402-e2e-"));
mkdirSync(join(work, "state"), { recursive: true });
const originPort = 18080;
const wallPort = 18402;
const phoenixPort = 19740;
const pausedPort = 18403;
const originURL = `http://127.0.0.1:${originPort}`;
const wallURL = `http://127.0.0.1:${wallPort}`;

const children = [];
const origin = await startOrigin(originPort);

let payerMnemonic = process.env.SPIKES402_E2E_MNEMONIC ?? "";
if (!payerMnemonic) {
  const created = await SparkWallet.initialize({ options: { network: "REGTEST" } });
  payerMnemonic = created.mnemonic;
  await created.wallet.cleanup();
}
writeFileSync(join(work, "payer.mnemonic"), payerMnemonic, { mode: 0o600 });

const operator = await SparkWallet.initialize({ options: { network: "REGTEST" } });
const operatorMnemonic = operator.mnemonic;
await operator.wallet.cleanup();

const phoenix = spawnLogged(process.execPath, [join(root, "scripts", "spark-phoenixd.mjs")], {
  cwd: root,
  env: {
    ...process.env,
    SPARK_PHOENIXD_LISTEN: `127.0.0.1:${phoenixPort}`,
    SPARK_PHOENIXD_PASSWORD: phoenixPass,
    SPARK_PHOENIXD_MNEMONIC: operatorMnemonic,
  },
});
children.push(phoenix);
for (let i = 0; i < 50; i++) {
  try {
    const r = await fetch(`http://127.0.0.1:${phoenixPort}/getinfo`, {
      headers: { Authorization: "Basic " + Buffer.from(":" + phoenixPass).toString("base64") },
    });
    if (r.ok) break;
  } catch {
    /* retry */
  }
  await sleep(200);
}

function wallConfig(listen, extra = {}) {
  return {
    listen,
    origin: originURL,
    price_sats: 2,
    prices: [
      { pattern: "/premium/dear", price_sats: 20 },
      { pattern: "/premium/cheap", price_sats: 2 },
    ],
    protect: ["/premium/**"],
    pow_enabled: false,
    challenge_ttl_seconds: 600,
    pass_ttl_seconds: 60,
    challenges_per_minute: 60,
    max_invoices_per_minute: 300,
    max_pending_invoices: 10000,
    identify_bots: false,
    client_ip_header: "X-Forwarded-For",
    trusted_proxies: ["127.0.0.1/32"],
    secret_key: secret,
    state_dir: join(work, "state-" + listen.split(":")[1]),
    login_price: { base_sats: 3 },
    login_routes: [{ path: "/login", username_field: "username", success: { status: [302], location_prefix: "/account" } }],
    ssh_gate: { helper: "/bin/true", price: { base_sats: 3 } },
    lightning: {
      backend: "phoenixd",
      phoenixd_url: `http://127.0.0.1:${phoenixPort}`,
      phoenixd_password: phoenixPass,
    },
    ...extra,
  };
}

const bin = process.env.SPIKES402_BIN;
function startWall(cfgPath) {
  if (bin) return spawnLogged(bin, ["-config", cfgPath], { cwd: repo });
  return spawnLogged("go", ["run", "./cmd/spikes402", "-config", cfgPath], { cwd: repo });
}

writeFileSync(join(work, "wall.json"), JSON.stringify(wallConfig(`127.0.0.1:${wallPort}`), null, 2));
writeFileSync(
  join(work, "paused.json"),
  JSON.stringify(wallConfig(`127.0.0.1:${pausedPort}`, { paused: true, state_dir: join(work, "state-paused") }), null, 2),
);
mkdirSync(join(work, "state-18402"), { recursive: true });
mkdirSync(join(work, "state-paused"), { recursive: true });

const wall = startWall(join(work, "wall.json"));
const paused = startWall(join(work, "paused.json"));
children.push(wall, paused);

try {
  await waitHTTP(wallURL + "/");
  await waitHTTP(`http://127.0.0.1:${pausedPort}/premium/cheap`);

  const page402 = await html(wallURL + "/premium/cheap");
  const auth = page402.headers.get("www-authenticate") ?? "";
  record("402 HTML is Lightning-only", page402.status === 402 && !/Solve the puzzle|id="pow-box"|pow-worker/.test(page402.body) && /lightning:lnbcrt/i.test(page402.body));
  record("402 HTML has no PoW authenticate", !/\bPoW\b/.test(auth));

  const api402 = await json(wallURL + "/premium/cheap", { headers: { Accept: "application/json" } });
  record(
    "402 JSON offers L402 only",
    api402.status === 402 && api402.body?.l402?.invoice?.startsWith("lnbcrt") && api402.body?.pow == null,
    api402.body?.l402?.invoice ? "lnbcrt invoice" : "no invoice",
  );

  const login = await json(wallURL + "/.spikes402/login-challenge", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ method: "POST", path: "/login", username: "alice" }),
  });
  record(
    "login challenge is Lightning-only",
    login.status === 200 && login.body?.pay_instead && !login.body?.challenge && login.body?.price_sats >= 1,
  );

  const sshPage = await html(wallURL + "/.spikes402/ssh");
  record("SSH page is Lightning-only", sshPage.status === 200 && /Pay with Lightning/.test(sshPage.body) && !/Compute the proof/.test(sshPage.body));

  const sshInv = await json(wallURL + "/.spikes402/ssh-invoice", {
    method: "POST",
    headers: { "content-type": "application/json", "X-Forwarded-For": "192.0.2.10" },
    body: JSON.stringify({ username: "debian" }),
  });
  record("SSH invoice is a Lightning offer", sshInv.status === 200 && String(sshInv.body?.invoice ?? "").startsWith("lnbcrt"));

  const pausedPage = await html(`http://127.0.0.1:${pausedPort}/premium/cheap`);
  record(
    "paused Lightning-only wall answers 503 with Retry-After",
    pausedPage.status === 503 && !!pausedPage.headers.get("retry-after") && !/lightning:|Solve the puzzle/.test(pausedPage.body),
    "Retry-After " + pausedPage.headers.get("retry-after"),
  );

  const funded = await fundIfNeeded(payerMnemonic);
  const payerBal = funded.bal;
  await funded.wallet.cleanup();
  record("payer wallet has REGTEST funds", payerBal >= 50, payerBal + " sats");

  const userData = join(work, "chrome");
  const debugPort = 19222;
  // Branded Chrome ignores --load-extension; CDP Extensions.loadUnpacked still works.
  const context = await chromium.launchPersistentContext(userData, {
    executablePath: chrome,
    headless: false,
    ignoreDefaultArgs: ["--disable-extensions"],
    args: ["--no-sandbox", "--disable-dev-shm-usage", `--remote-debugging-port=${debugPort}`],
    viewport: { width: 1280, height: 800 },
  });
  const boot = context.pages()[0] ?? (await context.newPage());
  const browser = context.browser();
  const cdp = browser ? await browser.newBrowserCDPSession() : await context.newCDPSession(boot);
  const loaded = await cdp.send("Extensions.loadUnpacked", { path: dist });
  const extId = loaded.id;
  let [sw] = context.serviceWorkers();
  if (!sw) sw = await context.waitForEvent("serviceworker", { timeout: 20000 });
  async function openPopup() {
    await boot.bringToFront().catch(() => undefined);
    await sw.evaluate(async () => {
      const wins = await chrome.windows.getAll({ windowTypes: ["normal"] });
      if (wins[0]?.id != null) await chrome.windows.update(wins[0].id, { focused: true });
      await chrome.action.openPopup();
    });
    for (let i = 0; i < 50; i++) {
      try {
        const p = await connectPopup(debugPort, extId);
        for (let j = 0; j < 40; j++) {
          const ready = await p.eval(`[...document.querySelectorAll("section")].some((s) => !s.hidden)`);
          if (ready) return p;
          await sleep(100);
        }
        p.close();
      } catch {
        await sleep(100);
      }
    }
    throw new Error("extension popup did not open");
  }
  let popup = await openPopup();
  await popup.eval(`document.getElementById("btn-show-restore").click()`);
  await popup.eval(`document.getElementById("restore-words").value = ${JSON.stringify(payerMnemonic)}`);
  await popup.eval(`document.querySelector("#form-restore-words button[type=submit]").click()`);
  await sleep(300);
  await popup.eval(`document.getElementById("setup-pass").value = ${JSON.stringify(password)}`);
  await popup.eval(`document.getElementById("setup-pass2").value = ${JSON.stringify(password)}`);
  await popup.eval(`document.getElementById("btn-password-submit").click()`);
  for (let i = 0; i < 60; i++) {
    if (await popup.eval(`!document.getElementById("view-main").hidden`)) break;
    await sleep(500);
  }
  await popup.eval(`document.getElementById("set-network").value = "regtest"`);
  await popup.eval(`document.getElementById("btn-save-network").click()`);
  await sleep(300);
  await popup.eval(`document.getElementById("btn-lock").click()`);
  await sleep(300);
  popup.close();
  popup = await openPopup();
  await popup.eval(`document.getElementById("unlock-pass").value = ${JSON.stringify(password)}`);
  await popup.eval(`document.querySelector("#form-unlock button[type=submit]").click()`);
  for (let i = 0; i < 60; i++) {
    if (await popup.eval(`!document.getElementById("view-main").hidden`)) break;
    await sleep(500);
  }
  record("extension restored a REGTEST wallet", await popup.eval(`!document.getElementById("view-main").hidden`));

  const tab = await context.newPage();
  await tab.goto(wallURL + "/premium/cheap", { waitUntil: "domcontentloaded" });
  await sleep(1500);
  const captureDir = process.env.STORE_CAPTURE;
  if (captureDir) mkdirSync(captureDir, { recursive: true });
  const frames = [];
  if (captureDir) {
    const shot = await tab.screenshot({ type: "png" });
    frames.push(shot);
    await tab.screenshot({ path: join(captureDir, "raw-402.png") });
  }
  popup.close();
  popup = await openPopup();
  try {
    const trustVisible = await popup.eval(`!document.getElementById("view-trust").hidden`);
    if (!trustVisible) throw new Error("trust prompt missing");
    if (captureDir) {
      const pagePng = await tab.screenshot({ type: "png" });
      const popupPng = await popup.png();
      frames.push(pagePng);
      await composeShot(pagePng, popupPng, "Allow a site once", ["A site can pay only after you allow it.", "You choose its daily limit in sats.", "Lightning-only pages offer no puzzle."], join(captureDir, "06-allow-site-on-402.png"));
    }
    await popup.eval(`document.querySelector("#form-trust button[type=submit]").click()`);
    record("first visit asks to allow the site", true);
  } catch (e) {
    record("first visit asks to allow the site", false, String(e.message ?? e));
  }

  const powOffered = await tab.locator("#pow-go, #pow-box").count();
  record("extension page offers no PoW", powOffered === 0);

  await tab.goto(wallURL + "/premium/dear", { waitUntil: "domcontentloaded" });
  await sleep(1500);
  popup.close();
  popup = await openPopup();
  try {
    for (let i = 0; i < 40; i++) {
      if (await popup.eval(`!document.getElementById("pending-box").hidden`)) break;
      await sleep(250);
    }
    const text = await popup.eval(`document.getElementById("pending-text").textContent`);
    record("page above budget asks for confirmation", /20 sat/.test(text) || /costs 20/.test(text), String(text).slice(0, 80));
    if (captureDir) {
      const pagePng = await tab.screenshot({ type: "png" });
      const popupPng = await popup.png();
      frames.push(pagePng);
      await composeShot(pagePng, popupPng, "Over your limit, it asks", ["A page above the per-page cap stops and asks.", "Pay this time, always allow this price, or decline.", "Fees count towards the limit."], join(captureDir, "07-confirm-over-budget.png"));
      await composeShot(frames[0], null, "One click on a Lightning-only page", ["The 402 offers Lightning only: no puzzle.", "The wallet pays when the price fits your limits.", "Keys stay in this browser."], join(captureDir, "08-lightning-only-402.png"));
    }
    await popup.eval(`document.getElementById("btn-decline").click()`);
  } catch (e) {
    record("page above budget asks for confirmation", false, String(e.message ?? e));
  }

  const getState = () => popup.eval(`new Promise((res) => chrome.runtime.sendMessage({ type: "getState" }, res))`);

  if (payerBal >= 50) {
    await tab.goto(wallURL + "/premium/cheap", { waitUntil: "domcontentloaded" });
    try {
      await tab.locator("#paid").waitFor({ timeout: 90000 });
      record("silent pay within budget opens the page", true);
    } catch (e) {
      record("silent pay within budget opens the page", false, String(e.message ?? e));
    }

    const cookies = await context.cookies(wallURL);
    const pass = cookies.find((c) => c.name.startsWith("spikes402_pass_"));
    record("paid pass cookie is set", !!pass);

    popup.close();
    popup = await openPopup();
    const spendBefore = await getState();
    await tab.goto(wallURL + "/premium/cheap", { waitUntil: "domcontentloaded" });
    await tab.locator("#paid").waitFor({ timeout: 15000 });
    const spendAfter = await getState();
    const histBefore = (spendBefore.history ?? []).filter((h) => h.result === "sent").length;
    const histAfter = (spendAfter.history ?? []).filter((h) => h.result === "sent").length;
    record("signed paid pass reloads without a second payment", histAfter === histBefore, `sent ${histBefore} -> ${histAfter}`);

    await tab.goto(wallURL + "/premium/dear", { waitUntil: "domcontentloaded" });
    await sleep(1000);
    popup.close();
    popup = await openPopup();
    try {
      await popup.eval(`document.getElementById("btn-accept-once").click()`);
      await tab.locator("#paid").waitFor({ timeout: 90000 });
      record("confirmed payment opens the expensive page", true);
    } catch (e) {
      record("confirmed payment opens the expensive page", false, String(e.message ?? e));
    }
  } else {
    record("silent pay within budget opens the page", false, "wallet unfunded");
    record("confirmed payment opens the expensive page", false, "wallet unfunded");
  }

  popup.close();
  popup = await openPopup();
  const stateBefore503 = await getState();
  const sentBefore = (stateBefore503.history ?? []).filter((h) => h.result === "sent").length;
  await tab.goto(`http://127.0.0.1:${pausedPort}/premium/cheap`, { waitUntil: "domcontentloaded" });
  await sleep(4000);
  const body503 = await tab.content();
  const stateAfter503 = await getState();
  const sentAfter = (stateAfter503.history ?? []).filter((h) => h.result === "sent").length;
  record("503 page is not paid and does not retry-pay", /retry|unavailable/i.test(body503) && sentAfter === sentBefore);
  record("503 does not consume budget", (stateAfter503.info?.balanceSats ?? 0) === (stateBefore503.info?.balanceSats ?? -1));

  if (captureDir && frames.length) {
    const seq = join(captureDir, "frames");
    mkdirSync(seq, { recursive: true });
    frames.forEach((buf, i) => writeFileSync(join(seq, `f${String(i).padStart(2, "0")}.png`), buf));
    spawnSync("ffmpeg", ["-y", "-framerate", "1/4", "-i", join(seq, "f%02d.png"), "-vf", "scale=1280:800:flags=lanczos,split[s0][s1];[s0]palettegen[p];[s1][p]paletteuse", "-loop", "0", join(captureDir, "one-click-flow.gif")], { stdio: "ignore" });
  }

  popup.close();
  await context.close();
} finally {
  for (const c of children) {
    try {
      c.kill("SIGTERM");
    } catch {
      /* gone */
    }
  }
  origin.close();
  try {
    rmSync(work, { recursive: true, force: true });
  } catch {
    /* tmp */
  }
}

const failed = results.filter((r) => !r.ok);
console.log(`\n${results.length - failed.length}/${results.length} passed`);
if (failed.length) process.exit(1);
