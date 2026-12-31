// Spikes402 SSH-gating page script, served at /.spikes402/ssh.js.
(function () {
  "use strict";
  var WORKER = "__WORKER__", POW_WORKER = "__POW_WORKER__", LIGHTNING_ONLY = __LIGHTNING_ONLY__;
  var form = document.getElementById("f");
  if (!form) return;
  var user = document.getElementById("user");
  var status = document.getElementById("status");
  var payBtn = document.getElementById("pay");
  var paybox = document.getElementById("paybox");
  var invoice = document.getElementById("invoice");
  var qr = document.getElementById("qr");
  var kills = [];

  function run(url, msg, list) {
    return new Promise(function (resolve, reject) {
      var w = new Worker(url);
      var kill = function () { w.terminate(); reject(new Error("stopped")); };
      list.push(kill);
      kills.push(kill);
      w.onmessage = function (e) { if (e.data.nonce !== undefined) { w.terminate(); resolve(e.data.nonce); } };
      w.onerror = function () { reject(new Error("worker failed")); };
      w.postMessage(msg);
    });
  }
  function stop() { kills.forEach(function (k) { try { k(); } catch (e) {} }); kills = []; }
  function solve(ch) {
    var argonW = [], preW = [];
    var mem = navigator.deviceMemory || 4;
    var n = Math.max(1, Math.min(navigator.hardwareConcurrency || 2, mem < 4 ? 2 : 8));
    var argon = [], i;
    for (i = 0; i < n; i++) {
      argon.push(run(WORKER, { challenge: ch.challenge, difficulty: ch.difficulty, memoryMiB: ch.memory_mib, start: i, step: n }, argonW));
    }
    var pre = run(POW_WORKER, { challenge: ch.challenge, difficulty: ch.precheck_difficulty, start: 0 }, preW);
    return Promise.all([Promise.race(argon).then(function (v) { argonW.forEach(function (k) { try { k(); } catch (e) {} }); return v; }), pre]);
  }
  function say(t) { status.textContent = t || ""; }
  function asJSON(r) {
    return r.json().catch(function () { return {}; }).then(function (j) { return { ok: r.ok, status: r.status, body: j }; });
  }
  function post(path, body) {
    return fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), credentials: "same-origin" }).then(asJSON);
  }
  function redeem(auth) {
    return fetch("/.spikes402/ssh-redeem", { method: "POST", headers: { Authorization: auth }, credentials: "same-origin" }).then(asJSON);
  }

  if (LIGHTNING_ONLY) {
    var solveBtn = document.getElementById("solve");
    if (solveBtn) solveBtn.hidden = true;
    if (payBtn) { payBtn.hidden = false; payBtn.textContent = "Pay with Lightning"; }
  }

  form.addEventListener("submit", function (e) {
    e.preventDefault();
    var name = (user.value || "").trim();
    if (!name) { say("Enter the SSH username."); return; }
    stop();
    if (LIGHTNING_ONLY) {
      if (payBtn) payBtn.click();
      return;
    }
    say("Asking for a challenge…");
    post("/.spikes402/ssh-challenge", { username: name }).then(function (res) {
      if (!res.ok || !res.body.challenge) { say("Could not get a challenge (" + (res.body.error || res.status) + ")."); return; }
      var ch = res.body;
      if (ch.price_sats > 0 && payBtn) { payBtn.hidden = false; payBtn.textContent = "Pay " + ch.price_sats + " sats instead"; }
      say("Computing the proof (this can take a few seconds)…");
      return solve(ch).then(function (r) {
        return redeem("PoW " + ch.challenge + ":" + r[0] + ":" + r[1]);
      }).then(function (red) {
        if (!red || !red.ok || !red.body.ok) { say("The proof was not accepted (" + ((red && (red.body.error || red.status)) || "error") + ")."); return; }
        say("Your address " + red.body.ip + " may try SSH for " + red.body.allow_seconds + " seconds. Your key is still required.");
      });
    }).catch(function (err) { say("The check did not work (" + err.message + "). Please try again."); });
  });

  if (payBtn) payBtn.addEventListener("click", function () {
    var name = (user.value || "").trim();
    if (!name) { say("Enter the SSH username."); return; }
    stop();
    say("Asking for an invoice…");
    post("/.spikes402/ssh-invoice", { username: name }).then(function (res) {
      if (res.status === 503 && res.body && res.body.challenge) { say(res.body.problem || "No invoice right now; compute the proof instead."); return; }
      if (res.status === 503) { say("Temporarily unavailable. Please retry shortly."); return; }
      if (!res.ok || !res.body.invoice) { say("Could not get an invoice (" + (res.body.error || res.status) + ")."); return; }
      paybox.hidden = false;
      invoice.textContent = res.body.invoice;
      if (res.body.qr) { qr.src = res.body.qr; qr.hidden = false; }
      say("Pay the invoice, then this page will keep checking…");
      var token = res.body.challenge;
      var tries = 0;
      (function poll() {
        if (tries++ > 60) { say("The invoice expired. Please try again."); return; }
        redeem("L402 " + token).then(function (red) {
          if (red.ok && red.body.ok) {
            say("Your address " + red.body.ip + " may try SSH for " + red.body.allow_seconds + " seconds. Your key is still required.");
            return;
          }
          setTimeout(poll, 3000);
        }).catch(function () { setTimeout(poll, 3000); });
      })();
    }).catch(function (err) { say("The invoice request did not work (" + err.message + ")."); });
  });
})();
