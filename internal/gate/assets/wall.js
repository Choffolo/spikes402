// Runs the sha256d puzzle in Web Workers. The rings spin only while
// workers are hashing; they never fill as a percentage of the average.
// A check appears only when a nonce is found. Stats stay honest if the
// search runs longer than 2^difficulty attempts (that is normal).
(function(){
var box=document.getElementById("pow-box");
if(!box||typeof Worker!=="function")return;
var challenge=box.getAttribute("data-challenge"),bits=+box.getAttribute("data-difficulty"),src=box.getAttribute("data-worker");
var go=document.getElementById("pow-go"),panel=document.getElementById("pow-panel"),rings=document.getElementById("pow-rings");
var count=document.getElementById("pow-count"),stats=document.getElementById("pow-stats"),rateEl=document.getElementById("pow-rate"),hint=document.getElementById("pow-hint"),msg=document.getElementById("pow-msg");
var expected=Math.pow(2,bits),n=Math.max(1,Math.min(navigator.hardwareConcurrency||2,8)),workers=[],counts=[],t0=0,running=false,tickT=0;
box.hidden=false;
function reduce(){try{return !!(window.matchMedia&&window.matchMedia("(prefers-reduced-motion: reduce)").matches)}catch(e){return false}}
function fmt(x){return Math.round(x).toLocaleString("en-US")}
function dur(x){return x<90?Math.round(x)+" s":Math.round(x/60)+" min"}
function say(t,err){msg.textContent=t||"";msg.className=err?"err":""}
function setRun(on){rings.classList.toggle("is-run",on&&!reduce());if(!on)rings.classList.remove("is-tick")}
function stop(){running=false;workers.forEach(function(w){w.terminate()});workers=[];go.textContent="Solve the puzzle";setRun(false)}
function show(){
  var a=counts.reduce(function(s,c){return s+c},0),t=(Date.now()-t0)/1000,rate=t>0?a/t:0;
  count.innerHTML="<span class=\"n\">"+fmt(a)+"</span> attempts";
  stats.textContent="usually about "+fmt(expected);
  rateEl.textContent=fmt(rate)+" hashes/s \u00b7 "+t.toFixed(1)+" s \u00b7 "+n+" thread"+(n>1?"s":"");
  hint.textContent=(running&&a>expected)?"Past the average, still searching: this is normal":"";
  if(t>=1&&rate>0&&expected/rate>120)say("On this device the puzzle takes about "+dur(expected/rate)+"."+(document.getElementById("open-wallet")?" Paying with the extension or a wallet is much faster.":""));
  if(running&&!reduce()){
    rings.classList.add("is-tick");
    clearTimeout(tickT);
    tickT=setTimeout(function(){rings.classList.remove("is-tick")},90);
  }
}
function done(nonce){
  stop();rings.classList.add("is-done");show();say("Solved. Unlocking\u2026");
  fetch(location.href,{headers:{Authorization:"PoW "+challenge+":"+nonce,"Spikes402-Redeem":"cookie"},credentials:"same-origin",cache:"no-store"}).then(function(r){
    if(r.status!==204)throw new Error("The page did not accept the solution ("+r.status+"). Reload and try again.");
    location.replace(location.href);
  }).catch(function(e){say(e.message||"Could not unlock the page.",true)});
}
function start(){
  running=true;counts=[];t0=Date.now();panel.hidden=false;rings.classList.remove("is-done");setRun(true);go.textContent="Cancel";say("");hint.textContent="";
  for(var i=0;i<n;i++)(function(i){
    var w=new Worker(src);workers.push(w);counts[i]=0;
    w.onmessage=function(e){
      if(!running)return;
      counts[i]=e.data.attempts;
      if(e.data.nonce!==undefined)done(e.data.nonce);else show();
    };
    w.onerror=function(){if(running){stop();say("The browser could not start the puzzle worker.",true)}};
    w.postMessage({challenge:challenge,difficulty:bits,start:i*1099511627776});
  })(i);
}
go.addEventListener("click",function(){if(running)stop();else start()});
if(box.getAttribute("data-autostart")==="1"&&!reduce())start();
// Slow mode: about every 30 s, ask whether the puzzle got easier (pause
// ended, or fewer bits). Two easier answers in a row reload the page for
// the normal puzzle. One small, cookie-free, cacheable request; none while
// the tab is hidden; an error or a 429 counts as "not easier".
var slowBits=+box.getAttribute("data-slow-bits"),statusURL=box.getAttribute("data-status"),easier=0;
function poll(){
  setTimeout(function(){
    if(document.hidden)return poll();
    fetch(statusURL,{credentials:"omit"}).then(function(r){return r.ok?r.json():null}).then(function(s){
      easier=(s&&(!s.paused||s.paused_difficulty<slowBits))?easier+1:0;
      if(easier>=2){stop();location.reload()}else poll();
    }).catch(function(){easier=0;poll()});
  },25000+Math.random()*10000);
}
if(slowBits>0&&statusURL&&typeof fetch==="function")poll();
})();
