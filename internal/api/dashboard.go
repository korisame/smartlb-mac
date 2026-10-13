package api

// Self-contained live dashboard. Polls /status every second and draws a live
// bandwidth graph per interface plus ping, loss, monthly data usage and cap.
const dashboardHTML = `<!doctype html><html lang="it"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SmartLB</title>
<style>
:root{color-scheme:dark}
body{margin:0;background:#0b0e14;color:#e6e6e6;font:14px/1.5 -apple-system,SF Pro,Segoe UI,sans-serif}
header{padding:16px 20px;border-bottom:1px solid #1c2230;display:flex;gap:16px;align-items:baseline;flex-wrap:wrap}
h1{font-size:16px;margin:0;font-weight:600}
.pill{font-size:12px;color:#9aa4b2;background:#131826;padding:3px 8px;border-radius:99px}
main{padding:20px;display:grid;gap:16px;grid-template-columns:repeat(auto-fit,minmax(300px,1fr))}
.card{background:#121722;border:1px solid #1c2230;border-radius:12px;padding:16px}
.iface{font-size:15px;font-weight:600;display:flex;justify-content:space-between;align-items:center}
.tag{font-size:11px;padding:2px 7px;border-radius:99px;background:#1c2230;color:#9aa4b2}
.cell{background:#3a2410;color:#e0a15e}
.metrics{display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px;margin:12px 0}
.metric b{display:block;font-size:18px}
.metric span{font-size:11px;color:#8b95a5}
canvas{width:100%;height:60px;display:block}
.bar{height:8px;background:#1c2230;border-radius:99px;overflow:hidden;margin-top:6px}
.bar>i{display:block;height:100%;background:#4c8bf5}
.bar>i.warn{background:#e0a15e}.bar>i.over{background:#e05e5e}
.foot{color:#6b7688;font-size:11px;margin-top:6px}
.off{opacity:.45}
</style></head><body>
<header>
 <h1>SmartLB</h1>
 <span class="pill" id="ssid">rete: ?</span>
 <span class="pill" id="strat">strategia: ?</span>
 <span class="pill" id="month">mese: ?</span>
 <span class="pill" id="uptime">sessione: ?</span>
 <span class="pill" id="totals">↑n/d ↓n/d</span>
 <span class="pill" id="clock"></span>
</header>
<div style="padding:8px 20px 0;color:#9aa4b2;font-size:12px">Byte di sessione: solo SOCKS · quote: ultimo minuto · grafici: capacità stimata</div>
<div id="telemetry" style="padding:8px 20px 0;color:#9aa4b2;font-size:12px"></div>
<main id="grid"></main>
<script>
const HIST=60, hist={};
function fmtBytes(b){if(!b)return '0';const u=['B','KB','MB','GB','TB'];let i=0;b=+b;while(b>=1024&&i<u.length-1){b/=1024;i++}return b.toFixed(i?1:0)+u[i]}
// fmtBytesOrNA/pctOrNA treat a missing field (older daemon without this
// telemetry) as "unavailable", never as a fabricated zero.
function fmtBytesOrNA(b){return (b===undefined||b===null)?'n/d':fmtBytes(b)}
function pctOrNA(p){return (p===undefined||p===null)?'n/d':Math.round(p)+'%'}
function fmtUptime(iso){
 if(!iso)return 'n/d';
 const ms=Date.now()-new Date(iso).getTime();
 if(!isFinite(ms)||ms<0)return 'n/d';
 const s=Math.floor(ms/1000),h=Math.floor(s/3600),m=Math.floor((s%3600)/60);
 return h>0?h+'h'+m+'m':m+'m';
}
function telemetryLine(t){
 if(!t)return 'telemetria non disponibile (daemon senza questa versione)';
 const parts=['tentativi '+t.attempts,'riusciti '+t.successes,'falliti '+t.failures];
 if(t.recovered)parts.push('recuperati '+t.recovered);
 if(t.hedge_wins)parts.push('hedge '+t.hedge_wins);
 if(t.cancelled)parts.push('annullati '+t.cancelled);
 if(t.blocked)parts.push('bloccati '+t.blocked);
 if(t.last_recovery_ms!=null)parts.push('ultimo recupero '+Math.round(t.last_recovery_ms)+'ms');
 return parts.join(' · ');
}
function esc(value){return String(value).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
function card(i){
 const cell=i.cellular?'<span class="tag cell">cellulare</span>':'';
 let capbar='';
 if(i.cap_bytes>0){const p=Math.min(100,100*i.used_bytes/i.cap_bytes);const cl=p>=100?'over':p>=80?'warn':'';
  capbar='<div class="bar"><i class="'+cl+'" style="width:'+p+'%"></i></div><div class="foot foot-cap">'+fmtBytes(i.used_bytes)+' / '+fmtBytes(i.cap_bytes)+' questo mese</div>';}
 else capbar='<div class="foot foot-cap">'+fmtBytes(i.used_bytes)+' questo mese</div>';
 return '<div class="card'+(i.samples===0?' off':'')+'">'
  +'<div class="iface"><span>'+esc(i.hardware_port||i.name)+' '+cell+'</span><span class="tag">'+esc(i.name)+'</span></div>'
  +'<div class="metrics">'
  +'<div class="metric"><b>'+(i.rtt_ms>0?i.rtt_ms.toFixed(0)+'ms':'-')+'</b><span>tempo dati</span></div>'
  +'<div class="metric"><b>'+(i.bw_mbps>0?i.bw_mbps.toFixed(0):'-')+'</b><span>Mbps stimati</span></div>'
  +'<div class="metric"><b>'+(i.loss*100).toFixed(0)+'%</b><span>sonde fallite</span></div>'
  +'</div><canvas id="c_'+esc(i.name)+'" width="300" height="60"></canvas>'+capbar
  +'<div class="foot foot-health"></div><div class="foot foot-bytes"></div></div>';
}
function draw(name,mbps){
 const c=document.getElementById('c_'+name);if(!c)return;const x=c.getContext('2d');
 hist[name]=hist[name]||new Array(HIST).fill(0);hist[name].push(mbps);if(hist[name].length>HIST)hist[name].shift();
 const h=hist[name],max=Math.max(1,...h);x.clearRect(0,0,300,60);
 x.beginPath();x.moveTo(0,60);
 h.forEach((v,i)=>{x.lineTo(i*(300/(HIST-1)),60-(v/max)*56)});
 x.lineTo(300,60);x.closePath();x.fillStyle='rgba(76,139,245,.18)';x.fill();
 x.beginPath();h.forEach((v,i)=>{const px=i*(300/(HIST-1)),py=60-(v/max)*56;i?x.lineTo(px,py):x.moveTo(px,py)});
 x.strokeStyle='#4c8bf5';x.lineWidth=1.5;x.stroke();
}
async function tick(){
 try{
  const s=await (await fetch('/status',{cache:'no-store'})).json();
  document.getElementById('ssid').textContent='rete: '+(s.ssid||'ethernet/nessuna');
  document.getElementById('strat').textContent='strategia: '+(s.strategy||'?');
  document.getElementById('month').textContent='mese: '+(s.month||'?');
  document.getElementById('uptime').textContent='sessione: '+fmtUptime(s.telemetry&&s.telemetry.started_at);
  const haveBytes=!!s.telemetry;
  if(haveBytes){
   const totUp=s.ifaces.reduce((a,i)=>a+(i.up_bytes||0),0);
   const totDown=s.ifaces.reduce((a,i)=>a+(i.down_bytes||0),0);
   document.getElementById('totals').textContent='↑'+fmtBytes(totUp)+' ↓'+fmtBytes(totDown);
  } else {
   document.getElementById('totals').textContent='↑n/d ↓n/d';
  }
  document.getElementById('telemetry').textContent=telemetryLine(s.telemetry);
  document.getElementById('clock').textContent=new Date().toLocaleTimeString();
  const grid=document.getElementById('grid');
  const ids=s.ifaces.map(i=>i.name).join(',');
  if(grid.dataset.ids!==ids){grid.innerHTML=s.ifaces.map(card).join('');grid.dataset.ids=ids;}
  // Every field below is refreshed on every tick, including the "this
  // month" cap line and the new byte/share line: nothing here is drawn once
  // at card-creation time and then left stale.
  s.ifaces.forEach(i=>{
   const cardEl=document.getElementById('c_'+i.name)?.closest('.card');
   if(!cardEl)return;
   cardEl.classList.toggle('off',i.samples===0);
   const health=cardEl.querySelector('.foot-health');
   if(health)health.textContent=({suspect:'Rete in verifica',probing:'Rete in verifica',recovering:'Recupero graduale',quarantined:'Quarantena temporanea'})[i.health] || (i.standby?'In riserva':'Rete misurata');
   const m=cardEl.querySelectorAll('.metric b');
   m[0].textContent=i.rtt_ms>0?i.rtt_ms.toFixed(0)+'ms':'-';
   cardEl.querySelector('.metric span').textContent=s.rtt_metric==='https_data_transfer'?'tempo dati HTTPS':'ping';
   m[1].textContent=i.bw_mbps>0?i.bw_mbps.toFixed(0):'-';
   m[2].textContent=(i.loss*100).toFixed(0)+'%';
   const capFoot=cardEl.querySelector('.foot-cap');
   if(capFoot){
    capFoot.textContent=i.cap_bytes>0
     ?fmtBytes(i.used_bytes)+' / '+fmtBytes(i.cap_bytes)+' questo mese'
     :fmtBytes(i.used_bytes)+' questo mese';
    const bar=cardEl.querySelector('.bar>i');
    if(bar&&i.cap_bytes>0){
     const p=Math.min(100,100*i.used_bytes/i.cap_bytes);
     bar.style.width=p+'%';
     bar.className=p>=100?'over':p>=80?'warn':'';
    }
   }
   const bytesFoot=cardEl.querySelector('.foot-bytes');
   if(bytesFoot){
    bytesFoot.textContent=haveBytes ? '↑'+fmtBytesOrNA(i.up_bytes)+' · ↓'+fmtBytesOrNA(i.down_bytes)
     +' · byte '+pctOrNA(i.bytes_share_pct)+' · connessioni '+pctOrNA(i.conn_share_pct)+' (60s)' : 'byte SOCKS non disponibili';
   }
   draw(i.name,i.bw_mbps||0);
  });
 }catch(e){document.getElementById('ssid').textContent='daemon non raggiungibile';}
}
tick();setInterval(tick,1000);
</script></body></html>`
