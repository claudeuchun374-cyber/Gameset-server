/* GAMESET qishgi event */
(()=>{
const KEY=window.GSW_DEMO?'gsw_demo':'gsw';
const MIS=[['br','Battle Royale da 10 ta kill qil',10,10],['desert','Cho‘l jangida 15 ta kill qil',15,10],['brp','Battle Royale 3 marta o‘yna',3,5],['dp','Cho‘l jangida 3 marta o‘yna',3,5]];
const I=d=>`<svg viewBox="0 0 24 24" width="1.3em" height="1.3em" style="vertical-align:-.3em" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"><path d="${d}"/></svg>`;
const SN=I('M12 2v20M3 7l18 10M21 7L3 17M9 4l3 2 3-2M9 20l3-2 3 2'),XI=I('M5 5l14 14M19 5L5 19'),OK=I('M4 12l5 5L20 6');
const END=Date.parse('2027-01-25T23:59:59+05:00');
const left=()=>{const t=Math.max(0,END-Date.now())/1000|0,p=n=>String(n).padStart(2,'0');return `${t/86400|0} kun ${p(t/3600%24|0)}:${p(t/60%60|0)}:${p(t%60)}`};
const RW=[[1,I('M6 9a6 6 0 0112 0v12H6zM9 4h6M9 14h6v7'),'Muzli qorli ryukzak'],[10,I('M6 16V5h12v11M3 19h18M6 12h12'),'Qorbola bosh kiyimi'],[25,I('M3 11a9 8 0 0118 0zM3 11l9 10 9-10M12 11v10'),'Qorli parashyut'],[50,I('M3 8h16v4h-7l-1 9H7l1-9H3zM19 10h3'),'Qorli Mini Uzi skini']];
const day=()=>new Date(Date.now()+5*36e5).toISOString().slice(0,10);
const load=()=>{let s;try{s=JSON.parse(localStorage.getItem(KEY))}catch(e){}s=s||{balls:window.GSW_DEMO?60:0,down:0};if(s.day!==day())Object.assign(s,{day:day(),p:{},got:{}});return s};
const save=s=>{try{localStorage.setItem(KEY,JSON.stringify(s))}catch(e){}};
window.GSW={match(mode,k){const s=load();s.p[mode]=(s.p[mode]|0)+(k|0);const n=mode==='br'?'brp':'dp';s.p[n]=(s.p[n]|0)+1;save(s)},open};
const css=document.createElement('style');css.textContent=`
#gswb{position:absolute;top:56px;right:190px;text-align:center;z-index:5;border:1px solid #bfeaff;border-radius:10px;padding:6px 12px;background:linear-gradient(#2b7fd6,#0d2f6b);color:#fff;font-weight:900;font-size:13px;box-shadow:0 0 14px #7dd3fc}
#gsw{position:absolute;inset:0;z-index:60;background:#030b1f;display:flex;align-items:center;justify-content:center;color:#fff;font-family:system-ui,sans-serif}
#gsw .bx{position:relative;overflow:hidden}#gsw canvas{width:100%;height:100%;display:block;touch-action:none}
#gsw button{position:absolute;border:0;color:#fff;font:900 1em system-ui;border-radius:.6em;background:#1d4ed8cc;padding:.6em 1em}
#gsw .t{position:absolute;left:2%;top:3%;font:italic 900 2.2em system-ui;text-shadow:0 0 .5em #38bdf8;pointer-events:none}
#gsw .rw{position:absolute;right:1.5%;top:15%;bottom:4%;width:21%;display:flex;flex-direction:column-reverse;justify-content:space-between;border-right:.3em solid #7dd3fc;padding-right:.6em;pointer-events:none}
#gsw .rw div{background:#0b2a5ecc;border:1px solid #60a5fa;border-radius:.6em;padding:.4em;font-size:.85em}#gsw .rw .on{background:#0e7490;border-color:#fff}
#gsw .mp{position:absolute;right:0;top:0;bottom:0;width:46%;background:#e8f6fff2;color:#0b2a5e;padding:3% 2%;overflow:auto}
#gsw .mp div{position:relative;background:#fff;border-radius:.6em;padding:.6em 7em .6em .7em;margin-top:.6em;min-height:2.6em}#gsw .mp div button{right:.5em;top:.6em}`;
document.head.appendChild(css);
function open(){
 if(Date.now()>END)return;
 const host=document.getElementById('lobby')||document.body,o=document.createElement('div');o.id='gsw';
 o.innerHTML='<div class="bx"><canvas width="1280" height="720"></canvas><div class="t">QISHKI BAYRAM<div class="cd" style="font-size:.4em;font-style:normal"></div></div><div class="rw"></div><button class="mb" style="left:2%;bottom:4%">'+SN+' Missiyalar</button><button class="x" style="right:1.5%;top:3%">'+XI+'</button><div class="mp" hidden></div></div>';
 host.appendChild(o);
 const q=c=>o.querySelector(c),bx=q('.bx'),cv=q('canvas'),g=cv.getContext('2d'),rw=q('.rw'),mp=q('.mp');
 const size=()=>{const w=Math.min(o.clientWidth,o.clientHeight*16/9);bx.style.width=w+'px';bx.style.height=w*9/16+'px';bx.style.fontSize=w/62+'px'};size();
 let s=load(),aim=null,ball=null,hp=100,tilt=0,sh=0,fall=0,msg='Orqaga torting va qo‘yib yuboring',dead=false;
 const O={x:250,y:540},X=830,flakes=[...Array(90)].map(()=>[Math.random()*1280,Math.random()*720,1+Math.random()*3]);
 const ui=()=>{rw.innerHTML=RW.map(r=>`<div class="${s.down>=r[0]?'on':''}">${r[1]} <b>${r[2]}</b><br>${Math.min(s.down,r[0])}/${r[0]} qorbola ${s.down>=r[0]?OK:''}</div>`).join('')};
 const missions=()=>{s=load();mp.innerHTML='<b>KUNLIK MISSIYALAR</b><button class="mx" style="right:2%;top:2%">'+XI+'</button>'+MIS.map(([k,n,need,b],i)=>{const v=Math.min(need,s.p[k]|0),done=s.got[i];return `<div><b>${n}</b><br>${v}/${need} · ${b} qor to‘pi<button data-i="${i}" ${v<need||done?'disabled style="opacity:.4"':''}>${done?'Olindi':'Olish'}</button></div>`}).join('')};
 q('.mb').onclick=()=>{missions();mp.hidden=false};
 mp.onclick=e=>{const b=e.target.closest('button');if(!b)return;if(b.className==='mx'){mp.hidden=true;return}const i=+b.dataset.i;s=load();if(s.got[i]||(s.p[MIS[i][0]]|0)<MIS[i][2])return;s.got[i]=1;s.balls+=MIS[i][3];save(s);missions()};
 q('.x').onclick=()=>{dead=true;o.remove()};
 const pos=e=>({x:e.offsetX*1280/cv.clientWidth,y:e.offsetY*720/cv.clientHeight});
 const vel=a=>{let x=(a.s.x-a.c.x)*.09,y=(a.s.y-a.c.y)*.09,k=Math.min(1,26/Math.hypot(x,y));return{x:x*k,y:y*k}};
 cv.onpointerdown=e=>{if(ball||fall)return;if(!s.balls){msg='Qor to‘pi tugadi: missiya bajaring';return}cv.setPointerCapture(e.pointerId);aim={s:pos(e),c:pos(e)}};
 cv.onpointermove=e=>{if(aim)aim.c=pos(e)};
 cv.onpointerup=()=>{if(!aim)return;const v=vel(aim);aim=null;if(Math.hypot(v.x,v.y)<5)return;s.balls--;save(s);ball={x:O.x,y:O.y,vx:v.x,vy:v.y}};
 cv.onpointercancel=()=>aim=null;
 const circ=(x,y,r,c)=>{g.fillStyle=c;g.beginPath();g.arc(x,y,r,0,7);g.fill()};
 const hit=()=>{for(const [cy,r,d,n] of [[300,52,50,'Boshiga'],[400,74,34,'Tanasiga'],[530,96,20,'Pastiga']])if(Math.hypot(ball.x-X,ball.y-cy)<r+18){hp-=d;sh=1;ball=null;msg=n+' tegdi!';if(hp<=0){fall=1;s.down++;save(s);ui();msg='Qorbola yiqildi!'}return}};
 function frame(){
  if(dead||!o.isConnected)return;requestAnimationFrame(frame);size();
  const sky=g.createLinearGradient(0,0,0,720);sky.addColorStop(0,'#07173d');sky.addColorStop(.7,'#2f6fb5');sky.addColorStop(1,'#bfe3ff');g.fillStyle=sky;g.fillRect(0,0,1280,720);
  for(let i=0;i<14;i++){const x=i*105;g.fillStyle=i%2?'#123a63':'#1b4d78';g.beginPath();g.moveTo(x,600);g.lineTo(x+60,330+(i*47%110));g.lineTo(x+120,600);g.fill()}
  g.fillStyle='#eef8ff';g.beginPath();g.ellipse(640,720,900,140,0,0,7);g.fill();
  flakes.forEach(f=>{f[1]=(f[1]+f[2]*.6)%720;circ(f[0],f[1],f[2],'#fffa')});
  if(ball){ball.x+=ball.vx;ball.y+=ball.vy;ball.vy+=.45;circ(ball.x,ball.y,18,'#fff');hit();if(ball&&(ball.y>640||ball.x>1300||ball.x<-20)){ball=null;msg='Tegmadi'}}
  if(fall){fall++;if(fall>80){fall=0;hp=100;tilt=0}}
  tilt+=((fall?1.5:(100-hp)/300)-tilt)*.08;sh*=.92;
  g.save();g.translate(X,610);g.rotate(tilt+Math.sin(Date.now()/40)*sh*.12);g.translate(-X,-610);
  [[530,96],[400,74],[300,52]].forEach(([y,r])=>{const gr=g.createRadialGradient(X-r/3,y-r/3,5,X,y,r);gr.addColorStop(0,'#fff');gr.addColorStop(1,'#a9cdea');circ(X,y,r,gr)});
  circ(X-18,290,7,'#111');circ(X+18,290,7,'#111');g.fillStyle='#f97316';g.beginPath();g.moveTo(X,302);g.lineTo(X-55,314);g.lineTo(X,318);g.fill();
  g.fillStyle='#dc2626';g.fillRect(X-48,340,96,20);g.fillRect(X+10,350,22,60);g.fillStyle='#172554';g.fillRect(X-58,250,116,12);g.fillRect(X-36,196,72,58);
  [385,415,445].forEach(y=>circ(X,y,7,'#1e293b'));g.strokeStyle='#6b3f1d';g.lineWidth=9;g.beginPath();g.moveTo(X-70,390);g.lineTo(X-150,340);g.moveTo(X+70,390);g.lineTo(X+150,340);g.stroke();g.restore();
  circ(O.x,O.y,26,'#fff');
  if(aim){const v=vel(aim);let x=O.x,y=O.y,vy=v.y;g.setLineDash([14,10]);g.strokeStyle='#fde047';g.lineWidth=5;g.beginPath();g.moveTo(x,y);
   for(let i=0;i<120&&y<640;i++){x+=v.x;y+=vy;vy+=.45;g.lineTo(x,y);if([[300,70],[400,92],[530,114]].some(([cy,r])=>Math.hypot(x-X,y-cy)<r))break}
   g.stroke();g.setLineDash([]);g.beginPath();g.arc(x,y,20,0,7);g.stroke()}
  g.fillStyle='#fff';g.fillRect(X-110,130,220,14);g.fillStyle='#38bdf8';g.fillRect(X-110,130,Math.max(0,hp)*2.2,14);
  g.textAlign='center';g.font='900 30px system-ui';g.fillText(msg,640,60);g.fillText('Qor to‘pi: '+s.balls+'   Qorbola: '+s.down,640,105);q('.cd').textContent='25-yanvargacha: '+left();
 }
 ui();frame();
}
const btn=()=>{const l=document.getElementById('lobby');if(!l||l.hidden||document.getElementById('gswb'))return;const b=document.createElement('button');b.id='gswb';b.innerHTML=SN+' QISH<small style="display:block;font-size:10px;font-weight:700">25-yanvar</small><small class="cd" style="display:block;font-size:10px"></small>';b.onclick=open;l.appendChild(b);place()};
// do‘stlar ustunining chap yoniga, boshqa tugmalarga tegmasdan
const place=()=>{const b=document.getElementById('gswb');if(!b)return;if(Date.now()>END)return b.remove();const l=b.parentNode,t=l.querySelector('.lteam');b.style.right=(t?l.clientWidth-t.offsetLeft+10:190)+'px';b.style.top=(t?t.offsetTop:56)+'px';b.querySelector('.cd').textContent=left()};
setInterval(()=>{btn();place()},1000);
const l=document.getElementById('lobby');if(l)new MutationObserver(btn).observe(l,{childList:true,attributes:true});btn();
})();
