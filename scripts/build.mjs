import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const read=p=>fs.readFileSync(path.join(root,p),'utf8');
const data=(p,mime)=>`data:${mime};base64,${fs.readFileSync(path.join(root,p)).toString('base64')}`;
const iconSource=read('src/icons.js');
const icons=Object.fromEntries([...iconSource.matchAll(/^([a-z]+):'([^']*)'[,\n]/gm)].map(m=>[m[1],m[2]]));
const icon=(name,cls='')=>`<svg class="ico ${cls}" viewBox="0 0 24 24" aria-hidden="true">${icons[name]||icons.devices}</svg>`;
const groups=[
  {category:'server',label:'Serverlar',count:18,icon:'server',className:'server'},
  {category:'network',label:'Tarmoq<br>qurilmalari',count:27,icon:'router',className:'network'},
  {category:'workstation',label:'Ishchi<br>stansiyalar',count:147,icon:'devices',className:'workstation'},
  {category:'camera',label:'Kamera / NVR',count:14,icon:'camera',className:'camera',restricted:true},
  {category:'printer',label:'Printer / IoT',count:48,icon:'printer',className:'printer'}
];
// This is a data visualization, with real buttons and programmatic connections.
let network='<div class="network-chart" aria-label="Namunaviy qurilmalar guruhlari">';
network+='<svg class="point-wave" viewBox="0 0 883 350" aria-hidden="true"><defs><linearGradient id="dotsColor"><stop stop-color="#1469b4" stop-opacity=".4"/><stop offset=".5" stop-color="#2278eb" stop-opacity=".62"/><stop offset="1" stop-color="#2651a2" stop-opacity="0"/></linearGradient><radialGradient id="hubLight"><stop stop-color="#183b9e" stop-opacity=".52"/><stop offset="1" stop-color="#132c68" stop-opacity="0"/></radialGradient></defs><ellipse cx="450" cy="190" rx="220" ry="140" fill="url(#hubLight)"/>';
for(let row=0;row<21;row++){
  const points=[];
  for(let x=0;x<785;x+=7){const y=217+row*3+26*Math.sin(x/107+row*.07)+10*Math.sin(x/49);points.push(`${x},${y.toFixed(2)}`);}
  network+=`<polyline points="${points.join(' ')}" fill="none" stroke="url(#dotsColor)" stroke-width="1.2" stroke-linecap="round" stroke-dasharray=".2 6.8" opacity="${(.3+.65*Math.sin(row/21*Math.PI)).toFixed(2)}"/>`;
}
network+='</svg><svg class="connections" viewBox="0 0 883 350" aria-hidden="true"><defs><linearGradient id="linkColor"><stop stop-color="#7664ff"/><stop offset="1" stop-color="#6564e4"/></linearGradient><radialGradient id="connectionDot"><stop stop-color="white"/><stop offset=".25" stop-color="#e4dbff"/><stop offset=".6" stop-color="#8b7bff" stop-opacity=".7"/><stop offset="1" stop-color="#7362ff" stop-opacity="0"/></radialGradient></defs>';
const routes=['M387 163 C337 163 359 125 308 125','M387 204 C337 204 365 229 308 229','M516 157 C560 157 532 86 582 86','M516 178 C551 178 556 172 586 172','M516 210 C550 210 541 260 584 260'];
for(const d of routes)network+=`<path d="${d}" fill="none" stroke="url(#linkColor)" stroke-width="3"/>`;
for(const [x,y] of [[313,125],[313,229],[581,86],[586,172],[584,260]])network+=`<circle cx="${x}" cy="${y}" r="10" fill="url(#connectionDot)"/><circle cx="${x}" cy="${y}" r="3" fill="#f5f2ff"/>`;
network+='</svg>';
network+=`<button class="network-hub" onclick="showDeviceGroup('')" aria-label="Barcha namunaviy qurilmalar">${icon('hierarchy')}<span>Asosiy tarmoq</span></button>`;
for(const n of groups)network+=`<button class="network-node ${n.className}" onclick="showDeviceGroup('${n.category}')" aria-label="${n.label.replace('<br>',' ')}: ${n.count}. Namunaviy yozuvlarni ochish">${icon(n.icon)}<span class="node-label">${n.label}</span><strong>${n.count}</strong><i class="node-status${n.restricted?' restricted':''}"></i></button>`;
network+='<div class="network-legend"><span><i class="legend-dot"></i>236 tekshirildi</span><span><i class="legend-dot restricted"></i>11 cheklangan</span><span><i class="legend-dot unreachable"></i>7 ulanmagan</span></div></div>';
const levels=[['Kritik',12,'critical'],['Yuqori',36,'high'],['O‘rta',57,'medium'],['Past',62,'low']];
const riskBars=levels.map(([name,n,cls])=>`<div class="risk-row"><span>${name}</span><div class="risk-track" role="img" aria-label="${name}: ${n} ta"><span class="risk-fill ${cls}" style="width:${n/80*100}%"></span></div><strong>${n}</strong></div>`).join('');
const findings=[['Kritik','critical','Ortiqcha administrator huquqi','DC-01','server','Ochiq'],['Yuqori','high','Antivirus faol emas','WS-118','devices','Ochiq'],['O‘rta','medium','Xavfsizlik yangilanishlari eskirgan','FILE-SRV','server','Jarayonda']];
const findingRows=findings.map(([level,cls,title,host,symbol,status],i)=>`<button class="finding-row${i===0?' selected':''}" role="row" onclick="openFinding(${i})" aria-label="${level}: ${title}. ${host}. Tafsilotlarni ochish"><span role="cell"><span class="severity ${cls}">${level}</span></span><span role="cell">${title}</span><span role="cell" class="device-cell">${icon(symbol)}${host}</span><span role="cell" class="finding-state${i===2?' in-progress':''}"><i></i>${status}</span>${icon('arrow')}</button>`).join('');
let css=read('src/styles.css')+'\n'+read('src/audit-workspace.css')+'\n'+read('src/desktop-runtime.css');
for(const [token,name] of [['REGULAR','Regular'],['SEMIBOLD','Semibold'],['BOLD','Bold']])css=css.replaceAll(`{{FONT_${token}}}`,data(`assets/fonts/OpenSans-${name}.woff`,'font/woff'));
let html=read('src/index.template.html');
for(const [key,value] of Object.entries({STYLES:css,ICONS:iconSource,AUDIT_ADAPTER:read('src/audit-adapter.js'),AUDIT_VIEW:read('src/audit-view.js'),APP:read('src/app.js'),NETWORK:network,RISK_BARS:riskBars,FINDINGS_ROWS:findingRows,FONT_LICENSE:read('assets/fonts/OpenSans-LICENSE.txt')+'\n'+read('assets/fonts/Apache-2.0.txt')}))html=html.replaceAll(`{{${key}}}`,()=>value);
html=html.replace(/\{\{icon:([a-z]+)\}\}/g,(_,name)=>icon(name));
html=html.replace('</body>','<script>'+read('src/backend-client.js')+'</script>\n<script>'+read('src/desktop-runtime.js')+'</script>\n</body>');
if(/\{\{[A-Za-z_:]+\}\}/.test(html))throw new Error('Unresolved build token');
if(/<(?:script|link|img)[^>]+(?:src|href)=["']https?:\/\//.test(html))throw new Error('External runtime resource detected');
fs.writeFileSync(path.join(root,'index.html'),html);
console.log(`Built index.html (${Buffer.byteLength(html).toLocaleString()} bytes); all runtime assets are embedded.`);
