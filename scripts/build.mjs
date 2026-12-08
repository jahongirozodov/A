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
// Device groups: a fixed 700 × 270 drawing; app.js fits it to the panel width or switches to a list.
const links=[
  ['server','M290 118 C263 118 263 90 236 90',236,90],
  ['network','M290 152 C263 152 263 181 236 181',236,181],
  ['workstation','M410 112 C437 112 437 44 464 44',464,44],
  ['camera','M410 135 L464 135',464,135],
  ['printer','M410 158 C437 158 437 226 464 226',464,226]
];
let network='<div class="network-frame"><div class="network-chart" aria-label="Namunaviy qurilmalar guruhlari">';
network+='<svg class="connections" viewBox="0 0 700 270" aria-hidden="true">';
for(const [name,d] of links)network+=`<path class="network-link link-${name}" d="${d}"/><path class="network-flow" d="${d}"/>`;
for(const [,,x,y] of links)network+=`<circle class="network-end" cx="${x}" cy="${y}" r="3.5"/>`;
network+='</svg>';
network+=`<button class="network-hub" onclick="showDeviceGroup('')" aria-label="Barcha namunaviy qurilmalar">${icon('hierarchy')}<span>Asosiy tarmoq</span></button>`;
for(const n of groups)network+=`<button class="network-node ${n.className}" onclick="showDeviceGroup('${n.category}')" aria-label="${n.label.replace('<br>',' ')}: ${n.count}. Namunaviy yozuvlarni ochish">${icon(n.icon)}<span class="node-label">${n.label.replace('<br>',' ')}</span><strong>${n.count}</strong><i class="node-status${n.restricted?' restricted':''}"></i></button>`;
network+='</div></div><div class="network-legend"><span><i class="legend-dot"></i>236 tekshirildi</span><span><i class="legend-dot restricted"></i>11 cheklangan</span><span><i class="legend-dot unreachable"></i>7 ulanmagan</span></div>';
const levels=[['Kritik',12,'critical'],['Yuqori',36,'high'],['O‘rta',57,'medium'],['Past',62,'low']];
const levelTotal=levels.reduce((sum,[,n])=>sum+n,0);
const riskBars=levels.map(([name,n,cls])=>`<div class="risk-row" data-risk-key="${cls}"><span>${name}</span><span class="risk-track" role="img" aria-label="${name}: ${n} ta"><span class="risk-fill ${cls}" style="width:${(n/levelTotal*100).toFixed(1)}%"></span></span><strong>${n}</strong></div>`).join('');
// Circumference of r=47 is 295.31; segments keep a 2px gap so adjacent levels stay distinct.
const circumference=2*Math.PI*47;
let offset=0;
let donutSegments='';
for(const [name,n,cls] of levels){const length=n/levelTotal*circumference;donutSegments+=`<circle class="donut-segment ${cls}" data-risk-key="${cls}" cx="59" cy="59" r="47" style="stroke-dasharray:${Math.max(0,length-2).toFixed(2)} ${circumference.toFixed(2)};stroke-dashoffset:${(-offset).toFixed(2)}"><title>${name}: ${n}</title></circle>`;offset+=length;}
const riskDonut=`<div class="risk-donut" id="riskDonut"><svg viewBox="0 0 118 118" aria-hidden="true"><circle class="donut-track" cx="59" cy="59" r="47"/><g id="riskDonutSegments">${donutSegments}</g></svg><div class="donut-center" aria-hidden="true"><strong id="riskDonutValue">${levelTotal}</strong><span id="riskDonutLabel">jami topilma</span></div></div>`;
const findings=[['Kritik','critical','Ortiqcha administrator huquqi','DC-01','server','Ochiq'],['Yuqori','high','Antivirus faol emas','WS-118','devices','Ochiq'],['O‘rta','medium','Xavfsizlik yangilanishlari eskirgan','FILE-SRV','server','Jarayonda']];
const findingRows=findings.map(([level,cls,title,host,symbol,status],i)=>`<button class="finding-row${i===0?' selected':''}" role="row" onclick="openFinding(${i})" aria-label="${level}: ${title}. ${host}. Tafsilotlarni ochish"><span role="cell"><span class="severity ${cls}">${level}</span></span><span role="cell">${title}</span><span role="cell" class="device-cell">${icon(symbol)}${host}</span><span role="cell" class="finding-state${i===2?' in-progress':''}"><i></i>${status}</span>${icon('arrow')}</button>`).join('');
let css=read('src/styles.css')+'\n'+read('src/audit-workspace.css')+'\n'+read('src/desktop-runtime.css');
for(const [token,name] of [['REGULAR','Regular'],['SEMIBOLD','Semibold'],['BOLD','Bold']])css=css.replaceAll(`{{FONT_${token}}}`,data(`assets/fonts/OpenSans-${name}.woff`,'font/woff'));
let html=read('src/index.template.html');
for(const [key,value] of Object.entries({STYLES:css,ICONS:iconSource,AUDIT_ADAPTER:read('src/audit-adapter.js'),AUDIT_VIEW:read('src/audit-view.js'),APP:read('src/app.js'),NETWORK:network,RISK_BARS:riskBars,RISK_DONUT:riskDonut,FINDINGS_ROWS:findingRows,FONT_LICENSE:read('assets/fonts/OpenSans-LICENSE.txt')+'\n'+read('assets/fonts/Apache-2.0.txt')}))html=html.replaceAll(`{{${key}}}`,()=>value);
html=html.replace(/\{\{icon:([a-z]+)\}\}/g,(_,name)=>icon(name));
html=html.replace('</body>','<script>'+read('src/backend-client.js')+'</script>\n<script>'+read('src/desktop-runtime.js')+'</script>\n</body>');
if(/\{\{[A-Za-z_:]+\}\}/.test(html))throw new Error('Unresolved build token');
if(/<(?:script|link|img)[^>]+(?:src|href)=["']https?:\/\//.test(html))throw new Error('External runtime resource detected');
fs.writeFileSync(path.join(root,'index.html'),html);
console.log(`Built index.html (${Buffer.byteLength(html).toLocaleString()} bytes); all runtime assets are embedded.`);
