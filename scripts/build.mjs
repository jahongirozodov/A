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
// Device types: a ranked bar list. It shows counts per observed type, never connections.
const typeMax=Math.max(...groups.map(g=>g.count));
let network='<div class="type-list" aria-label="Qurilma turlari">';
for(const n of groups)network+=`<button class="type-row" data-category="${n.category}" onclick="showDeviceGroup('${n.category}')" aria-label="${n.label.replace('<br>',' ')}: ${n.count}">${icon(n.icon)}<span>${n.label.replace('<br>',' ')}</span><span class="type-track" aria-hidden="true"><i style="width:${(n.count/typeMax*100).toFixed(1)}%"></i></span><strong>${n.count}</strong></button>`;
network+='</div>';
const levels=[['Kritik',12,'critical'],['Yuqori',36,'high'],['O‘rta',57,'medium'],['Past',62,'low']];
const levelTotal=levels.reduce((sum,[,n])=>sum+n,0);
const riskBars=levels.map(([name,n,cls])=>`<div class="risk-row" data-risk-key="${cls}"><span>${name}</span><span class="risk-track" role="img" aria-label="${name}: ${n} ta"><span class="risk-fill ${cls}" style="width:${(n/levelTotal*100).toFixed(1)}%"></span></span><strong>${n}</strong></div>`).join('');
// Circumference of r=62 is 389.56; segments keep a 2px gap so adjacent levels stay distinct.
const circumference=2*Math.PI*62;
let offset=0;
let donutSegments='';
for(const [name,n,cls] of levels){const length=n/levelTotal*circumference;donutSegments+=`<circle class="donut-segment ${cls}" data-risk-key="${cls}" cx="74" cy="74" r="62" style="stroke-dasharray:${Math.max(0,length-2).toFixed(2)} ${circumference.toFixed(2)};stroke-dashoffset:${(-offset).toFixed(2)}"><title>${name}: ${n}</title></circle>`;offset+=length;}
const riskDonut=`<div class="risk-donut" id="riskDonut"><svg viewBox="0 0 148 148" aria-hidden="true"><circle class="donut-track" cx="74" cy="74" r="62"/><g id="riskDonutSegments">${donutSegments}</g></svg><div class="donut-center" aria-hidden="true"><strong id="riskDonutValue">${levelTotal}</strong><span id="riskDonutLabel">jami topilma</span></div></div>`;
const findings=[['Kritik','critical','Ortiqcha administrator huquqi','DC-01','server','Ochiq'],['Yuqori','high','Antivirus faol emas','WS-118','devices','Ochiq'],['O‘rta','medium','Xavfsizlik yangilanishlari eskirgan','FILE-SRV','server','Jarayonda']];
const findingRows=findings.map(([level,cls,title,host,symbol,status],i)=>`<button class="finding-row${i===0?' selected':''}" role="row" onclick="openFinding(${i})" aria-label="${level}: ${title}. ${host}. Tafsilotlarni ochish"><span role="cell"><span class="severity ${cls}">${level}</span></span><span role="cell">${title}</span><span role="cell" class="device-cell">${icon(symbol)}${host}</span><span role="cell" class="finding-state${i===2?' in-progress':''}"><i></i>${status}</span>${icon('arrow')}</button>`).join('');
let css=read('src/styles.css')+'\n'+read('src/audit-workspace.css')+'\n'+read('src/desktop-runtime.css');
for(const w of [400,500,600,700])css=css.replaceAll(`{{FONT_INTER_${w}}}`,data(`assets/fonts/Inter-${w}.woff2`,'font/woff2'));
for(const w of [400,500])css=css.replaceAll(`{{FONT_MONO_${w}}}`,data(`assets/fonts/JetBrainsMono-${w}.woff2`,'font/woff2'));
let html=read('src/index.template.html');
for(const [key,value] of Object.entries({STYLES:css,ICONS:iconSource,AUDIT_ADAPTER:read('src/audit-adapter.js'),AUDIT_VIEW:read('src/audit-view.js'),APP:read('src/app.js'),NETWORK:network,RISK_BARS:riskBars,RISK_DONUT:riskDonut,FINDINGS_ROWS:findingRows,FONT_LICENSE:read('assets/fonts/Inter-LICENSE.txt')+'\n'+read('assets/fonts/JetBrainsMono-LICENSE.txt')}))html=html.replaceAll(`{{${key}}}`,()=>value);
html=html.replace(/\{\{icon:([a-z]+)\}\}/g,(_,name)=>icon(name));
html=html.replace('</body>','<script>'+read('src/backend-client.js')+'</script>\n<script>'+read('src/desktop-runtime.js')+'</script>\n</body>');
if(/\{\{[A-Za-z_:]+\}\}/.test(html))throw new Error('Unresolved build token');
if(/<(?:script|link|img)[^>]+(?:src|href)=["']https?:\/\//.test(html))throw new Error('External runtime resource detected');
fs.writeFileSync(path.join(root,'index.html'),html);
console.log(`Built index.html (${Buffer.byteLength(html).toLocaleString()} bytes); all runtime assets are embedded.`);
