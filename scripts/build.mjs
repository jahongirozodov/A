import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const read=p=>fs.readFileSync(path.join(root,p),'utf8');
const data=(p,mime)=>`data:${mime};base64,${fs.readFileSync(path.join(root,p)).toString('base64')}`;
const iconSource=read('src/icons.js');
const icons=Object.fromEntries([...iconSource.matchAll(/^([a-z]+):'([^']*)'[,\n]/gm)].map(m=>[m[1],m[2]]));
const icon=(name,cls='')=>`<svg class="ico ${cls}" viewBox="0 0 24 24" aria-hidden="true">${icons[name]||icons.devices}</svg>`;
// Demo home model: sample data only, clearly labelled in the footer. Rendered by the same
// Atlas module the runtime uses, so demo and real mode share one layout.
new Function(read('src/atlas.js'))();
const call=(fn,arg)=>` onclick="${fn}('${arg}')"`;
const demoGroups=[
  ['server','Serverlar',18,[3,5,4,2]],['workstation','Ishchi stansiyalar',147,[2,9,21,30]],
  ['network','Tarmoq qurilmalari',27,[1,3,5,6]],['camera','Kamera / NVR',14,[0,2,3,2]],['printer','Printer / IoT',48,[0,1,6,9]]
].map(([key,label,count,sev])=>({key,label,count,sev:[...sev,count-sev.reduce((a,b)=>a+b,0)],attrs:call('showDeviceGroup',key)}));
const prefixes={server:'SRV',workstation:'WS',network:'NET',camera:'CAM',printer:'PRN'};
const demoDevices=[];
for(const g of demoGroups){let i=0;g.devices=[];g.sev.forEach((n,worst)=>{for(let k=0;k<n;k++){i++;const d={name:`${prefixes[g.key]}-${String(i).padStart(3,'0')}`,ip:'',worst,attrs:call('showDeviceGroup',g.key)};demoDevices.push(d);g.devices.push(d);}});}
demoDevices.sort((a,b)=>a.worst-b.worst);
const demoTotal=demoGroups.reduce((n,g)=>n+g.count,0);
for(const g of demoGroups)g.summary=`${g.count} ta qurilma · ${g.count-g.sev[4]} tasida topilma bor`;
const atlas=globalThis.ARKONAtlas.render({
  eyebrow:'Namunaviy tashkilot · 192.168.0.0/24',badge:'Namunaviy ma’lumotlar',source:{label:'Tekshiruv',count:demoTotal},groups:demoGroups,
  chips:[`${demoTotal} ta qurilma`,'5 xil tur','1 ta quyi tarmoq'],coverage:{percent:93,note:'254 ta manzildan 236 tasi tekshirildi'},
  kpi:{active:167,note:'12 tasi kritik',sev:[12,36,57,62],attrs:call('navigate','risk'),stats:[
    {kind:'devices',value:demoTotal,label:'Qurilmalar',note:'5 xil tur',attrs:call('showDeviceGroup','')},{kind:'checked',value:236,label:'Tekshirilgan',note:'18 ta qurilma to‘liq tekshirilmadi',attrs:call('navigate','history')},
    {kind:'coverage',value:'93%',percent:93,label:'Qamrov',note:'254 ta manzildan 236 tasi tekshirildi',attrs:call('navigate','history')},{kind:'compliance',value:'82%',percent:82,label:'Talablarga moslik',note:'164 ta mos · 36 ta zid',attrs:call('navigate','compliance')}]},
  queue:[['Ortiqcha administrator huquqi','DC-01',0],['Antivirus faol emas','WS-118',1],['Xavfsizlik yangilanishlari eskirgan','FILE-SRV',2]].map(([title,meta,sev],i)=>({title,meta,sev,attrs:` onclick="openFinding(${i})"`})),
  heat:{devices:demoDevices},
  steps:[{label:'Qurilmalar ro‘yxati',note:`${demoTotal} ta qurilma`,state:'done'},{label:'Tarmoqni tekshirish',note:'93% qamrov bilan yakunlangan',state:'done'},
    {label:'Topilmalarni ko‘rib chiqish',note:'167 tasi hali ko‘rilmagan',state:'current',attrs:call('navigate','findings')},{label:'Hisobot tayyorlash',note:'Topilmalar ko‘rib chiqilgach',state:'todo',attrs:call('navigate','reports')}],
  todo:[{title:'12 ta kritik topilma',text:'Eng avval shularni hal qiling',attrs:call('navigate','risk')},{title:'18 ta qurilma to‘liq tekshirilmadi',text:'Sababini tekshiruv tafsilotida ko‘ring',attrs:call('navigate','history')},{title:'Hisobot tayyorlash',text:'Texnik yoki rahbariyat uchun',attrs:call('navigate','reports')}],
  types:demoGroups.map(g=>({label:g.label,count:g.count,sev:g.sev,summary:`${g.count-g.sev[4]} tasida topilma bor`,attrs:g.attrs})),
  risky:[['DC-01','Server · 4 ta topilma',[2,1,1,0],4,0],['FILE-SRV','Server · 3 ta topilma',[1,1,1,0],3,0],['WS-118','Ishchi stansiya · 3 ta topilma',[0,2,1,0],3,1],['CORE-SW1','Tarmoq qurilmasi · 2 ta topilma',[1,0,1,0],2,0],['NVR-01','Kamera / NVR · 2 ta topilma',[0,1,1,0],2,1]].map(([name,meta,sev,count,worst])=>({name,meta,sev,count,worst,attrs:call('navigate','devices')}))
});
// Earlier sample audits (the same records app.js lists on the Auditlar page), labelled as sample data like the rest.
atlas.atlasRecent=[['192.168.1.0/24','06.12.2026 10:21','Yakunlangan','complete'],['192.168.0.0/24','05.12.2026 15:37','To‘xtatilgan','stopped']].map(([scope,started,label,cls])=>
  `<button type="button" class="recent-row" onclick="navigate('history')"><span><strong class="runtime-ellipsis">${scope}</strong><small>Namunaviy audit · ${started}</small></span><span class="status-badge ${cls}">${label}</span></button>`).join('');
const atlasTokens=Object.fromEntries(Object.entries(atlas).map(([key,value])=>[key.replace(/^atlas/,'ATLAS_').toUpperCase(),value]));
let css=read('src/styles.css')+'\n'+read('src/audit-workspace.css')+'\n'+read('src/desktop-runtime.css');
for(const w of [400,500,600,700])css=css.replaceAll(`{{FONT_INTER_${w}}}`,data(`assets/fonts/Inter-${w}.woff2`,'font/woff2'));
for(const w of [600,700])css=css.replaceAll(`{{FONT_DISPLAY_${w}}}`,data(`assets/fonts/Rajdhani-${w}.woff2`,'font/woff2'));
for(const w of [400,500])css=css.replaceAll(`{{FONT_MONO_${w}}}`,data(`assets/fonts/JetBrainsMono-${w}.woff2`,'font/woff2'));
// Cyrillic (ru): bundled Open Sans woff, referenced from three @font-face rules limited to the Cyrillic range
for(const [w,file] of [[400,'Regular'],[600,'Semibold'],[700,'Bold']])css=css.replaceAll(`{{FONT_CYR_${w}}}`,data(`assets/fonts/OpenSans-${file}.woff`,'font/woff'));
let html=read('src/index.template.html');
for(const [key,value] of Object.entries({STYLES:css,ICONS:iconSource,I18N:read('src/i18n.js'),I18N_RU:read('src/i18n-ru.js'),AUDIT_ADAPTER:read('src/audit-adapter.js'),AUDIT_VIEW:read('src/audit-view.js'),APP:read('src/app.js'),ATLAS:read('src/atlas.js'),...atlasTokens,FONT_LICENSE:read('assets/fonts/Inter-LICENSE.txt')+'\n'+read('assets/fonts/JetBrainsMono-LICENSE.txt')+'\n'+read('assets/fonts/Rajdhani-LICENSE.txt')+'\n'+read('assets/fonts/OpenSans-LICENSE.txt')}))html=html.replaceAll(`{{${key}}}`,()=>value);
html=html.replace(/\{\{icon:([a-z]+)\}\}/g,(_,name)=>icon(name));
html=html.replace('</body>','<script>'+read('src/backend-client.js')+'</script>\n<script>'+read('src/settings-panels.js')+'</script>\n<script>'+read('src/report-panels.js')+'</script>\n<script>'+read('src/topology-panels.js')+'</script>\n<script>'+read('src/inventory-panels.js')+'</script>\n<script>'+read('src/direction-panels.js')+'</script>\n<script>'+read('src/desktop-runtime.js')+'</script>\n</body>');
if(/\{\{[A-Za-z_:]+\}\}/.test(html))throw new Error('Unresolved build token');
if(/<(?:script|link|img)[^>]+(?:src|href)=["']https?:\/\//.test(html))throw new Error('External runtime resource detected');
fs.writeFileSync(path.join(root,'index.html'),html);
console.log(`Built index.html (${Buffer.byteLength(html).toLocaleString()} bytes); all runtime assets are embedded.`);
