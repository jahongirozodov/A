/* Live audit workspace. All network and audit data comes from the selected adapter. */
(function (host) {
  'use strict';
  var current = null, options = {}, selectedTab = 'devices', query = '', statusFilter = '';
  var selectedRun = null, announcement = '';
  var deviceLabels = {waiting:'Navbatda',checking:'Tekshirilmoqda',checked:'Tekshirildi',limited:'Cheklangan',unreachable:'Javob olinmadi'};
  var moduleLabels = {waiting:'Kutilmoqda',running:'Bajarilmoqda',complete:'Tugadi',limited:'Cheklangan'};
  function byId(id) { return document.getElementById(id); }
  function escape(value) { return String(value == null ? '' : value).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];}); }
  function glyph(name) { return typeof host.icon === 'function' ? host.icon(name) : ''; }
  function action(name,id) { return escape(name+'('+JSON.stringify(String(id))+')'); }
  function stamp(ms) { var seconds=Math.floor(Math.max(0,Number(ms)||0)/1000),hours=Math.floor(seconds/3600);return (hours?hours+':':'')+('0'+Math.floor(seconds/60)%60).slice(-2)+':'+('0'+seconds%60).slice(-2); }
  function text(id,value) { var el=byId(id); if(el && el.textContent!==String(value)) el.textContent=String(value); }
  function paint(id,html) {
    var el=byId(id); if(!el || el.innerHTML===html) return;
    var active=document.activeElement;
    var key=active && el.contains(active) && active.getAttribute('data-focus-key');
    var scroll=el.scrollTop;
    el.innerHTML=html;
    el.scrollTop=scroll;
    if(key) Array.prototype.some.call(el.querySelectorAll('[data-focus-key]'),function(button){
      if(button.getAttribute('data-focus-key')!==key) return false;
      button.focus({preventScroll:true}); return true;
    });
  }
  function severity(name) {
    var classes={'Kritik':'critical','Yuqori':'high','O‘rta':'medium','Past':'low'};
    return '<span class="severity '+(classes[name]||'low')+'">'+escape(name)+'</span>';
  }
  function deviceStatus(status) {
    if(options.offlineEvidence) return '<span class="audit-device-status"><i></i>Oflayn dalil</span>';
    var label=deviceLabels[status]||'Baholanmagan';
    var unfinished=options.outcome==='stopped'||options.outcome==='interrupted';
    if(status==='checking'&&options.paused)label='Pauzada';
    if((status==='checking'||status==='waiting')&&unfinished)label='Tekshirilmagan';
    return '<span class="audit-device-status '+escape(status)+'"><i></i>'+escape(label)+'</span>';
  }
  function matches(value) { return !query || String(value).toLocaleLowerCase().indexOf(query.toLocaleLowerCase())!==-1; }
  function real() { return !!(current && current.demo === false) || !!(options && options.mode === 'local'); }
  function getRows() {
    var all=current ? (selectedTab==='devices' ? current.devices : current.findings) : [];
    return all.filter(function(row){
      return (options.offlineEvidence||selectedTab!=='devices'||!statusFilter||row.status===statusFilter) &&
        matches([row.name,row.title,row.ip,row.type,row.device].join(' '));
    });
  }
  function deviceRows(rows) {
    return '<table class="audit-live-table"><thead><tr><th scope="col">Qurilma</th><th scope="col">IP manzil</th><th scope="col">Holat</th><th scope="col">Topilmalar</th></tr></thead><tbody>'+rows.map(function(d){
      var typeIcon={server:'server',workstation:'devices',network:'router',camera:'camera',printer:'printer'}[d.category]||'devices';
      return '<tr data-device-id="'+escape(d.id)+'"><td><button class="audit-device-button" data-focus-key="d:'+escape(d.id)+'" onclick="'+action('openAuditDevice',d.id)+'">'+glyph(typeIcon)+'<span><strong>'+escape(d.name)+'</strong><small>'+escape(d.type)+'</small></span></button></td><td class="audit-ip">'+escape(d.ip)+'</td><td>'+deviceStatus(d.status)+(d.coverageReason&&d.status!=='checked'&&!options.offlineEvidence?'<small class="audit-reason" title="'+escape(d.coverageReason)+'">'+escape(d.coverageReason)+'</small>':'')+'</td><td>'+(d.findings.length?'<button class="audit-finding-count" data-focus-key="f:'+escape(d.id)+'" onclick="'+action('openAuditDevice',d.id)+'">'+glyph('warning')+d.findings.length+'</button>':'<span class="audit-no-result">'+(d.status==='checked'?'0':'—')+'</span>')+'</td></tr>';
    }).join('')+'</tbody></table>';
  }
  function findingRows(rows) {
    return '<table class="audit-live-table audit-live-findings"><thead><tr><th scope="col">Daraja</th><th scope="col">Topilma</th><th scope="col">Qurilma</th></tr></thead><tbody>'+rows.map(function(f){
      return '<tr><td>'+severity(f.severity)+'</td><td><button class="audit-finding-button" data-focus-key="finding:'+escape(f.id)+'" onclick="'+action('openAuditFinding',f.id)+'">'+escape(f.title)+glyph('arrow')+'</button></td><td><strong>'+escape(f.device||'—')+'</strong><small>'+escape(f.ip||'')+'</small></td></tr>';
    }).join('')+'</tbody></table>';
  }
  function renderRows() {
    var rows=getRows(), hasFilters=!!query||(!options.offlineEvidence&&!!statusFilter);
    text('auditDeviceCount',current?current.devices.length:0);
    text('auditFindingCount',current?current.findings.length:0);
    var emptyTitle,emptyBody;
    if(!current){emptyTitle='Auditni boshlashga tayyor';emptyBody='Yangi auditni boshlang. Aniqlangan qurilmalar shu yerda ketma-ket paydo bo‘ladi.';}
    else if(hasFilters){emptyTitle='Mos yozuv topilmadi';emptyBody='Qidiruv matni yoki holat filtrini o‘zgartiring.';}
    else if(options.offlineEvidence&&selectedTab==='findings'){emptyTitle='Topilmalar yo‘q';emptyBody='Fayldagi nazorat dalillarini qurilma tafsilotlarida ko‘ring.';}
    else if(selectedTab==='findings'){emptyTitle='Hozircha topilma yo‘q';emptyBody=real()?'Olingan dalillarda topilma qayd etilmadi. Tekshirilmagan va cheklangan tekshiruvlarni qamrovda ko‘ring.':current.partial?'Tekshiruv davomida aniqlangan namunaviy topilmalar shu yerda chiqadi.':'Tanlangan namuna doirasida topilma qayd etilmadi. Bu haqiqiy xavfsizlik xulosasi emas.';}
    else{emptyTitle='Qurilmalar kutilmoqda';emptyBody=real()?'Tanlangan doirada javob bergan qurilmalar shu yerda paydo bo‘ladi. Javob yo‘qligi qurilma mavjud emasligini isbotlamaydi.':'Tayyorlik tekshiruvidan so‘ng tanlangan doiradagi namunaviy yozuvlar paydo bo‘ladi.';}
    paint('auditRows',rows.length?(selectedTab==='devices'?deviceRows(rows):findingRows(rows)):
      '<div class="audit-empty">'+glyph(selectedTab==='devices'?'devices':'shield')+'<h3>'+escape(emptyTitle)+'</h3><p>'+escape(emptyBody)+'</p></div>');
    var filters=byId('auditStatusFilter'); if(filters){filters.hidden=selectedTab!=='devices'||!!options.offlineEvidence;filters.value=statusFilter;}
    var tabs=byId('auditTabs');
    if(tabs) Array.prototype.forEach.call(tabs.querySelectorAll('[data-audit-tab]'),function(button){
      var active=button.getAttribute('data-audit-tab')===selectedTab;
      button.classList.toggle('active',active);button.setAttribute('aria-selected',String(active));button.setAttribute('tabindex',active?'0':'-1');
    });
    if(byId('auditRows'))byId('auditRows').setAttribute('aria-labelledby',selectedTab==='devices'?'auditDevicesTab':'auditFindingsTab');
    text('auditTableNote',options.offlineEvidence?'Fayldagi yozuvlar · jonli tekshiruv bajarilmagan':current?(real()?'Qamrov: ':'Namuna: ')+current.coverage.planned+' ta manzil · faqat shu audit natijalari':'Bir audit: aniqlash → tekshirish → natijalar');
  }
  function renderSteps(snapshot) {
    var phase=snapshot?snapshot.phase.index:-1;
    var steps=snapshot&&snapshot.source==='import'?['Faylni o‘qish','Format nazorati','Dalillarni ajratish','Saqlangan natija']:['Tayyorlik','Qurilmalar','Tekshiruvlar','Natijalar'];
    return steps.map(function(label,index){
      var cls=phase>index?'done':phase===index?'current':'';
      return '<div class="audit-step '+cls+'"'+(phase===index?' aria-current="step"':'')+'><span class="audit-step-symbol">'+(phase>index?glyph('checkmark'):index+1)+'</span><span>'+label+'</span></div>';
    }).join('');
  }
  function update(snapshot,context) {
    current=snapshot||null; options=context||{};
    if(!byId('auditOverview'))return;
    var coverage=current?current.coverage:{planned:0,discovered:0,checked:0,limited:0,unreachable:0,pending:0};
    var outcome=options.outcome||'ready';
    var status=options.paused?'Audit pauzada':outcome==='interrupted'?'Oldingi audit uzilgan':outcome==='stopped'?'Audit to‘xtatilgan':current?current.phase.label:'Auditni boshlashga tayyor';
    text('auditPhase',status);
    text('auditScope',current?(options.offlineEvidence?'Manba doirasi: ':'Qamrov: ')+current.scope:'IPv4 manzil, tarmoq yoki manzillar oralig‘i');
    var scopeNode=byId('auditScope'); if(scopeNode&&current)scopeNode.title=current.scope;
    var now='';
    if(current&&!options.offlineEvidence){
      var checking=current.devices.filter(function(d){return d.status==='checking';});
      var runningModule=current.modules.filter(function(m){return m.status==='running';})[0];
      if(options.running&&!options.paused){
        now=checking.length?'Hozir tekshirilmoqda: '+(checking[0].name||checking[0].ip)+(checking[0].name&&checking[0].ip&&checking[0].name!==checking[0].ip?' ('+checking[0].ip+')':'')+(checking.length>1?' va yana '+(checking.length-1)+' ta qurilma':''):runningModule?'Hozirgi bosqich: '+runningModule.label:'';
      }else if(current.complete){
        var worst=current.findings.filter(function(f){return f.severity==='Kritik';}).length;
        now='Yakun: '+coverage.discovered+' ta qurilmadan '+coverage.checked+' tasi tekshirildi, '+coverage.limited+' tasi cheklangan · '+current.findings.length+' ta topilma'+(worst?' ('+worst+' kritik)':'');
      }
    }
    text('auditNow',now); if(byId('auditNow'))byId('auditNow').hidden=!now;
    text('auditDuration',stamp(options.elapsed==null?(current?current.elapsedMs:0):options.elapsed));
    text('auditPct',(current?current.progress:0)+'%');
    var progress=byId('auditProgress');
    if(progress){progress.setAttribute('aria-valuenow',String(current?current.progress:0));progress.setAttribute('aria-valuetext',(current?current.progress:0)+'% — '+status);}
    if(byId('auditProgressFill'))byId('auditProgressFill').style.transform='scale('+(current?current.progress/100:0)+',1)';
    var pause=byId('auditPause'); if(pause){pause.hidden=!options.running;pause.innerHTML=glyph(options.paused?'play':'pause')+(options.paused?'Davom ettirish':'Pauza');}
    if(byId('auditStop'))byId('auditStop').hidden=!options.running;
    if(byId('auditStart'))byId('auditStart').hidden=!!options.running;
    if(byId('auditResults'))byId('auditResults').hidden=!current||!current.findings.length;
    if(byId('auditExport'))byId('auditExport').disabled=!current;
    text('auditSourceLabel',options.offlineEvidence?options.offlineEvidence+' · Import':real()?(current&&current.source==='import'?'Import qilingan dalil':options.viewingHistory?'Saqlangan audit':'Lokal tarmoq auditi'):options.viewingHistory?'Saqlangan demo':'Demo · 24 soniya');
    paint('auditSteps',renderSteps(current));
    var importedCount=current?current.devices.length:0;
    paint('auditCoverage',options.offlineEvidence?'<span class="coverage-item"><strong>'+importedCount+'</strong><span>Import yozuvlari</span></span>':[['discovered','Aniqlandi'],['checked','Tekshirildi'],['limited','Cheklangan'],['unreachable','Javob yo‘q'],['pending','Tugamagan']].map(function(item){
      return '<span class="coverage-item '+item[0]+'"><strong>'+coverage[item[0]]+'</strong><span>'+item[1]+'</span></span>';
    }).join(''));
    var modules=current?current.modules:[{id:'preflight',label:'Tayyorlik',status:'waiting'},{id:'discovery',label:'Qurilmalarni aniqlash',status:'waiting'},{id:'device-checks',label:'Qurilmalarni tekshirish',status:'waiting'},{id:'advanced-ad',label:'Kengaytirilgan AD',status:'waiting'},{id:'report',label:'Natijalarni jamlash',status:'waiting'}];
    paint('auditModules',!modules.length?'<li class="module-empty">'+(current&&current.source==='import'?'Import yozuvlari uchun jonli tekshiruv bosqichlari bajarilmagan.':'Tekshiruv bosqichlari qayd etilmagan.')+'</li>':modules.map(function(m){
      var waiting=m.status==='running'&&(outcome==='stopped'||outcome==='interrupted');
      var paused=m.status==='running'&&options.paused;
      return '<li title="'+escape(m.reason||m.label)+'"><span class="module-indicator '+escape(waiting?'waiting':m.status)+'">'+(m.status==='complete'?glyph('checkmark'):m.status==='limited'?glyph('minus'):'')+'</span><span class="module-name">'+escape(m.label)+'</span><small class="'+escape(m.status)+'">'+escape(waiting?'Tugamagan':paused?'Pauzada':moduleLabels[m.status]||'Baholanmagan')+'</small>'+(m.reason&&m.status!=='complete'?'<p class="module-reason">'+escape(m.reason)+'</p>':'')+'</li>';
    }).join(''));
    var events=current?current.events.slice(-30).reverse():[];
    paint('auditEvents',events.length?events.map(function(e){return '<li class="event-'+escape(e.type)+'"><time>'+stamp(e.atMs)+'</time><span>'+escape(e.message)+'</span></li>';}).join(''):'<li class="event-empty">Audit boshlangach, bajarilgan amallar shu yerda ko‘rinadi.</li>');
    text('auditEventCount',current?current.events.length:0);
    var notice=!current?'Haqiqiy tarmoqqa so‘rov yuborilmaydi.':outcome==='interrupted'?'Oldingi sessiya uzilgan. Qisman natijalar tiklandi.':outcome==='stopped'?'Audit to‘xtatilgan. Shu paytgacha olingan namuna natijalari saqlandi.':options.paused?'Jarayon pauzada. Qurilmalar va natijalar o‘zgarmaydi.':current.complete?'Namuna tugadi. Qamrov cheklovlari alohida ko‘rsatilgan.':'Namuna ma’lumotlari · haqiqiy qurilmalar tekshirilmaydi.';
    if(real()) notice=!current?'Auditni boshlash uchun doira va ruxsat muddatini kiriting.':current.persistenceWarning?current.persistenceWarning:outcome==='interrupted'?'Sessiya uzilgan. Saqlangan qisman dalillar tiklandi.':outcome==='stopped'?'Audit to‘xtatilgan. Olingan qisman dalillar saqlandi.':options.paused?'Audit pauzada. Yangi tekshiruvlar boshlanmaydi.':current.complete?'Audit yakunlandi. Tekshirilmagan va kirish cheklangan bandlar xavfsiz deb baholanmaydi.':'Faqat tasdiqlangan doirada, qurilma konfiguratsiyasini o‘zgartirmasdan tekshirilmoqda.';
    if(options.offlineEvidence&&!current.persistenceWarning)notice='Dalillar fayldan olindi. Jonli tekshiruv bajarilmadi va muvofiqlik baholanmadi.';
    if(options.storageAvailable===false)notice+=' Brauzer tarixni saqlay olmadi. Natijani Eksport orqali yuklab oling.';
    text('auditRunNote',notice);
    byId('auditOverview').classList.toggle('is-paused',!!options.paused);
    renderRows();
    var announcementText=status+'. '+(options.offlineEvidence?importedCount+' ta import yozuvi.':coverage.discovered+' ta qurilma, '+(current?current.findings.length:0)+' ta topilma.');
    if(announcement!==announcementText){announcement=announcementText;text('auditAnnouncement',announcementText);}
  }
  function markup(snapshot,context) {
    var id=snapshot?snapshot.auditId:null;
    if(id!==selectedRun){selectedRun=id;selectedTab='devices';query='';statusFilter='';announcement='';}
    current=snapshot||null;options=context||{};
    return '<div class="audit-workspace"><section class="panel audit-overview" id="auditOverview" aria-labelledby="auditPhase">'+
      '<div class="audit-overview-top"><div><h2 id="auditPhase">Audit jarayoni</h2><p id="auditScope"></p></div><div class="audit-runtime"><span id="auditSourceLabel">Demo · 24 soniya</span><strong id="auditDuration">00:00</strong></div></div>'+
      '<div class="audit-progress-line"><div id="auditProgress" class="progress" role="progressbar" aria-label="Audit jarayoni" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0"><span id="auditProgressFill"></span></div><strong id="auditPct">0%</strong></div><p id="auditNow" class="audit-now" hidden></p>'+
      '<div class="audit-steps" id="auditSteps"></div><div class="audit-overview-bottom"><div id="auditCoverage" class="audit-coverage"></div><div class="audit-actions">'+
      '<button id="auditPause" onclick="pauseAudit()">'+glyph('pause')+'Pauza</button><button id="auditStop" class="audit-stop" onclick="stopAudit()">To‘xtatish</button><button id="auditStart" class="primary" onclick="openAudit()">'+glyph('plus')+'Yangi audit</button><button id="auditResults" onclick="ARKONAuditView.setTab(\'findings\')">Topilmalar</button><button id="auditExport" onclick="exportCurrentAudit()">'+glyph('file')+'Eksport</button></div></div></section>'+
      '<div class="audit-grid"><section class="panel audit-results-panel" aria-label="Audit natijalari"><div class="audit-table-toolbar"><div id="auditTabs" class="audit-tabs" role="tablist" aria-label="Natija turi">'+
      '<button id="auditDevicesTab" role="tab" tabindex="0" aria-selected="true" aria-controls="auditRows" data-audit-tab="devices" onclick="ARKONAuditView.setTab(\'devices\')" onkeydown="ARKONAuditView.tabKey(event)">Qurilmalar <span id="auditDeviceCount">0</span></button><button id="auditFindingsTab" role="tab" tabindex="-1" aria-selected="false" aria-controls="auditRows" data-audit-tab="findings" onclick="ARKONAuditView.setTab(\'findings\')" onkeydown="ARKONAuditView.tabKey(event)">Topilmalar <span id="auditFindingCount">0</span></button></div>'+
      '<div class="audit-table-filters"><label class="sr-only" for="auditQuery">Qurilma yoki topilmani qidirish</label><input id="auditQuery" type="search" maxlength="150" placeholder="Nom yoki IP bo‘yicha" value="'+escape(query)+'" oninput="ARKONAuditView.setQuery(this.value)"><label class="sr-only" for="auditStatusFilter">Qurilma holati</label><select id="auditStatusFilter" onchange="ARKONAuditView.setFilter(this.value)"><option value="">Barcha holatlar</option><option value="checking">Tekshirilmoqda</option><option value="waiting">Navbatda</option><option value="checked">Tekshirildi</option><option value="limited">Cheklangan</option><option value="unreachable">Javob olinmadi</option></select></div></div>'+
      '<div id="auditRows" class="audit-rows" role="tabpanel" aria-labelledby="auditDevicesTab" tabindex="0"></div><div id="auditTableNote" class="audit-table-note"></div></section>'+
      '<aside class="panel audit-side"><h3>Tekshiruvlar</h3><ul id="auditModules" class="audit-modules"></ul><div class="audit-events-heading"><h3>Jarayon jurnali</h3><span id="auditEventCount">0</span></div><ol id="auditEvents" class="audit-events" aria-label="Oxirgi audit hodisalari" tabindex="0"></ol></aside></div>'+
      '<p id="auditRunNote" class="audit-run-note"></p><p id="auditAnnouncement" class="sr-only" role="status" aria-live="polite"></p></div>';
  }
  function setTab(tab) { if(tab===selectedTab||(tab!=='devices'&&tab!=='findings'))return; selectedTab=tab;query='';statusFilter='';if(byId('auditQuery'))byId('auditQuery').value='';if(byId('auditStatusFilter'))byId('auditStatusFilter').value='';renderRows(); }
  function setQuery(value) { query=String(value||'').slice(0,150);renderRows(); }
  function setFilter(value) { statusFilter=Object.prototype.hasOwnProperty.call(deviceLabels,value)?value:'';renderRows(); }
  function tabKey(event) {
    if(['ArrowLeft','ArrowRight','Home','End'].indexOf(event.key)===-1)return;
    event.preventDefault();
    setTab(event.key==='Home'?'devices':event.key==='End'?'findings':selectedTab==='devices'?'findings':'devices');
    var target=byId(selectedTab==='devices'?'auditDevicesTab':'auditFindingsTab');
    if(target)target.focus({preventScroll:true});
  }
  host.ARKONAuditView=Object.freeze({markup:markup,update:update,setTab:setTab,setQuery:setQuery,setFilter:setFilter,tabKey:tabKey});
})(window);
