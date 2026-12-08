/* Crisp UI symbols and data geometry; the two 3D artworks are embedded PNGs. */
'use strict';
const iconPaths={
plus:'<path d="M12 3v18M3 12h18"/>',
clipboard:'<rect x="5" y="4" width="14" height="18" rx="2"/><rect x="8" y="1.5" width="8" height="5" rx="1.5"/><path d="M8 11h8M8 15h8M8 19h5"/>',
chart:'<path d="M5 21V10M12 21V3M19 21V7"/>',
warning:'<path d="M10.3 3.5a2 2 0 0 1 3.4 0l8.2 16A1.7 1.7 0 0 1 20.4 22H3.6a1.7 1.7 0 0 1-1.5-2.5Z"/><path d="M12 9v5m0 3v.2"/>',
checkcircle:'<circle cx="12" cy="12" r="10"/><path d="m6 12 4 4 8-8"/>',
router:'<rect x="2" y="15" width="20" height="7" rx="2"/><path d="M6 18.5h.1M10 18.5h.1M12 15V8M7 5a7 7 0 0 0 0 6m10-6a7 7 0 0 1 0 6M4 2a11 11 0 0 0 0 12M20 2a11 11 0 0 1 0 12"/>',
hierarchy:'<rect x="8" y="2" width="8" height="6" rx="1"/><rect x="1" y="17" width="8" height="6" rx="1"/><rect x="15" y="17" width="8" height="6" rx="1"/><path d="M12 8v5M5 17v-4h14v4"/>',
home:'<path d="m2 10 10-8 10 8M5 8v13h5v-7h4v7h5V8"/>',
devices:'<rect x="2.5" y="3.5" width="19" height="13" rx="1.4"/><path d="M12 17v4M7 21h10"/>',
laptop:'<rect x="4" y="3" width="16" height="12" rx="1.5"/><path d="m3 18-1 3h20l-1-3H3m6 0 1 1h4l1-1"/>',
server:'<rect x="3" y="2.5" width="18" height="8" rx="1.5"/><rect x="3" y="13.5" width="18" height="8" rx="1.5"/><path d="M6 6.5h.1M6 17.5h.1m7-11h1m3 0h1m-5 11h1m3 0h1"/>',
topology:'<circle cx="12" cy="3" r="2.5"/><circle cx="3" cy="17" r="2.5"/><circle cx="21" cy="17" r="2.5"/><path d="m10.7 5.2-6.3 9.5M13.3 5.2l6.3 9.5M6 18h12"/>',
network:'<circle cx="12" cy="12" r="2.8"/><circle cx="4" cy="4" r="2.7"/><circle cx="20" cy="4" r="2.7"/><circle cx="4" cy="20" r="2.7"/><circle cx="20" cy="20" r="2.7"/><path d="m6 6 4 4m4 4 4 4m-4-8 4-4M6 18l4-4"/>',
camera:'<path d="M3 3.5 21 8l-4.5 8L2 11V4zm14 12 2.5 1.5L23 10l-3-1M8 13v6l-5 3v-5"/>',
printer:'<path d="M6 7V2h12v5M6 18H2V9a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v9h-4M6 14h12v8H6zM5 10h2"/>',
play:'<path d="M7 3.5v17l14-8.5z"/>',
audit:'<path d="M7 3.5v17l14-8.5z"/>',
pause:'<path d="M8 4v16M16 4v16"/>',
stop:'<rect x="5" y="5" width="14" height="14" rx="2"/>',
calendar:'<rect x="3" y="5" width="18" height="16" rx="1"/><path d="M7 2v5M17 2v5M3 10h18"/>',
clock:'<circle cx="12" cy="12" r="9.5"/><path d="M12 5v7l5 3"/>',
history:'<circle cx="12" cy="12" r="9.5"/><path d="M12 5v7l5 3"/>',
shield:'<path d="M12 2c2 3 6 4 9 4v7c0 5-7 8-9 9-2-1-9-4-9-9V6c3 0 7-1 9-4Z"/><path d="m7.5 12 3 3 6-6"/>',
risk:'<path d="M2 22h21M4 19V12a1.5 1.5 0 0 1 3 0v7m3 0V7a1.5 1.5 0 0 1 3 0v12m3 0V3a1.5 1.5 0 0 1 3 0v16"/>',
check:'<path d="M7 3h8M3 7V4h3m12 0h3v3m0 6v8H3V9m5 2 4 4L22 5"/>',
checkmark:'<path d="m5 12 4.5 4.5L19 7"/>',
file:'<path d="M4 2h10l6 6v14H4zM14 2v7h6M8 13h8M8 17h8M8 6h2"/>',
settings:'<path d="m9 2 6 0 .8 3.2 2.3 1.3 3.2-.9 3 5.2-2.4 2.4v2.6l2.4 2.3-3 5.2-3.2-.8-2.3 1.3L15 27H9l-.8-3.2-2.3-1.3-3.2.8-3-5.2L2.1 16v-2.6L-.3 11l3-5.2 3.2.9 2.3-1.3Z" transform="translate(2 0) scale(.83)"/><circle cx="12" cy="12" r="4"/>',
refresh:'<path d="M21 3v7h-7M3 21v-7h7M20 9A8.5 8.5 0 0 0 4 6M4 15a8.5 8.5 0 0 0 16 3"/>',
download:'<path d="M12 2v14m-6-6 6 6 6-6M2 15v7h20v-7"/>',
expand:'<path d="M15 3h6v6m0-6-7 7M9 21H3v-6m0 6 7-7"/>',
layers:'<path d="m12 2 10 5-10 5L2 7zm-9 10 9 5 9-5M3 17l9 5 9-5"/>',
help:'<circle cx="12" cy="12" r="10"/><path d="M8.5 8a3.5 3.5 0 1 1 5 3.2c-1.5.8-1.5 2.8-1.5 2.8m0 3v.2"/>',
info:'<circle cx="12" cy="12" r="10"/><path d="M12 10v7m0-11v.2"/>',
chevron:'<path d="m5 9 7 7 7-7"/>',
arrow:'<path d="m9 5 7 7-7 7"/>',
close:'<path d="m5 5 14 14M19 5 5 19"/>',
key:'<path d="M20 3a6 6 0 0 0-8 8L3 20v2h4v-3h3v-3l3-3a6 6 0 0 0 7-10Zm-2 2v3h-3"/>',
building:'<path d="M3 22V9l6-2V3l6-2v21M9 7v15M15 9l6 2v11M1 22h22M5 12h1m-1 4h1m5-11h1m-1 4h1m-1 4h1m-1 4h1m6-4h1m-1 4h1"/>',
db:'<ellipse cx="12" cy="4" rx="9" ry="3"/><path d="M3 4v5c0 4 18 4 18 0V4M3 9v5c0 4 18 4 18 0V9M3 14v5c0 4 18 4 18 0v-5"/>',
bell:'<path d="M12 2v2M4 17h16l-2-4V9a6 6 0 0 0-12 0v4Zm5 3a3 3 0 0 0 6 0"/>',
search:'<circle cx="10" cy="10" r="7"/><path d="m15 15 7 7"/>',
more:'<circle cx="4" cy="12" r="1" fill="currentColor"/><circle cx="12" cy="12" r="1" fill="currentColor"/><circle cx="20" cy="12" r="1" fill="currentColor"/>',
menu:'<path d="M4 7h16M4 12h16M4 17h16"/>',
minus:'<path d="M4 12h16"/>',
window:'<rect x="4" y="4" width="16" height="16" rx=".5"/>',
bug:'<rect x="7" y="6" width="10" height="14" rx="5"/><path d="M9 6V3h6v3m-8 5H3m14 0h4M7 16l-4 3m14-3 4 3M7 8 4 5m13 3 3-3M12 10v6"/>',
up:'<path d="M12 21V4m-6 6 6-6 6 6"/>',
alert:'<path d="M10 2.8a2.3 2.3 0 0 1 4 0l9 17A2 2 0 0 1 21.2 23H2.8A2 2 0 0 1 1 19.8Z"/><path d="M12 7v7" fill="none" stroke="white" stroke-width="2.4"/><circle cx="12" cy="18" r="1.4" fill="white"/>',
notice:'<circle cx="12" cy="12" r="11"/><path d="M12 10v8" fill="none" stroke="#1e252e" stroke-width="2"/><circle cx="12" cy="6" r="1.2" fill="#1e252e"/>'
};
function icon(name,classes=''){return '<svg class="ico '+classes+'" viewBox="0 0 24 24" aria-hidden="true">'+(iconPaths[name]||iconPaths.devices)+'</svg>';}
function renderTopology(){return document.querySelector('#home .network-chart').outerHTML;}
function toggleFullscreen(){
 if(document.fullscreenElement){if(document.exitFullscreen)document.exitFullscreen();return;}
 const request=document.documentElement.requestFullscreen||document.documentElement.webkitRequestFullscreen;
 if(request){try{const p=request.call(document.documentElement);if(p&&p.catch)p.catch(()=>notify('Telefonda ikki barmoq bilan kattalashtiring.'));}catch(e){notify('Telefonda ikki barmoq bilan kattalashtiring.');}}
 else notify('Telefonda ikki barmoq bilan kattalashtiring yoki ekranni yon tomonga aylantiring.');
}
