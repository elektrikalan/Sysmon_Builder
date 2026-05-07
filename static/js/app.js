// ── Data ─────────────────────────────────────────────────────────────────────
const CONFIGURABLE = EVENTS.filter(e => e.configurable);

// ── State ────────────────────────────────────────────────────────────────────
const state = {
  events: {},
  global: { hash_algorithms:["MD5","SHA256","IMPHASH"], archive_directory:"Sysmon", check_revocation:false, dns_lookup:false },
  selectedId: null, category: "Tümü", search: "", editingIdx: null
};
CONFIGURABLE.forEach(e => { state.events[e.id] = {enabled:true, onmatch:"exclude", groupRelation:"or", rules:[]}; });

// ── Helpers ──────────────────────────────────────────────────────────────────
function $(s){ return document.getElementById(s); }
function escHtml(s){ const d=document.createElement('div'); d.textContent=s; return d.innerHTML; }

function toast(msg, dur=2200){
  const t=$("toast"); t.textContent=msg; t.classList.remove("hiding"); t.style.display="block";
  clearTimeout(t._tid);
  t._tid = setTimeout(()=>{ t.classList.add("hiding"); setTimeout(()=>{ t.style.display="none"; t.classList.remove("hiding"); },300); }, dur);
}

function updateStats(){
  const cfg=CONFIGURABLE.length, on=CONFIGURABLE.filter(e=>state.events[e.id]?.enabled).length;
  const rules=Object.values(state.events).reduce((s,e)=>s+e.rules.length,0);
  const hashes=state.global.hash_algorithms.length;
  $("stat-active").textContent=`${on}/${cfg}`; $("stat-rules").textContent=rules; $("stat-hash").textContent=hashes;
  $("sum-active").textContent=on; $("sum-disabled").textContent=cfg-on; $("sum-rules").textContent=rules;
  $("sum-hash").textContent=state.global.hash_algorithms.join(", ")||"—";
  $("sum-rev").textContent=state.global.check_revocation?"Evet":"Hayır";
}

function getEventObj(id){ return EVENTS.find(e=>e.id==id); }

// ── Row state sync ───────────────────────────────────────────────────────────
function syncRow(id){
  const s=state.events[id]; if(!s) return;
  const row=document.querySelector(`.ev-row[data-id="${id}"]`); if(!row) return;
  const tog=row.querySelector(".toggle");
  if(tog && !tog.classList.contains("lock")){
    tog.classList.toggle("on",s.enabled); tog.classList.toggle("off",!s.enabled);
    row.classList.toggle("disabled-row",!s.enabled);
  }
  row.querySelectorAll(".om-btn").forEach(b=>b.classList.toggle("active",b.dataset.val===s.onmatch));
  const badge=document.getElementById(`rules-badge-${id}`);
  if(badge){ if(s.rules.length>0){badge.textContent=`📌 ${s.rules.length} kural`;badge.style.display="inline";}else{badge.style.display="none";} }
}

// ── Detail Panel ─────────────────────────────────────────────────────────────
function showDetail(id){
  state.selectedId=id; state.editingIdx=null;
  const ev=getEventObj(id), s=state.events[id];
  document.querySelectorAll(".ev-row").forEach(r=>r.classList.toggle("selected",r.dataset.id==id));
  $("empty-state").style.display="none"; $("detail-content").style.display="block";
  $("det-id").textContent=`Event ID ${ev.id}`; $("det-name").textContent=ev.name;
  $("det-desc").textContent=ev.description; $("det-cat").textContent=ev.category;
  $("det-crit").style.display=ev.critical?"inline":"none";
  $("det-fields").innerHTML=ev.fields.map(f=>`<span class="field-chip" data-field="${escHtml(f)}">${escHtml(f)}</span>`).join("");
  // field chip click → populate rule field
  $("det-fields").querySelectorAll(".field-chip").forEach(chip=>{
    chip.addEventListener("click",()=>{ $("rf-field").value=chip.dataset.field; $("rf-val").focus(); });
  });
  const ctrl=$("det-controls"), rfPanel=$("rule-form-panel");
  if(ev.configurable && s){
    ctrl.style.display="flex"; rfPanel.style.display="block";
    const dt=$("det-toggle"); dt.classList.toggle("on",s.enabled); dt.classList.toggle("off",!s.enabled);
    $("det-om-exc").classList.toggle("active",s.onmatch==="exclude");
    $("det-om-inc").classList.toggle("active",s.onmatch==="include");
    $("det-gr-or").classList.toggle("active",s.groupRelation==="or");
    $("det-gr-and").classList.toggle("active",s.groupRelation==="and");
    const rf=$("rf-field");
    rf.innerHTML='<option value="">-- Alan Seç --</option>'+ev.fields.map(f=>`<option value="${escHtml(f)}">${escHtml(f)}</option>`).join("");
  } else { ctrl.style.display="none"; rfPanel.style.display="none"; }
  resetRuleForm(); renderRules(id);
}

function resetRuleForm(){
  state.editingIdx=null; $("rf-val").value=""; $("rf-field").selectedIndex=0;
  $("add-rule-btn").textContent="+ Ekle"; $("cancel-edit-btn").style.display="none";
}

function renderRules(id){
  const s=state.events[id]; if(!s) return;
  const panel=$("rules-list-panel"), list=$("rules-list"), title=$("rules-list-title");
  if(s.rules.length===0){ panel.style.display="none"; return; }
  panel.style.display="block"; title.textContent=`KURALLAR (${s.rules.length})`;
  list.innerHTML=s.rules.map((r,i)=>`
    <div class="rule-chip" data-idx="${i}">
      <span class="rc-num">${i+1}</span>
      <span class="rc-field">${escHtml(r.field)}</span>
      <span class="rc-cond">${escHtml(r.condition)}</span>
      <span class="rc-val">${escHtml(r.value)}</span>
      <div class="rc-actions">
        <button class="rc-edit" data-idx="${i}" title="Düzenle">✎</button>
        <button class="rc-del" data-idx="${i}" title="Sil">✕</button>
      </div>
    </div>`).join("");
  list.querySelectorAll(".rc-del").forEach(b=>{
    b.addEventListener("click",e=>{ e.stopPropagation(); s.rules.splice(+b.dataset.idx,1); renderRules(id); syncRow(id); updateStats(); });
  });
  list.querySelectorAll(".rc-edit").forEach(b=>{
    b.addEventListener("click",e=>{ e.stopPropagation(); editRule(+b.dataset.idx); });
  });
}

function editRule(idx){
  const s=state.events[state.selectedId]; if(!s) return;
  const r=s.rules[idx]; state.editingIdx=idx;
  $("rf-field").value=r.field; $("rf-cond").value=r.condition; $("rf-val").value=r.value;
  $("add-rule-btn").textContent="✓ Güncelle"; $("cancel-edit-btn").style.display="inline-block";
  $("rf-val").focus();
}

// ── Filter / Search ──────────────────────────────────────────────────────────
function applyFilters(){
  document.querySelectorAll(".ev-row").forEach(row=>{
    const cat=row.dataset.cat, name=row.dataset.name, desc=row.dataset.desc;
    const term=state.search.toLowerCase();
    const catOk=state.category==="Tümü"||cat===state.category;
    const srchOk=!term||name.includes(term)||desc.includes(term)||row.dataset.id.includes(term);
    row.style.display=(catOk&&srchOk)?"":"none";
  });
}

// ── XML Generation ───────────────────────────────────────────────────────────
function buildPayload(){
  const payload={global_config:{...state.global},events:{}};
  CONFIGURABLE.forEach(ev=>{
    const s=state.events[ev.id];
    payload.events[String(ev.id)]={enabled:s.enabled,onmatch:s.onmatch,groupRelation:s.groupRelation,rules:s.rules};
  });
  return payload;
}

async function generateXML(){
  try{
    const res=await fetch("/generate",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(buildPayload())});
    if(!res.ok) throw new Error(await res.text());
    return (await res.json()).xml;
  }catch(err){ toast("❌ Hata: "+err.message,4000); return null; }
}

function highlightXML(xml){
  return escHtml(xml)
    .replace(/(&lt;!--[\s\S]*?--&gt;)/g,'<span class="x-comment">$1</span>')
    .replace(/(&lt;\?xml.*?\?&gt;)/g,'<span class="x-decl">$1</span>')
    .replace(/(&lt;\/?[\w]+)/g,'<span class="x-tag">$1</span>')
    .replace(/([\w:]+)=&quot;([^&]*)&quot;/g,'<span class="x-attr">$1</span>=&quot;<span class="x-val">$2</span>&quot;');
}

async function showXML(){
  const xml=await generateXML(); if(!xml) return;
  const box=$("xml-box"), ph=$("xml-placeholder");
  box.innerHTML=highlightXML(xml); box.style.display="block"; ph.style.display="none";
  const lines=xml.split("\n").length, kb=(new Blob([xml]).size/1024).toFixed(1);
  $("xml-meta").textContent=`${lines} satır · ${kb} KB`;
  box.dataset.raw=xml; switchTab("output");
}

async function downloadXML(){
  try{
    const res=await fetch("/download",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(buildPayload())});
    if(!res.ok){toast("❌ İndirme hatası",3000);return;}
    const blob=await res.blob(), url=URL.createObjectURL(blob);
    const a=document.createElement("a"); a.href=url; a.download="sysmonconfig.xml"; a.click();
    URL.revokeObjectURL(url); toast("✓ sysmonconfig.xml indirildi");
  }catch(err){ toast("❌ "+err.message,3000); }
}

// ── Import/Export JSON ───────────────────────────────────────────────────────
function exportConfig(){
  const data={version:1,global:state.global,events:state.events};
  const blob=new Blob([JSON.stringify(data,null,2)],{type:"application/json"});
  const url=URL.createObjectURL(blob);
  const a=document.createElement("a"); a.href=url; a.download="sysmon-config-state.json"; a.click();
  URL.revokeObjectURL(url); toast("✓ Konfigürasyon dışa aktarıldı");
}

function importConfig(){
  const inp=document.createElement("input"); inp.type="file"; inp.accept=".json";
  inp.addEventListener("change",()=>{
    const f=inp.files[0]; if(!f) return;
    const reader=new FileReader();
    reader.onload=()=>{
      try{
        const data=JSON.parse(reader.result);
        if(data.global) Object.assign(state.global,data.global);
        if(data.events){
          Object.keys(data.events).forEach(k=>{
            if(state.events[k]) Object.assign(state.events[k],data.events[k]);
          });
        }
        // sync UI
        CONFIGURABLE.forEach(e=>syncRow(e.id));
        updateStats(); syncGlobalUI();
        if(state.selectedId) showDetail(state.selectedId);
        toast("✓ Konfigürasyon içe aktarıldı");
      }catch(err){ toast("❌ Geçersiz JSON dosyası",3000); }
    };
    reader.readAsText(f);
  });
  inp.click();
}

async function loadXMLData(xmlString){
  try{
    const res=await fetch("/api/import-xml",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({xml_content:xmlString})});
    const data=await res.json();
    if(!data.success){ toast("❌ "+data.message,4000); return; }
    
    // reset current state
    CONFIGURABLE.forEach(e => { state.events[e.id] = {enabled:false, onmatch:"exclude", groupRelation:"or", rules:[]}; });
    
    if(data.global_config) Object.assign(state.global,data.global_config);
    if(data.events){
      Object.keys(data.events).forEach(k=>{
        if(state.events[k]) Object.assign(state.events[k],data.events[k]);
      });
    }
    CONFIGURABLE.forEach(e=>syncRow(e.id));
    updateStats(); syncGlobalUI();
    if(state.selectedId) showDetail(state.selectedId);
    toast(`✓ XML yüklendi (${data.stats.configured_events} olay, ${data.stats.total_rules} kural)`);
  }catch(err){ toast("❌ XML okuma hatası",3000); }
}

function importXMLConfig(){
  const inp=document.createElement("input"); inp.type="file"; inp.accept=".xml";
  inp.addEventListener("change",()=>{
    const f=inp.files[0]; if(!f) return;
    const reader=new FileReader();
    reader.onload=()=>{ loadXMLData(reader.result); };
    reader.readAsText(f);
  });
  inp.click();
}

async function fetchCurrentConfig(){
  try{
    toast("📡 Mevcut config çekiliyor...");
    const res=await fetch("/api/current-config");
    const data=await res.json();
    if(!data.success){ toast("❌ "+(data.message||"Config alınamadı"), 4000); return; }
    
    // reset current state
    CONFIGURABLE.forEach(e => { state.events[e.id] = {enabled:false, onmatch:"exclude", groupRelation:"or", rules:[]}; });
    
    if(data.global_config) Object.assign(state.global,data.global_config);
    if(data.events){
      Object.keys(data.events).forEach(k=>{
        if(state.events[k]) Object.assign(state.events[k],data.events[k]);
      });
    }
    CONFIGURABLE.forEach(e=>syncRow(e.id));
    updateStats(); syncGlobalUI();
    if(state.selectedId) showDetail(state.selectedId);
    toast(`✓ Mevcut config yüklendi (${data.stats?.configured_events||0} olay, ${data.stats?.total_rules||0} kural)`);
  }catch(err){ toast("❌ Config çekme hatası",3000); }
}

function syncGlobalUI(){
  document.querySelectorAll(".hash-chip").forEach(chip=>{
    const active=state.global.hash_algorithms.includes(chip.dataset.hash);
    chip.classList.toggle("active",active);
    chip.querySelector("span").textContent=active?"◉":"○";
  });
  $("archive-dir").value=state.global.archive_directory;
  const rev=$("toggle-revocation"); rev.classList.toggle("on",state.global.check_revocation); rev.classList.toggle("off",!state.global.check_revocation);
  const dns=$("toggle-dnslookup"); dns.classList.toggle("on",state.global.dns_lookup); dns.classList.toggle("off",!state.global.dns_lookup);
}

// ── Presets ───────────────────────────────────────────────────────────────────
function applyPreset(preset){
  Object.entries(preset.rules).forEach(([eid,cfg])=>{
    const s=state.events[+eid]; if(!s) return;
    s.enabled=cfg.enabled; s.onmatch=cfg.onmatch;
    if(cfg.groupRelation) s.groupRelation=cfg.groupRelation;
    cfg.rules.forEach(r=>{
      const exists=s.rules.some(x=>x.field===r.field&&x.condition===r.condition&&x.value===r.value);
      if(!exists) s.rules.push({...r});
    });
    syncRow(+eid);
  });
  updateStats();
  if(state.selectedId) showDetail(state.selectedId);
  toast(`✓ "${preset.name}" preset uygulandı`);
}

// ── Tab Switch ───────────────────────────────────────────────────────────────
function switchTab(name){
  document.querySelectorAll(".tab-btn").forEach(b=>b.classList.toggle("active",b.dataset.tab===name));
  document.querySelectorAll(".tab-panel").forEach(p=>p.classList.toggle("active",p.id===`tab-${name}`));
}

// ── Theme ────────────────────────────────────────────────────────────────────
function toggleTheme(){
  const curr=document.documentElement.getAttribute("data-theme");
  const next=curr==="light"?"dark":"light";
  document.documentElement.setAttribute("data-theme",next);
  $("theme-icon").textContent=next==="light"?"☀️":"🌙";
  localStorage.setItem("sysmon-theme",next);
}

// ── Event Listeners ──────────────────────────────────────────────────────────
document.querySelectorAll(".tab-btn").forEach(b=>b.addEventListener("click",()=>switchTab(b.dataset.tab)));
$("gen-btn").addEventListener("click",showXML);
$("gen-btn2").addEventListener("click",showXML);
$("regen-btn").addEventListener("click",showXML);
$("copy-btn").addEventListener("click",()=>{
  const raw=$("xml-box").dataset.raw; if(!raw){toast("Önce XML oluşturun");return;}
  navigator.clipboard.writeText(raw).then(()=>toast("✓ Panoya kopyalandı"));
});
$("dl-btn").addEventListener("click",downloadXML);
$("export-btn").addEventListener("click",exportConfig);
$("import-btn").addEventListener("click",importConfig);
$("import-xml-btn").addEventListener("click",importXMLConfig);
$("current-config-btn").addEventListener("click",fetchCurrentConfig);
$("search").addEventListener("input",e=>{state.search=e.target.value;applyFilters();});
$("cat-filters").addEventListener("click",e=>{
  if(!e.target.classList.contains("cat-btn")) return;
  document.querySelectorAll(".cat-btn").forEach(b=>b.classList.remove("active"));
  e.target.classList.add("active"); state.category=e.target.dataset.cat; applyFilters();
});
$("enable-all").addEventListener("click",()=>{
  CONFIGURABLE.forEach(e=>{state.events[e.id].enabled=true;syncRow(e.id);});
  if(state.selectedId) showDetail(state.selectedId); updateStats();
});
$("disable-all").addEventListener("click",()=>{
  CONFIGURABLE.forEach(e=>{state.events[e.id].enabled=false;syncRow(e.id);});
  if(state.selectedId) showDetail(state.selectedId); updateStats();
});

// Row clicks (event delegation)
$("event-list").addEventListener("click",e=>{
  const tog=e.target.closest(".toggle:not(.lock)");
  if(tog&&tog.dataset.id){
    const id=+tog.dataset.id; state.events[id].enabled=!state.events[id].enabled;
    syncRow(id); if(state.selectedId==id) showDetail(id); updateStats(); return;
  }
  const om=e.target.closest(".om-btn");
  if(om&&om.dataset.id){
    const id=+om.dataset.id; state.events[id].onmatch=om.dataset.val; syncRow(id);
    if(state.selectedId==id){$("det-om-exc").classList.toggle("active",om.dataset.val==="exclude");$("det-om-inc").classList.toggle("active",om.dataset.val==="include");}
    return;
  }
  const row=e.target.closest(".ev-row"); if(row) showDetail(+row.dataset.id);
});

// Detail controls
$("det-toggle").addEventListener("click",()=>{
  if(!state.selectedId) return; const id=state.selectedId;
  state.events[id].enabled=!state.events[id].enabled; syncRow(id); showDetail(id); updateStats();
});
$("det-om-exc").addEventListener("click",()=>{
  if(!state.selectedId) return; state.events[state.selectedId].onmatch="exclude"; syncRow(state.selectedId);
  $("det-om-exc").classList.add("active"); $("det-om-inc").classList.remove("active");
});
$("det-om-inc").addEventListener("click",()=>{
  if(!state.selectedId) return; state.events[state.selectedId].onmatch="include"; syncRow(state.selectedId);
  $("det-om-inc").classList.add("active"); $("det-om-exc").classList.remove("active");
});
$("det-gr-or").addEventListener("click",()=>{
  if(!state.selectedId) return; state.events[state.selectedId].groupRelation="or";
  $("det-gr-or").classList.add("active"); $("det-gr-and").classList.remove("active");
});
$("det-gr-and").addEventListener("click",()=>{
  if(!state.selectedId) return; state.events[state.selectedId].groupRelation="and";
  $("det-gr-and").classList.add("active"); $("det-gr-or").classList.remove("active");
});

// Add/Edit rule
$("add-rule-btn").addEventListener("click",()=>{
  if(!state.selectedId) return;
  const field=$("rf-field").value, cond=$("rf-cond").value, val=$("rf-val").value.trim();
  if(!field||!val){toast("Alan ve değer zorunludur");return;}
  const s=state.events[state.selectedId];
  if(state.editingIdx!==null){
    s.rules[state.editingIdx]={field,condition:cond,value:val};
    toast("✓ Kural güncellendi");
  } else {
    s.rules.push({field,condition:cond,value:val});
    toast("✓ Kural eklendi");
  }
  resetRuleForm(); renderRules(state.selectedId); syncRow(state.selectedId); updateStats();
});
$("cancel-edit-btn").addEventListener("click",resetRuleForm);
$("rf-val").addEventListener("keydown",e=>{ if(e.key==="Enter") $("add-rule-btn").click(); });

// Hash chips
document.querySelectorAll(".hash-chip").forEach(chip=>{
  chip.addEventListener("click",()=>{
    const h=chip.dataset.hash, idx=state.global.hash_algorithms.indexOf(h);
    if(idx>=0) state.global.hash_algorithms.splice(idx,1); else state.global.hash_algorithms.push(h);
    chip.classList.toggle("active"); chip.querySelector("span").textContent=chip.classList.contains("active")?"◉":"○";
    updateStats();
  });
});
$("archive-dir").addEventListener("input",e=>{state.global.archive_directory=e.target.value;});
$("toggle-revocation").addEventListener("click",()=>{
  state.global.check_revocation=!state.global.check_revocation;
  const t=$("toggle-revocation"); t.classList.toggle("on",state.global.check_revocation); t.classList.toggle("off",!state.global.check_revocation);
  $("sum-rev").textContent=state.global.check_revocation?"Evet":"Hayır";
});
$("toggle-dnslookup").addEventListener("click",()=>{
  state.global.dns_lookup=!state.global.dns_lookup;
  const t=$("toggle-dnslookup"); t.classList.toggle("on",state.global.dns_lookup); t.classList.toggle("off",!state.global.dns_lookup);
});
$("theme-toggle").addEventListener("click",toggleTheme);

// ── Dynamic Presets ──
function renderPresets() {
  const grid = $("preset-grid");
  if(!grid) return;
  grid.innerHTML = PRESETS.map((p, i) => {
    let rulesHtml = '';
    if(p.rules) {
      rulesHtml += '<div class="preset-rules-preview">';
      Object.entries(p.rules).forEach(([eid, edata]) => {
         const evObj = getEventObj(eid) || {name: "Event " + eid};
         rulesHtml += `<div class="pr-ev"><span class="pr-ev-name">[ID:${eid}] ${evObj.name}</span> <span style="color:var(--text4);font-size:9px">(${edata.onmatch})</span></div>`;
         if(edata.rules && edata.rules.length > 0) {
             rulesHtml += `<ul class="pr-rule-list">`;
             const maxRulesToShow = 3;
             const rulesToShow = edata.rules.slice(0, maxRulesToShow);
             rulesToShow.forEach(r => {
                 rulesHtml += `<li><span style="color:var(--accent2)">${escHtml(r.field)}</span> <span style="color:var(--text4)">${escHtml(r.condition)}</span> <span style="color:var(--green)">${escHtml(r.value)}</span></li>`;
             });
             if(edata.rules.length > maxRulesToShow) {
                 rulesHtml += `<li style="color:var(--text5); font-style:italic">...ve ${edata.rules.length - maxRulesToShow} kural daha</li>`;
             }
             rulesHtml += `</ul>`;
         }
      });
      rulesHtml += '</div>';
    }

    return `
    <div class="preset-card" data-idx="${i}">
      <div class="preset-actions">
        <button class="pa-btn edit" data-idx="${i}" title="Düzenle">✏️</button>
        <button class="pa-btn del" data-idx="${i}" title="Sil">🗑️</button>
      </div>
      <div class="preset-card-body" data-idx="${i}">
        <div class="preset-name">${escHtml(p.name)}</div>
        <div class="preset-desc">${escHtml(p.description)}</div>
        <div class="preset-mitre">MITRE: ${escHtml(p.mitre)}</div>
        ${rulesHtml}
      </div>
    </div>
  `}).join("");
}

$("preset-grid")?.addEventListener("click", e => {
  const editBtn = e.target.closest('.pa-btn.edit');
  if(editBtn) {
    openPresetModal(+editBtn.dataset.idx);
    return;
  }
  const delBtn = e.target.closest('.pa-btn.del');
  if(delBtn) {
    deletePreset(+delBtn.dataset.idx);
    return;
  }
  const body = e.target.closest('.preset-card-body');
  if(body) {
    const idx = +body.dataset.idx;
    if(PRESETS[idx]) applyPreset(PRESETS[idx]);
  }
});

let editingPresetIdx = null;

$("open-preset-modal-btn")?.addEventListener("click", () => {
  editingPresetIdx = null;
  $("preset-name").value = "";
  $("preset-desc").value = "";
  $("preset-mitre").value = "";
  $("preset-modal-title").textContent = "YENİ PRESET KAYDET";
  $("preset-edit-options").style.display = "none";
  $("preset-modal").style.display = "flex";
});

function openPresetModal(idx) {
  const p = PRESETS[idx];
  if(!p) return;
  editingPresetIdx = idx;
  $("preset-name").value = p.name;
  $("preset-desc").value = p.description;
  $("preset-mitre").value = p.mitre;
  $("preset-update-rules").checked = false;
  $("preset-modal-title").textContent = "PRESET DÜZENLE";
  $("preset-edit-options").style.display = "block";
  $("preset-modal").style.display = "flex";
}

$("preset-modal-close")?.addEventListener("click", () => $("preset-modal").style.display = "none");
$("preset-modal-cancel")?.addEventListener("click", () => $("preset-modal").style.display = "none");

$("preset-modal-save")?.addEventListener("click", async () => {
  const name = $("preset-name").value.trim();
  const desc = $("preset-desc").value.trim();
  const mitre = $("preset-mitre").value.trim();
  
  if(!name) { toast("Preset adı zorunludur"); return; }
  
  let rulesToSave = null;
  if (editingPresetIdx === null || $("preset-update-rules").checked) {
      rulesToSave = {};
      CONFIGURABLE.forEach(ev => {
        const s = state.events[ev.id];
        if (s.enabled && s.rules.length > 0) {
            rulesToSave[ev.id] = {
                enabled: s.enabled,
                onmatch: s.onmatch,
                groupRelation: s.groupRelation,
                rules: JSON.parse(JSON.stringify(s.rules))
            };
        }
      });
      if(Object.keys(rulesToSave).length === 0) {
          toast("Aktif kural bulunamadı! Preset kaydetmek için kural ekleyin.", 3000);
          return;
      }
  } else {
      rulesToSave = PRESETS[editingPresetIdx].rules;
  }
  
  const payload = { name, description: desc, mitre, rules: rulesToSave };
  
  try {
      let url = "/api/presets";
      let method = "POST";
      if (editingPresetIdx !== null) {
          url += `/${editingPresetIdx}`;
          method = "PUT";
      }
      
      const res = await fetch(url, {
          method: method,
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify(payload)
      });
      const data = await res.json();
      if(data.success) {
          PRESETS = data.presets;
          renderPresets();
          $("preset-modal").style.display = "none";
          toast(`✓ Preset ${editingPresetIdx === null ? 'kaydedildi' : 'güncellendi'}`);
      } else {
          toast("❌ Hata: " + data.message);
      }
  } catch(err) {
      toast("❌ Bağlantı hatası");
  }
});

async function deletePreset(idx) {
    if(!confirm(`"${PRESETS[idx].name}" presetini silmek istediğinize emin misiniz?`)) return;
    try {
        const res = await fetch(`/api/presets/${idx}`, { method: "DELETE" });
        const data = await res.json();
        if(data.success) {
            PRESETS = data.presets;
            renderPresets();
            toast("✓ Preset silindi");
        }
    } catch(err) {
        toast("❌ Silme hatası");
    }
}

// ── Keyboard Shortcuts ───────────────────────────────────────────────────────
document.addEventListener("keydown",e=>{
  if(e.target.tagName==="INPUT"||e.target.tagName==="SELECT"||e.target.tagName==="TEXTAREA") return;
  if(e.ctrlKey&&e.key==="g"){e.preventDefault();showXML();}
  if(e.ctrlKey&&e.key==="s"){e.preventDefault();downloadXML();}
  if(e.ctrlKey&&e.key==="e"){e.preventDefault();exportConfig();}
  if(e.ctrlKey&&e.key==="i"){e.preventDefault();importConfig();}
  if(e.key==="Escape"){$("log-modal").style.display="none";}
  if(e.key==="ArrowDown"||e.key==="ArrowUp"){
    e.preventDefault();
    const rows=[...document.querySelectorAll(".ev-row")].filter(r=>r.style.display!=="none");
    if(!rows.length) return;
    let idx=rows.findIndex(r=>r.classList.contains("selected"));
    if(e.key==="ArrowDown") idx=Math.min(idx+1,rows.length-1); else idx=Math.max(idx-1,0);
    showDetail(+rows[idx].dataset.id); rows[idx].scrollIntoView({block:"nearest"});
  }
});

// ── Sysmon Log Viewer ────────────────────────────────────────────────────────
let logData = [];
let autoRefreshTimer = null;

async function checkSysmonStatus(){
  const badge=$("sysmon-status-badge");
  badge.textContent="Kontrol ediliyor..."; badge.className="badge badge-checking";
  try{
    const res=await fetch("/api/sysmon-status");
    const data=await res.json();
    if(data.installed && data.running){
      badge.textContent=`✓ Çalışıyor (${data.service||'Sysmon'})`;
      badge.className="badge badge-online";
    } else if(data.installed){
      badge.textContent="⏸ Kurulu ama çalışmıyor";
      badge.className="badge badge-offline";
    } else {
      badge.textContent="✗ Sysmon kurulu değil";
      badge.className="badge badge-offline";
    }
  }catch(err){
    badge.textContent="? Durum alınamadı";
    badge.className="badge badge-offline";
  }
}

async function fetchLogs(){
  const evFilter=$("log-event-filter").value;
  const maxEv=$("log-max-events").value;
  $("log-loading").style.display="block";
  $("log-empty").style.display="none";
  $("log-error").style.display="none";
  $("log-table-wrap").style.display="none";

  try{
    let url=`/api/logs?max_events=${maxEv}`;
    if(evFilter) url+=`&event_id=${evFilter}`;
    const res=await fetch(url);
    const data=await res.json();
    $("log-loading").style.display="none";

    if(!data.success){
      $("log-error").style.display="block";
      $("log-error-msg").textContent=data.message||"Bilinmeyen hata";
      return;
    }
    logData=data.logs||[];
    if(logData.length===0){
      $("log-empty").style.display="block";
      $("log-empty").innerHTML='<div style="font-size:28px;margin-bottom:12px">📭</div><div>Filtreye uygun log bulunamadı</div>';
      return;
    }
    renderLogs();
    toast(`✓ ${logData.length} log çekildi`);
  }catch(err){
    $("log-loading").style.display="none";
    $("log-error").style.display="block";
    $("log-error-msg").textContent="Bağlantı hatası: "+err.message;
  }
}

function renderLogs(){
  const search=($("log-search").value||"").toLowerCase();
  const tbody=$("log-tbody");
  const filtered=logData.filter(log=>{
    if(!search) return true;
    const ed=log.EventData||{};
    const text=JSON.stringify(ed).toLowerCase();
    return text.includes(search)||String(log.EventId).includes(search)||(log.TimeCreated||"").includes(search);
  });

  tbody.innerHTML=filtered.map((log,i)=>{
    const ed=log.EventData||{};
    const evObj=getEventObj(log.EventId);
    const evName=evObj?evObj.name:`Event ${log.EventId}`;
    const preview=getLogPreview(ed,log.EventId);
    return `<tr data-log-idx="${i}">
      <td class="log-id">${log.EventId}</td>
      <td class="log-time">${escHtml(log.TimeCreated||'—')}</td>
      <td class="log-event-name">${escHtml(evName)}</td>
      <td class="log-detail-preview">${escHtml(preview)}</td>
    </tr>`;
  }).join("");

  $("log-table-wrap").style.display="block";
  $("log-count-bar").style.display="flex";
  $("log-count-text").textContent=`Toplam: ${logData.length} log`;
  $("log-filtered-text").textContent=search?`Filtrelenen: ${filtered.length}`:"";

  // Click rows for detail
  tbody.querySelectorAll("tr").forEach(tr=>{
    tr.addEventListener("click",()=>{
      const idx=+tr.dataset.logIdx;
      const log=logData.filter(l=>{
        if(!search) return true;
        return JSON.stringify(l.EventData||{}).toLowerCase().includes(search)||String(l.EventId).includes(search);
      })[idx];
      if(log) showLogDetail(log);
    });
  });
}

function getLogPreview(ed, eid){
  // Show most relevant field based on event type
  if(ed.Image) return ed.Image + (ed.CommandLine ? " → "+ed.CommandLine.substring(0,80) : "");
  if(ed.TargetFilename) return ed.TargetFilename;
  if(ed.QueryName) return "DNS: "+ed.QueryName;
  if(ed.DestinationIp) return ed.DestinationIp+":"+ed.DestinationPort;
  if(ed.TargetObject) return ed.TargetObject;
  if(ed.PipeName) return "Pipe: "+ed.PipeName;
  const keys=Object.keys(ed);
  if(keys.length>0) return keys.slice(0,3).map(k=>k+"="+String(ed[k]).substring(0,30)).join(" | ");
  return "—";
}

function showLogDetail(log){
  const modal=$("log-modal");
  const body=$("log-modal-body");
  const evObj=getEventObj(log.EventId);
  $("log-modal-title").textContent=`LOG DETAYI — Event ${log.EventId}${evObj?" ("+evObj.name+")":""}`;

  let html=`<div class="log-modal-row"><span class="log-modal-key">Event ID</span><span class="log-modal-val">${log.EventId}</span></div>`;
  html+=`<div class="log-modal-row"><span class="log-modal-key">Zaman</span><span class="log-modal-val">${escHtml(log.TimeCreated||'—')}</span></div>`;
  html+=`<div class="log-modal-row"><span class="log-modal-key">Bilgisayar</span><span class="log-modal-val">${escHtml(log.Computer||'—')}</span></div>`;
  html+=`<div class="log-modal-row"><span class="log-modal-key">Seviye</span><span class="log-modal-val">${escHtml(log.Level||'—')}</span></div>`;

  const isConfigurable = evObj && evObj.configurable;
  const evFields = isConfigurable ? evObj.fields : [];

  const ed=log.EventData||{};
  Object.entries(ed).forEach(([k,v])=>{
    const vStr = String(v||'');
    let btnHtml = '';
    if(isConfigurable && evFields.includes(k) && vStr) {
        // Escaping for data attributes
        const safeK = escHtml(k);
        const safeV = escHtml(vStr);
        btnHtml = `<button class="log-add-btn" data-eid="${log.EventId}" data-key="${safeK}" data-val="${safeV}">➕ Ekle</button>`;
    }
    html+=`<div class="log-modal-row">
             <span class="log-modal-key">${escHtml(k)}</span>
             <span class="log-modal-val">${escHtml(vStr)}</span>
             ${btnHtml}
           </div>`;
  });

  body.innerHTML=html;
  modal.style.display="flex";
}

function toggleAutoRefresh(){
  const btn=$("auto-refresh-btn");
  if(autoRefreshTimer){
    clearInterval(autoRefreshTimer);
    autoRefreshTimer=null;
    btn.classList.remove("auto-active");
    btn.textContent="⏱ Oto";
    toast("Otomatik yenileme durduruldu");
  } else {
    fetchLogs();
    autoRefreshTimer=setInterval(fetchLogs, 15000);
    btn.classList.add("auto-active");
    btn.textContent="⏱ Aktif (15s)";
    toast("Otomatik yenileme başlatıldı (15 sn)");
  }
}

// Log event listeners
$("fetch-logs-btn").addEventListener("click",fetchLogs);
$("auto-refresh-btn").addEventListener("click",toggleAutoRefresh);
$("log-search").addEventListener("input",()=>{ if(logData.length) renderLogs(); });
$("log-modal-close").addEventListener("click",()=>{ $("log-modal").style.display="none"; });
$("log-modal").addEventListener("click",e=>{ 
  if(e.target===$("log-modal")) $("log-modal").style.display="none"; 
  
  const addBtn = e.target.closest('.log-add-btn');
  if(addBtn){
    const eid = +addBtn.dataset.eid;
    const key = addBtn.dataset.key;
    const val = addBtn.dataset.val;
    addRuleFromLog(eid, key, val);
  }
});

function addRuleFromLog(eid, field, value){
  const s = state.events[eid];
  if(!s) return;
  
  s.enabled = true;
  s.rules.push({field: field, condition: "is", value: value});
  const ruleIdx = s.rules.length - 1;
  
  $("log-modal").style.display = "none";
  switchTab("events");
  
  const row = document.querySelector(`.ev-row[data-id="${eid}"]`);
  if(row) {
      row.classList.remove("disabled-row");
      row.scrollIntoView({block: "center", behavior: "smooth"});
  }
  
  showDetail(eid);
  syncRow(eid);
  updateStats();
  
  // Auto-edit the newly added rule
  editRule(ruleIdx);
  
  toast("✓ Kural eklendi, lütfen kontrol edip güncelleyin", 3500);
}

// Check sysmon status when logs tab is opened
document.querySelectorAll(".tab-btn").forEach(b=>{
  b.addEventListener("click",()=>{ if(b.dataset.tab==="logs") checkSysmonStatus(); });
});

// ── Sidebar Resizer & Toggle ──────────────────────────────────────────────────
const resizer = $("event-resizer");
const sidebar = $("event-list-col");
const toggleBtn = $("floating-toggle-btn");

let isResizing = false;

if(resizer && sidebar && toggleBtn) {
    // Initial position
    toggleBtn.style.left = (sidebar.offsetWidth - 40) + "px";

    resizer.addEventListener("mousedown", (e) => {
        isResizing = true;
        resizer.classList.add("active");
        document.body.style.cursor = "col-resize";
        document.body.style.userSelect = "none";
    });

    document.addEventListener("mousemove", (e) => {
        if (!isResizing) return;
        const newWidth = e.clientX;
        if(newWidth > 200 && newWidth < 800) {
            sidebar.style.width = newWidth + "px";
            toggleBtn.style.left = (newWidth - 40) + "px";
        }
    });

    document.addEventListener("mouseup", () => {
        if(isResizing) {
            isResizing = false;
            resizer.classList.remove("active");
            document.body.style.cursor = "default";
            document.body.style.userSelect = "auto";
        }
    });
}

if(toggleBtn && sidebar) {
    toggleBtn.addEventListener("click", () => {
        sidebar.classList.toggle("collapsed");
        if(sidebar.classList.contains("collapsed")) {
            toggleBtn.textContent = "☰";
            toggleBtn.title = "Yan Paneli Aç";
            toggleBtn.style.left = "14px";
            toggleBtn.style.background = "var(--accent)";
            toggleBtn.style.color = "#fff";
        } else {
            toggleBtn.textContent = "◀";
            toggleBtn.title = "Yan Paneli Gizle";
            toggleBtn.style.left = (sidebar.offsetWidth - 40) + "px";
            toggleBtn.style.background = "";
            toggleBtn.style.color = "";
        }
    });
}

// ── Init ─────────────────────────────────────────────────────────────────────
(function init(){
  const saved=localStorage.getItem("sysmon-theme");
  if(saved){document.documentElement.setAttribute("data-theme",saved);$("theme-icon").textContent=saved==="light"?"☀️":"🌙";}
  updateStats();
  renderPresets();
})();

