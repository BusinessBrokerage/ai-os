(function () {
  const CATEGORY_LABELS = {
    base_os: 'Base OS',
    kernel: 'Speed & Kernel',
    inference: 'AI Engine',
    engine: 'Core Brain',
    hud: 'Desktop Look',
    voice: 'Offline Voice',
    security: 'Safety Shield',
    custom_repo: 'Custom Layer',
  };

  const FRIENDLY_FIT = {
    FITS_INTERNAL: ['Fits Your PC', 'ok'],
    FITS_EXTERNAL: ['Fits (Ext. Monitor)', 'ok'],
    FITS_CPU_ONLY: ['CPU Only (0 GPU)', 'ok'],
    GATED_RAM: ['Needs 24 GB RAM', 'warn'],
    OVER_VRAM_CAP: ['Too Large for GPU', 'bad'],
  };

  const PRESETS = {
    gaming: {
      label: 'Gaming & Daily AI Laptop',
      enable: ['base-bazzite', 'kernel-sched-ext', 'inference-llamacpp', 'engine-ai-osd', 'hud-hyprland', 'hud-quickshell', 'voice-sherpa-kokoro', 'security-openshell'],
      disable: ['diag-linux-mcp', 'lab-gpu-ext'],
    },
    battery: {
      label: 'Lightweight Battery OS',
      enable: ['base-bazzite', 'kernel-sched-ext', 'engine-ai-osd', 'voice-sherpa-kokoro', 'security-openshell'],
      disable: ['inference-llamacpp', 'hud-hyprland', 'hud-quickshell', 'diag-linux-mcp', 'lab-gpu-ext'],
    },
    workstation: {
      label: 'Heavy Research Workstation',
      enable: ['base-bazzite', 'kernel-sched-ext', 'inference-llamacpp', 'engine-ai-osd', 'hud-hyprland', 'hud-quickshell', 'voice-sherpa-kokoro', 'security-openshell', 'diag-linux-mcp'],
      disable: ['lab-gpu-ext'],
    },
  };

  const CI_ICON = {
    success: '✓',
    failure: '✗',
    cancelled: '⊘',
    skipped: '–',
    in_progress: '⏳',
    queued: '○',
    waiting: '○',
  };

  const CI_STEP_INFO = {
    'Build and push bootc OCI image with GHA layer cache':
      'Running 3 stages: (1) Rust engine (ai-osd / ai-hw-probe / ai-ctl) → (2) llama.cpp CUDA sm_86 + AVX-512 VNNI → (3) bazzite-nvidia-open + bootc container lint → push to ghcr.io.',
    'Free GitHub runner disk space for bootc build':
      'Removing unused runner toolchains so CUDA + Bazzite layers fit safely.',
    'Sign pushed image digest (keyless OIDC)':
      'Signing the published OCI digest with Sigstore Cosign.',
  };

  let currentStep = 1;
  let activeProfile = 'default';
  let proMode = false;
  let activeJobId = null;
  let activeSSE = null;
  let kbFilter = 'all';
  let kbCache = null;
  let ciPollEnabled = true;
  let ciPollTimer = null;
  let autoScannedThisSession = false;

  const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  async function api(url, body) {
    const opts = body !== undefined
      ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }
      : {};
    const res = await fetch(url, opts);
    return res.json();
  }

  let toastTimer = null;
  function toast(msg) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add('hidden'), 3200);
  }

  function fmtDur(sec) {
    if (sec === null || sec === undefined || Number.isNaN(Number(sec))) return '';
    const s = Math.max(0, Math.floor(Number(sec)));
    const m = Math.floor(s / 60);
    const r = s % 60;
    return `${String(m).padStart(2, '0')}:${String(r).padStart(2, '0')}`;
  }

  function applyProVisibility() {
    document.querySelectorAll('.pro-only').forEach((el) => {
      el.classList.toggle('hidden', !proMode);
    });
    if (proMode) loadTasks();
  }

  document.getElementById('pro-toggle').addEventListener('change', (ev) => {
    proMode = ev.target.checked;
    applyProVisibility();
    loadLayers();
    toast(proMode ? 'Pro Mode ON — advanced controls visible' : 'Guided Mode — clean layout');
  });

  function gotoStep(n) {
    currentStep = Math.max(1, Math.min(4, Number(n)));
    document.querySelectorAll('.step-pill').forEach((b) => {
      const s = Number(b.dataset.step);
      b.classList.toggle('active', s === currentStep);
      b.classList.toggle('done', s < currentStep);
    });
    document.querySelectorAll('.wizard-step').forEach((sec) => {
      sec.classList.toggle('active', sec.id === `step-${currentStep}`);
    });
    if (currentStep === 1) loadLayers();
    if (currentStep === 2) loadModels();
    if (currentStep === 3) {
      loadKnowledge();
      loadResearch();
    }
    if (currentStep === 4) {
      loadCiStatus();
      if (proMode) loadTasks();
    }
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  document.getElementById('stepper').addEventListener('click', (ev) => {
    const btn = ev.target.closest('button[data-step]');
    if (btn) gotoStep(btn.dataset.step);
  });
  document.body.addEventListener('click', (ev) => {
    const go = ev.target.closest('button[data-goto]');
    if (go) gotoStep(go.dataset.goto);
    const cp = ev.target.closest('button[data-copy]');
    if (cp) {
      const src = document.getElementById(cp.dataset.copy);
      if (src && navigator.clipboard) {
        navigator.clipboard.writeText(src.textContent.trim()).then(() => toast('Copied command!'));
      }
    }
  });

  /* --- Overview & Mission Control Top Bar --- */
  async function loadOverview() {
    const data = await api('/api/overview');
    const sel = document.getElementById('profile-select');
    sel.innerHTML = (data.profiles || ['default']).map(
      (p) => `<option value="${esc(p)}" ${p === activeProfile ? 'selected' : ''}>${esc(p)}</option>`
    ).join('');

    const aiPill = document.getElementById('ai-pill');
    aiPill.textContent = data.health.healthy
      ? `Local AI: ${data.model}`
      : 'Local AI: Standby';
    aiPill.className = 'pill ' + (data.health.healthy ? 'ok' : '');
    const footAi = document.getElementById('foot-ai');
    if (footAi) footAi.textContent = aiPill.textContent;
    const footProf = document.getElementById('foot-profile');
    if (footProf) footProf.textContent = `Profile: ${activeProfile}`;

    const h = data.host;
    const ramGb = Math.round(h.ram_mb / 1024);
    const vramGb = (h.vram_mb / 1024).toFixed(1).replace(/\.0$/, '');
    document.getElementById('top-hw-pill').textContent = `${ramGb} GB RAM • ${vramGb} GB GPU`;
    document.getElementById('top-hw-pill').className = 'pill info';
    document.querySelector('.pc-title').textContent = `Your PC: ${ramGb} GB RAM • ${h.cpu_threads} threads • ${vramGb} GB GPU (${h.gpu_name})`;
    document.getElementById('pc-chips').innerHTML = [
      `${ramGb >= 16 ? '✓' : '•'} ${ramGb >= 16 ? 'Ready for AI-OS' : 'Use Battery OS preset'}`,
      '0 MB GPU while designing',
    ].map((t) => `<span class="chip ok">${esc(t)}</span>`).join('');

    document.getElementById('toolchain-chips').innerHTML = Object.entries(h.tools || {})
      .map(([name, ok]) => `<span class="chip ${ok ? 'ok' : ''}">${ok ? '✓' : '○'} ${esc(name)}</span>`).join('');

    const epEl = document.getElementById('set-endpoint');
    const modEl = document.getElementById('set-model');
    if (epEl && !epEl.matches(':focus')) epEl.value = (data.endpoint || '').replace(/^https?:\/\//, '');
    if (modEl && !modEl.matches(':focus')) modEl.value = data.model || '';
  }

  document.getElementById('profile-select').addEventListener('change', (ev) => {
    activeProfile = ev.target.value;
    toast(`Switched to OS profile: ${activeProfile}`);
    loadLayers();
    if (currentStep === 3) {
      loadKnowledge();
      loadResearch();
    }
  });

  document.getElementById('btn-new-profile').addEventListener('click', async () => {
    const name = prompt('Name your new AI-OS (lowercase letters, numbers, - or _):');
    if (!name) return;
    const res = await api('/api/profiles', { name, base_profile: activeProfile });
    if (res.ok) {
      activeProfile = res.profile;
      await loadOverview();
      await loadLayers();
      toast(`Created OS profile: ${res.profile}`);
    } else {
      toast(res.error || 'Could not create OS profile');
    }
  });

  document.getElementById('preset-grid').addEventListener('click', async (ev) => {
    const card = ev.target.closest('.preset-card');
    if (!card) return;
    const preset = PRESETS[card.dataset.preset];
    if (!preset) return;
    document.querySelectorAll('.preset-card').forEach((c) => c.classList.toggle('active', c === card));
    const current = await api(`/api/layers?profile=${encodeURIComponent(activeProfile)}`);
    const existingIds = new Set((current.layers || []).map((l) => l.id));
    const ops = [];
    for (const id of preset.enable) {
      if (existingIds.has(id)) ops.push(api('/api/layers/toggle', { profile: activeProfile, layer_id: id, enabled: true }));
    }
    for (const id of preset.disable) {
      if (existingIds.has(id)) ops.push(api('/api/layers/toggle', { profile: activeProfile, layer_id: id, enabled: false }));
    }
    await Promise.all(ops);
    await loadLayers();
    toast(`Applied "${preset.label}" blueprint`);
  });

  document.getElementById('settings-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const f = new FormData(ev.target);
    const res = await api('/api/settings', { endpoint: f.get('endpoint'), model: f.get('model') });
    document.getElementById('settings-status').textContent = res.ok
      ? `Saved local AI endpoint (${res.model})`
      : `Error: ${res.error}`;
    await loadOverview();
  });

  document.getElementById('btn-autodetect-ai').addEventListener('click', async (ev) => {
    ev.target.disabled = true;
    try {
      const res = await api('/api/settings/autodetect', {});
      document.getElementById('settings-status').textContent = res.healthy
        ? `Connected to active local AI: ${res.model}`
        : `No local AI running yet (defaulted to ${res.model})`;
      toast(res.healthy ? `Connected to ${res.model}` : 'No local AI server detected');
      await loadOverview();
    } finally {
      ev.target.disabled = false;
    }
  });

  /* --- Step 1: Layers --- */
  document.getElementById('btn-toggle-custom-layer').addEventListener('click', () => {
    document.getElementById('custom-layer-drawer').classList.toggle('hidden');
  });

  async function loadLayers() {
    const data = await api(`/api/layers?profile=${encodeURIComponent(activeProfile)}`);
    const warns = data.warnings || [];
    document.getElementById('layer-warnings').innerHTML = warns.map(
      (w) => `<div class="alert ${w.severity === 'error' ? 'error' : ''}">${esc(w.message)}</div>`
    ).join('');

    const layers = data.layers || [];
    const onCount = layers.filter((l) => l.enabled).length;
    document.getElementById('layers-count-hint').textContent = `${onCount} of ${layers.length} installed`;

    document.getElementById('layers-grid').innerHTML = layers.map((l) => {
      const cat = CATEGORY_LABELS[l.category] || l.category;
      const labWarn = l.risk_level === 'lab_warning';
      return `
        <div class="layer-card ${l.enabled ? 'on' : 'off'} ${labWarn && l.enabled ? 'warn' : ''}">
          <div class="layer-top">
            <div>
              <div class="layer-name">${esc(l.name)}</div>
              <span class="layer-cat">${esc(cat)}${labWarn ? ' • Experimental' : ''}</span>
            </div>
            <label class="layer-toggle">
              <input type="checkbox" data-toggle-id="${esc(l.id)}" ${l.enabled ? 'checked' : ''} />
              <span class="track"></span>
              <span>${l.enabled ? 'ON' : 'OFF'}</span>
            </label>
          </div>
          <p class="layer-desc">${esc(l.compatibility_notes || 'Custom Git repository layer.')}</p>
          ${proMode ? `<input data-ref-id="${esc(l.id)}" value="${esc(l.ref)}" placeholder="branch/tag/sha" />` : ''}
        </div>`;
    }).join('');
  }

  document.getElementById('layers-grid').addEventListener('change', async (ev) => {
    if (ev.target.dataset.toggleId) {
      await api('/api/layers/toggle', { profile: activeProfile, layer_id: ev.target.dataset.toggleId, enabled: ev.target.checked });
      await loadLayers();
    } else if (ev.target.dataset.refId) {
      await api('/api/layers/toggle', { profile: activeProfile, layer_id: ev.target.dataset.refId, ref: ev.target.value });
      await loadLayers();
    }
  });

  document.getElementById('add-layer-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const f = new FormData(ev.target);
    const res = await api('/api/layers/add', {
      profile: activeProfile, id: f.get('id'), name: f.get('name'),
      category: f.get('category'), repo_url: f.get('repo_url'), ref: f.get('ref'),
    });
    if (res.ok) {
      ev.target.reset();
      document.getElementById('custom-layer-drawer').classList.add('hidden');
      await loadLayers();
      toast('Added custom layer');
    } else {
      toast(res.error || 'Could not add layer');
    }
  });

  document.getElementById('btn-gen-cf').addEventListener('click', async () => {
    const res = await api(`/api/layers/containerfile?profile=${encodeURIComponent(activeProfile)}`);
    document.getElementById('containerfile-preview').textContent = res.containerfile || res.error || '';
  });

  /* --- Step 2: AI Models + Visual VRAM Budget Bar --- */
  async function loadModels() {
    const ext = document.getElementById('model-ext-toggle').checked;
    const capMb = ext ? 4800 : 5300;
    const totalMb = 6144;
    const resMb = totalMb - capMb;
    const capPct = Math.round((capMb / totalMb) * 100);
    const lbl = document.getElementById('vram-budget-label');
    const resLbl = document.getElementById('vram-budget-reserve');
    const fill = document.getElementById('vram-budget-fill');
    const resBar = document.getElementById('vram-budget-resbar');
    if (lbl) lbl.textContent = `VRAM Safety Ceiling: ${capMb.toLocaleString()} MB / ${totalMb.toLocaleString()} MB (${ext ? 'External dGPU Display' : 'Internal Display'})`;
    if (resLbl) resLbl.textContent = `${resMb.toLocaleString()} MB reserved for compositor & desktop`;
    if (fill) {
      fill.style.width = `${capPct}%`;
      fill.className = 'vram-bar-fill' + (ext ? ' warn' : '');
    }
    if (resBar) resBar.style.width = `${100 - capPct}%`;

    const data = await api(`/api/models?external=${ext ? '1' : '0'}`);
    document.getElementById('models-grid').innerHTML = (data.models || []).map((m) => {
      const [label, cls] = FRIENDLY_FIT[m.fit] || [m.fit, ''];
      const disk = m.installed ? `Downloaded (${(m.size_bytes / (1024 * 1024)).toFixed(1)} MB)` : 'Not downloaded yet';
      const meterPct = m.fit === 'FITS_CPU_ONLY' ? 8 : (m.fit === 'OVER_VRAM_CAP' ? 100 : (m.fit === 'GATED_RAM' ? 92 : 76));
      const meterCls = m.fit === 'OVER_VRAM_CAP' ? 'bad' : (m.fit === 'GATED_RAM' ? 'warn' : '');
      return `
        <div class="model-card">
          <div class="row-between">
            <div class="model-role">${esc(m.name)}</div>
            <span class="pill ${cls}">${esc(label)}</span>
          </div>
          <div class="model-file">${esc(m.model_file)}</div>
          <div class="mini-meter"><div class="vram-bar-fill ${meterCls}" style="width:${meterPct}%"></div></div>
          <div class="hint">${esc(disk)}</div>
          <div class="model-foot">
            <span class="hint">${m.device === 'cpu' ? 'Runs on CPU (0 GPU VRAM)' : 'Uses GPU (single resident)'}</span>
            <button type="button" class="btn-soft" data-verify="${esc(m.model_file)}" data-sha="${esc(m.expected_sha256)}" ${m.installed ? '' : 'disabled'}>Verify File</button>
          </div>
        </div>`;
    }).join('');
  }

  document.getElementById('model-ext-toggle').addEventListener('change', loadModels);
  document.getElementById('models-grid').addEventListener('click', async (ev) => {
    const btn = ev.target.closest('button[data-verify]');
    if (!btn) return;
    const res = await api('/api/models/verify', { filename: btn.dataset.verify, sha256: btn.dataset.sha });
    document.getElementById('model-console').textContent = JSON.stringify(res, null, 2);
    toast(res.ok ? `Verified: ${res.status}` : `Verification failed: ${res.status}`);
  });

  document.getElementById('download-model-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const f = new FormData(ev.target);
    document.getElementById('model-console').textContent = 'Downloading locally…';
    const res = await api('/api/models/download', { filename: f.get('filename'), url: f.get('url'), sha256: f.get('sha256') });
    document.getElementById('model-console').textContent = JSON.stringify(res, null, 2);
    await loadModels();
  });

  /* --- Step 3: Knowledge Hub, Research & Discovery --- */
  async function loadKnowledge() {
    kbCache = await api(`/api/knowledge?profile=${encodeURIComponent(activeProfile)}`);
    const inst = kbCache.installed_layers || [];
    const avail = kbCache.available_layers || [];
    const pkts = kbCache.research_packets || [];
    const docs = kbCache.docs || [];
    document.getElementById('kb-kpis').innerHTML = [
      ['Installed Layers', inst.length],
      ['Available to Install', avail.length],
      ['Research Packets', pkts.length],
      ['ADRs & Specs', docs.length],
    ].map(([l, v]) => `<div class="kpi"><div class="lbl">${esc(l)}</div><div class="val">${esc(v)}</div></div>`).join('');
    renderKnowledgeList();
  }

  function renderKnowledgeList() {
    if (!kbCache) return;
    const q = (document.getElementById('kb-search').value || '').trim().toLowerCase();
    const items = [];

    if (kbFilter === 'all' || kbFilter === 'installed') {
      (kbCache.installed_layers || []).forEach((l) => {
        items.push({
          kind: 'installed',
          title: l.name,
          sub: `${CATEGORY_LABELS[l.category] || l.category} • ref: ${l.ref}${l.upstream_repo ? ' • ' + l.upstream_repo : ''}`,
          badge: ['Installed ✓', 'ok'],
          body: l.compatibility_notes || '',
          layerId: l.id,
          enabled: true,
        });
      });
    }
    if (kbFilter === 'all' || kbFilter === 'available') {
      (kbCache.available_layers || []).forEach((l) => {
        items.push({
          kind: 'available',
          title: l.name,
          sub: `${CATEGORY_LABELS[l.category] || l.category} • ref: ${l.ref}${l.risk_level === 'lab_warning' ? ' • Experimental' : ''}`,
          badge: [l.risk_level === 'lab_warning' ? 'Lab Only' : 'Available', l.risk_level === 'lab_warning' ? 'warn' : ''],
          body: l.compatibility_notes || '',
          layerId: l.id,
          enabled: false,
        });
      });
    }
    if (kbFilter === 'all' || kbFilter === 'research') {
      (kbCache.research_packets || []).forEach((p) => {
        items.push({
          kind: 'research',
          title: p.title,
          sub: p.name,
          badge: ['Research Packet', 'info'],
          body: p.content || p.preview || '',
        });
      });
    }
    if (kbFilter === 'all' || kbFilter === 'docs') {
      (kbCache.docs || []).forEach((d) => {
        items.push({
          kind: 'docs',
          title: d.title,
          sub: d.name,
          badge: ['Spec / ADR', ''],
          body: d.content || '',
        });
      });
    }

    const filtered = q
      ? items.filter((it) => (it.title + ' ' + it.sub + ' ' + it.body).toLowerCase().includes(q))
      : items;

    const listEl = document.getElementById('kb-list');
    if (!filtered.length) {
      listEl.innerHTML = `
        <div class="empty-state">
          <div>No items match this filter yet.</div>
          <div class="inline-group">
            <button type="button" class="btn-soft" data-empty-act="clear">Clear Filter</button>
            <button type="button" class="btn-primary" data-empty-act="scan">Run Free Upstream Scan</button>
          </div>
        </div>`;
      return;
    }

    listEl.innerHTML = filtered.map((it) => {
      if (it.kind === 'installed' || it.kind === 'available') {
        const btnLabel = it.enabled ? 'Remove' : 'Install';
        const btnCls = it.enabled ? 'btn-soft' : 'btn-primary';
        return `
          <div class="radar-row">
            <div class="radar-main">
              <div class="radar-title">${esc(it.title)}</div>
              <div class="radar-sub">${esc(it.sub)}${it.body ? ' — ' + esc(it.body) : ''}</div>
            </div>
            <div class="inline-group">
              <span class="pill ${esc(it.badge[1])}">${esc(it.badge[0])}</span>
              <button type="button" class="${btnCls}" data-kb-toggle="${esc(it.layerId)}" data-kb-next="${it.enabled ? '0' : '1'}">${btnLabel}</button>
            </div>
          </div>`;
      }
      return `
        <details class="kb-item">
          <summary>
            <div>
              <div class="radar-title">${esc(it.title)}</div>
              <div class="radar-sub">${esc(it.sub)}</div>
            </div>
            <span class="pill ${esc(it.badge[1])}">${esc(it.badge[0])}</span>
          </summary>
          <pre class="code-box mt">${esc(it.body)}</pre>
        </details>`;
    }).join('');
  }

  document.getElementById('kb-filters').addEventListener('click', (ev) => {
    const btn = ev.target.closest('button[data-kb-filter]');
    if (!btn) return;
    kbFilter = btn.dataset.kbFilter;
    document.querySelectorAll('#kb-filters .filter-pill').forEach((p) => p.classList.toggle('active', p === btn));
    renderKnowledgeList();
  });
  document.getElementById('kb-search').addEventListener('input', renderKnowledgeList);
  document.getElementById('kb-list').addEventListener('click', async (ev) => {
    const emp = ev.target.closest('button[data-empty-act]');
    if (emp) {
      if (emp.dataset.emptyAct === 'clear') {
        kbFilter = 'all';
        document.getElementById('kb-search').value = '';
        document.querySelectorAll('#kb-filters .filter-pill').forEach((p) => p.classList.toggle('active', p.dataset.kbFilter === 'all'));
        renderKnowledgeList();
      } else {
        document.getElementById('btn-scan-radar').click();
      }
      return;
    }
    const btn = ev.target.closest('button[data-kb-toggle]');
    if (!btn) return;
    const enable = btn.dataset.kbNext === '1';
    btn.disabled = true;
    await api('/api/layers/toggle', { profile: activeProfile, layer_id: btn.dataset.kbToggle, enabled: enable });
    toast(enable ? `Installed ${btn.dataset.kbToggle}` : `Disabled ${btn.dataset.kbToggle}`);
    await loadKnowledge();
  });

  async function loadResearch() {
    const data = await api(`/api/research?profile=${encodeURIComponent(activeProfile)}`);
    const last = data.meta.last_scan_ts ? new Date(data.meta.last_scan_ts * 1000).toLocaleString() : 'never';
    document.getElementById('radar-meta').textContent = `Last checked: ${last} • ${data.meta.scan_due ? 'Check recommended' : 'Up to date'}`;
    if (data.meta.scan_due && !autoScannedThisSession) {
      autoScannedThisSession = true;
      api('/api/research/scan', { profile: activeProfile }).then(() => {
        if (currentStep === 3) loadResearch();
      }).catch(() => {});
    }
    const byId = {};
    (data.state || []).forEach((s) => { byId[s.layer_id] = s; });

    document.getElementById('radar-list').innerHTML = (data.layers || []).filter((l) => l.upstream_repo).map((l) => {
      const s = byId[l.id] || {};
      const st = s.status || 'NOT_CHECKED';
      const friendly = st === 'UP_TO_DATE' ? ['Up to date', 'ok'] : (st === 'UPDATE_AVAILABLE' ? ['Update available', 'warn'] : (st === 'UNREACHABLE' ? ['Offline', ''] : ['Not checked', '']));
      return `
        <div class="radar-row">
          <div class="radar-main">
            <div class="radar-title">${esc(l.name)}</div>
            <div class="radar-sub">${esc(l.upstream_repo)} • pinned: ${esc(l.ref)}${s.latest_ref ? ` → latest: ${esc(s.latest_ref)}` : ''}</div>
          </div>
          <span class="pill ${friendly[1]}">${esc(friendly[0])}</span>
          <div class="inline-group">
            ${st === 'UPDATE_AVAILABLE' && s.latest_ref ? `<button type="button" class="btn-primary" data-upgrade-pin="${esc(l.id)}" data-new-ref="${esc(s.latest_ref)}">Safe Update</button>` : ''}
            <button type="button" class="btn-soft" data-distill="${esc(l.id)}">Summarize (Local AI)</button>
          </div>
        </div>`;
    }).join('');
  }

  document.getElementById('btn-scan-radar').addEventListener('click', async (ev) => {
    ev.target.disabled = true;
    try {
      await api('/api/research/scan', { profile: activeProfile });
      await loadResearch();
      toast('Finished checking upstream updates');
    } finally {
      ev.target.disabled = false;
    }
  });

  document.getElementById('btn-smart-refresh').addEventListener('click', async (ev) => {
    ev.target.disabled = true;
    try {
      toast('Scanning repos & summarizing updates locally…');
      const res = await api('/api/research/smart-refresh', { profile: activeProfile });
      await loadResearch();
      await loadKnowledge();
      toast(`Scanned ${res.scanned} repos • ${(res.distilled || []).length} summarized`);
    } finally {
      ev.target.disabled = false;
    }
  });

  document.getElementById('radar-list').addEventListener('click', async (ev) => {
    const up = ev.target.closest('button[data-upgrade-pin]');
    if (up) {
      up.disabled = true;
      try {
        const res = await api('/api/layers/upgrade-pin', {
          profile: activeProfile, layer_id: up.dataset.upgradePin, new_ref: up.dataset.newRef,
        });
        toast(res.ok ? `Updated ${up.dataset.upgradePin} → ${res.new_ref}` : `Rolled back: ${res.error || 'failed'}`);
        await loadResearch();
        await loadKnowledge();
      } finally {
        up.disabled = false;
      }
      return;
    }
    const btn = ev.target.closest('button[data-distill]');
    if (!btn) return;
    btn.disabled = true;
    try {
      const res = await api('/api/research/distill', { profile: activeProfile, layer_id: btn.dataset.distill });
      toast(res.ok ? `Saved packet: ${res.packet_path}` : `Local AI unavailable: ${res.error || res.status}`);
      await loadResearch();
      await loadKnowledge();
    } finally {
      btn.disabled = false;
    }
  });

  // Smart Online Discovery
  document.getElementById('discover-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const f = new FormData(ev.target);
    const useAi = document.getElementById('discover-ai').checked;
    const recBox = document.getElementById('discover-rec');
    const out = document.getElementById('discover-results');
    recBox.classList.add('hidden');
    out.innerHTML = '<div class="hint">Searching online…</div>';
    const res = await api('/api/discover', {
      query: f.get('query'), source: f.get('source'), use_ai: useAi,
    });
    if (!res.ok) {
      out.innerHTML = `<div class="alert error">${esc(res.error || 'Discovery failed')}</div>`;
      return;
    }
    if (res.recommendation && res.recommendation.ok) {
      recBox.textContent = `Local AI Pick (${res.recommendation.model}): ${res.recommendation.text}`;
      recBox.classList.remove('hidden');
    }
    const items = res.items || [];
    if (!items.length) {
      out.innerHTML = '<div class="hint">No results found.</div>';
      return;
    }
    out.innerHTML = items.map((it) => `
      <div class="layer-card on ${it.risk_level === 'lab_warning' ? 'warn' : ''}">
        <div class="layer-top">
          <div>
            <div class="layer-name">${esc(it.name)}</div>
            <span class="layer-cat">${esc(it.language)} • ${it.source === 'crates' ? 'downloads' : '★'} ${Number(it.stars).toLocaleString()}</span>
          </div>
          <button type="button" class="btn-primary btn-add-found"
            data-id="${esc(it.id)}" data-name="${esc(it.name)}" data-url="${esc(it.repo_url)}"
            data-ref="${esc(it.default_branch)}" data-desc="${esc(it.description)}" data-risk="${esc(it.risk_level)}">+ Install</button>
        </div>
        <p class="layer-desc">${esc(it.description || 'No description provided.')}</p>
      </div>`).join('');
  });

  document.getElementById('discover-results').addEventListener('click', async (ev) => {
    const btn = ev.target.closest('.btn-add-found');
    if (!btn) return;
    btn.disabled = true;
    const res = await api('/api/layers/add', {
      profile: activeProfile,
      id: btn.dataset.id,
      name: btn.dataset.name,
      category: 'custom_repo',
      repo_url: btn.dataset.url,
      ref: btn.dataset.ref || 'main',
      compatibility_notes: btn.dataset.desc,
      risk_level: btn.dataset.risk || 'production',
    });
    if (res.ok) {
      btn.textContent = 'Installed ✓';
      await loadKnowledge();
      toast(`Installed ${btn.dataset.name}`);
    } else {
      btn.disabled = false;
      toast(res.error || 'Could not install layer');
    }
  });

  document.getElementById('btn-check-upgrade').addEventListener('click', async () => {
    const res = await api('/api/self-upgrade/status');
    document.getElementById('self-upgrade-status').textContent = `HEAD: ${res.head} • ${res.message}`;
  });
  document.getElementById('btn-apply-upgrade').addEventListener('click', async (ev) => {
    ev.target.disabled = true;
    try {
      const res = await api('/api/self-upgrade/apply', {});
      document.getElementById('self-upgrade-status').textContent = res.ok
        ? res.message
        : `${res.rolled_back ? '[ROLLED BACK] ' : ''}${res.error}`;
      toast(res.ok ? 'Studio upgraded!' : (res.error || 'Upgrade skipped'));
    } finally {
      ev.target.disabled = false;
    }
  });
  document.getElementById('btn-show-sched').addEventListener('click', async () => {
    const res = await api('/api/research/scheduler');
    document.getElementById('scheduler-box').textContent = res.windows + '\n---\n' + res.linux;
  });

  /* --- Step 4: Live Cloud bootc CI Monitor --- */
  function ciPillInfo(status, conclusion) {
    if (status === 'completed') {
      if (conclusion === 'success') return ['Passed ✓', 'ok'];
      if (conclusion === 'failure') return ['Failed ✗', 'bad'];
      return [conclusion || 'Completed', 'warn'];
    }
    if (status === 'in_progress') return ['Building…', 'warn'];
    if (status === 'queued' || status === 'waiting') return ['Queued', 'info'];
    return [status || 'Idle', ''];
  }

  async function loadCiStatus() {
    const badge = document.getElementById('ci-status-badge');
    const topPill = document.getElementById('top-ci-pill');
    const meta = document.getElementById('ci-meta');
    const list = document.getElementById('ci-jobs-list');
    try {
      const data = await api('/api/ci-status');
      if (!data.ok) {
        badge.textContent = 'Offline';
        badge.className = 'pill bad';
        topPill.textContent = 'Cloud CI: Offline';
        topPill.className = 'pill bad';
        meta.textContent = data.error || 'Could not reach GitHub Actions.';
        return;
      }
      if (data.repo) {
        document.getElementById('cmd-switch').textContent =
          `sudo bootc switch ghcr.io/${data.repo.toLowerCase()}:canary`;
      }
      const runs = data.runs || [];
      if (!runs.length) {
        badge.textContent = 'No Runs';
        badge.className = 'pill';
        topPill.textContent = 'Cloud CI: Idle';
        topPill.className = 'pill';
        meta.textContent = `${data.repo} • No workflow runs yet.`;
        list.textContent = '';
        return;
      }
      const latest = runs[0];
      const [label, cls] = ciPillInfo(latest.status, latest.conclusion);
      badge.textContent = label;
      badge.className = 'pill ' + cls;
      topPill.textContent = `Cloud CI: ${label}`;
      topPill.className = 'pill ' + cls;
      const updated = latest.updated_at ? new Date(latest.updated_at).toLocaleTimeString() : '';
      const warnNote = data.warning ? ` • ${data.warning}` : '';
      meta.textContent = `${data.repo} • Run #${latest.id} (${latest.head_branch}@${latest.head_sha}) • ${latest.display_title || latest.name}${updated ? ' • Updated ' + updated : ''}${warnNote}`;

      const jobs = data.jobs || [];
      list.innerHTML = jobs.map((j) => {
        const icon = j.status === 'completed' ? (CI_ICON[j.conclusion] || '•') : (CI_ICON[j.status] || '○');
        const [, jcls] = ciPillInfo(j.status, j.conclusion);
        const jdur = fmtDur(j.duration_s);
        const activeBanner = j.active_step
          ? `<div class="ci-active-banner"><strong>Currently Working On:</strong> ${esc(j.active_step)}${CI_STEP_INFO[j.active_step] ? '<br />' + esc(CI_STEP_INFO[j.active_step]) : ''}</div>`
          : '';
        const stepsHtml = (j.steps || []).map((s) => {
          const sicon = s.status === 'completed' ? (CI_ICON[s.conclusion] || '•') : (CI_ICON[s.status] || '○');
          const sdur = fmtDur(s.duration_s);
          const isActive = s.status === 'in_progress';
          return `<div class="ci-step-row ${isActive ? 'active' : ''}"><span>${esc(sicon)} ${esc(s.name)}</span><span class="tnum">${esc(sdur)}</span></div>`;
        }).join('');
        return `
          <div class="ci-job-card mb">
            <div class="row-between">
              <strong>${esc(icon)} ${esc(j.name)}${jdur ? ' <span class="hint tnum" style="font-weight:400">(' + esc(jdur) + ')</span>' : ''}</strong>
              <div class="inline-group">
                <button type="button" class="btn-soft" data-ci-logs="${esc(j.id)}">View Logs</button>
                <button type="button" class="btn-soft" data-ci-diag="${esc(j.id)}">Diagnose (Local AI)</button>
                <span class="pill ${esc(jcls)}">${esc(j.conclusion || j.status)}</span>
              </div>
            </div>
            ${activeBanner}
            <div class="mt">${stepsHtml}</div>
            <div class="ci-err-pin mt hidden" id="ci-err-${esc(j.id)}"></div>
            <pre class="code-box mt hidden" id="ci-log-${esc(j.id)}"></pre>
          </div>`;
      }).join('');
    } catch (err) {
      badge.textContent = 'Error';
      badge.className = 'pill bad';
      topPill.textContent = 'Cloud CI: Error';
      topPill.className = 'pill bad';
      meta.textContent = String(err);
    }
  }

  function extractCiErrors(lines) {
    const rx = /(ERROR:|No match for argument|exit code:\s*[1-9]|FAILED|fatal:)/i;
    return (lines || []).filter((ln) => rx.test(ln)).slice(-6);
  }

  document.getElementById('ci-jobs-list').addEventListener('click', async (ev) => {
    const logBtn = ev.target.closest('button[data-ci-logs]');
    if (logBtn) {
      const box = document.getElementById(`ci-log-${logBtn.dataset.ciLogs}`);
      const errPin = document.getElementById(`ci-err-${logBtn.dataset.ciLogs}`);
      if (!box) return;
      box.classList.remove('hidden');
      if (errPin) errPin.classList.add('hidden');
      box.textContent = 'Loading job logs…';
      const res = await api(`/api/ci-logs?job_id=${encodeURIComponent(logBtn.dataset.ciLogs)}`);
      if (res.ok) {
        const lines = res.lines || [];
        const errs = extractCiErrors(lines);
        if (errPin && errs.length) {
          errPin.textContent = `Key Error Lines:\n${errs.join('\n')}`;
          errPin.classList.remove('hidden');
        }
        box.textContent = lines.join('\n');
      } else {
        box.textContent = res.error || 'Logs unavailable.';
      }
      return;
    }
    const diagBtn = ev.target.closest('button[data-ci-diag]');
    if (diagBtn) {
      const box = document.getElementById(`ci-log-${diagBtn.dataset.ciDiag}`);
      if (!box) return;
      diagBtn.disabled = true;
      box.classList.remove('hidden');
      box.textContent = 'Asking Local AI to diagnose log tail (0 cloud tokens)…';
      try {
        const res = await api('/api/ci-diagnose', { job_id: diagBtn.dataset.ciDiag });
        box.textContent = res.ok ? `Local AI (${res.model}):\n${res.diagnosis}` : (res.error || 'Diagnosis unavailable.');
      } finally {
        diagBtn.disabled = false;
      }
    }
  });

  document.getElementById('btn-trigger-ci').addEventListener('click', async (ev) => {
    ev.target.disabled = true;
    try {
      const res = await api('/api/ci-trigger', {});
      toast(res.ok ? 'Triggered new cloud bootc build!' : (res.error || 'Failed to trigger build'));
      if (res.ok) setTimeout(loadCiStatus, 3500);
    } finally {
      ev.target.disabled = false;
    }
  });

  function startCiPolling() {
    clearInterval(ciPollTimer);
    if (ciPollEnabled) {
      ciPollTimer = setInterval(() => {
        if (!document.hidden) loadCiStatus();
      }, 60000);
    }
  }

  document.getElementById('btn-refresh-ci').addEventListener('click', loadCiStatus);
  document.getElementById('btn-toggle-ci-poll').addEventListener('click', (ev) => {
    ciPollEnabled = !ciPollEnabled;
    ev.currentTarget.textContent = ciPollEnabled ? 'Auto: ON (60s)' : 'Auto: OFF';
    ev.currentTarget.setAttribute('aria-pressed', String(ciPollEnabled));
    startCiPolling();
  });

  /* --- Step 4: Local SSE Jobs & Auto-Pilot --- */
  function runJobPromise(recipe) {
    return new Promise((resolve) => {
      const term = document.getElementById('build-console');
      const pill = document.getElementById('job-pill');
      const btnCancel = document.getElementById('btn-cancel-job');
      const btnDiag = document.getElementById('btn-diagnose-job');
      term.textContent += `\n=== ${recipe} ===\n`;
      btnDiag.disabled = true;
      api('/api/jobs/start', { recipe, profile: activeProfile }).then((res) => {
        if (!res.ok) {
          term.textContent += JSON.stringify(res, null, 2) + '\n';
          resolve(false);
          return;
        }
        activeJobId = res.job.id;
        pill.textContent = `Running: ${recipe}`;
        pill.className = 'pill warn';
        btnCancel.disabled = false;
        if (activeSSE) activeSSE.close();
        activeSSE = new EventSource(`/api/jobs/${encodeURIComponent(activeJobId)}/stream`);
        activeSSE.onmessage = (e) => {
          term.textContent += e.data + '\n';
          term.scrollTop = term.scrollHeight;
        };
        activeSSE.addEventListener('done', (e) => {
          activeSSE.close();
          activeSSE = null;
          const summary = JSON.parse(e.data);
          const ok = summary.status === 'passed';
          pill.textContent = ok ? 'Done ✓' : (summary.status === 'needs_linux_toolchain' ? 'Needs Linux / WSL2' : 'Failed');
          pill.className = 'pill ' + (ok ? 'ok' : (summary.status === 'needs_linux_toolchain' ? 'warn' : 'bad'));
          btnCancel.disabled = true;
          btnDiag.disabled = ok;
          resolve(ok);
        });
      }).catch(() => resolve(false));
    });
  }

  async function startJob(recipe) {
    document.getElementById('build-console').textContent = '';
    const ok = await runJobPromise(recipe);
    toast(ok ? `${recipe} completed!` : `${recipe} stopped or failed`);
  }

  document.getElementById('btn-autopilot').addEventListener('click', async (ev) => {
    const btn = ev.currentTarget;
    btn.disabled = true;
    const term = document.getElementById('build-console');
    term.textContent = 'Starting Auto-Pilot pipeline: Safety Check → Export OS Package → Cloud bootc Build\n';
    try {
      const ciOk = await runJobPromise('local-ci');
      if (!ciOk) {
        toast('Auto-Pilot stopped: Safety Check failed');
        return;
      }
      const expOk = await runJobPromise('export-bundle');
      if (!expOk) {
        toast('Auto-Pilot stopped: Export failed');
        return;
      }
      term.textContent += '\n=== trigger cloud bootc build ===\n';
      const trig = await api('/api/ci-trigger', {});
      term.textContent += (trig.ok ? trig.message : (trig.error || 'Cloud trigger skipped')) + '\n';
      term.scrollTop = term.scrollHeight;
      toast(trig.ok ? 'Auto-Pilot complete — Cloud build triggered!' : 'Local checks & export passed!');
      if (trig.ok) setTimeout(loadCiStatus, 3500);
    } finally {
      btn.disabled = false;
    }
  });

  document.querySelectorAll('.job-btn').forEach((b) => b.addEventListener('click', () => startJob(b.dataset.recipe)));
  document.getElementById('btn-cancel-job').addEventListener('click', async () => {
    if (activeJobId) await api(`/api/jobs/${encodeURIComponent(activeJobId)}/cancel`, {});
  });
  document.getElementById('btn-diagnose-job').addEventListener('click', async () => {
    if (!activeJobId) return;
    const term = document.getElementById('build-console');
    term.textContent += '\n--- Asking Local AI ---\n';
    const res = await api(`/api/jobs/${encodeURIComponent(activeJobId)}/diagnose`, {});
    term.textContent += (res.diagnosis || JSON.stringify(res, null, 2)) + '\n';
    term.scrollTop = term.scrollHeight;
  });

  /* --- Pro Mode: Developer Task Queue --- */
  async function loadTasks() {
    const s = await api('/api/state');
    document.getElementById('task-kpis').innerHTML = [
      ['Total Runs', s.ledger.total_runs],
      ['Passed', s.ledger.passed],
      ['Escalated', s.ledger.escalated],
      ['Tokens Saved', s.ledger.total_cloud_tokens_saved.toLocaleString()],
    ].map(([l, v]) => `<div class="kpi"><div class="lbl">${esc(l)}</div><div class="val">${esc(v)}</div></div>`).join('');

    document.getElementById('ticket-rows').innerHTML = (s.tickets || []).map((t) => `
      <tr>
        <td><code>${esc(t.id)}</code></td>
        <td>${esc(t.status)}</td>
        <td class="tnum">${t.attempts}/${t.max_attempts}</td>
        <td><code>${esc((t.target_files || [])[0] || '-')}</code></td>
        <td>${esc(t.title)}</td>
        <td class="inline-group">
          <button type="button" class="btn-soft" data-tact="policy" data-tid="${esc(t.id)}">Policy</button>
          <button type="button" class="btn-primary" data-tact="run-local" data-tid="${esc(t.id)}">Run</button>
          <button type="button" class="btn-soft" data-tact="reset" data-tid="${esc(t.id)}">Reset</button>
        </td>
      </tr>`).join('');
  }

  document.getElementById('btn-refresh-tasks').addEventListener('click', loadTasks);
  document.getElementById('ticket-rows').addEventListener('click', async (ev) => {
    const btn = ev.target.closest('button[data-tact]');
    if (!btn) return;
    btn.disabled = true;
    const id = btn.dataset.tid;
    try {
      let res;
      if (btn.dataset.tact === 'policy') res = await api('/api/check-policy', { ticket_id: id });
      else if (btn.dataset.tact === 'run-local') res = await api('/api/run', { ticket_id: id, backend: 'local' });
      else res = await api('/api/reset', { ticket_id: id });
      document.getElementById('task-console').textContent = JSON.stringify(res, null, 2);
      await loadTasks();
    } finally {
      btn.disabled = false;
    }
  });

  /* --- Global Command Palette (Ctrl+K) & Keyboard Shortcuts --- */
  const cmdkBackdrop = document.getElementById('cmdk-backdrop');
  const cmdkInput = document.getElementById('cmdk-input');
  const cmdkList = document.getElementById('cmdk-list');
  let cmdkActions = [];
  let cmdkIndex = 0;

  function buildCmdkActions() {
    return [
      { label: 'Go to Step 1 — Blueprint & Layers', hint: '1', run: () => gotoStep(1) },
      { label: 'Go to Step 2 — AI Models & VRAM Fit', hint: '2', run: () => gotoStep(2) },
      { label: 'Go to Step 3 — Knowledge & Updates', hint: '3', run: () => gotoStep(3) },
      { label: 'Go to Step 4 — Build, Cloud CI & Boot', hint: '4', run: () => gotoStep(4) },
      { label: 'Run Auto-Pilot (Check → Export → Cloud Build)', hint: 'CI', run: () => { gotoStep(4); document.getElementById('btn-autopilot').click(); } },
      { label: 'Trigger Cloud bootc Build', hint: 'GH', run: () => { gotoStep(4); document.getElementById('btn-trigger-ci').click(); } },
      { label: 'Refresh Cloud CI Status', hint: 'GH', run: () => loadCiStatus() },
      { label: 'Run Local Safety Check (0 Tokens)', hint: 'CI', run: () => { gotoStep(4); startJob('local-ci'); } },
      { label: 'Export OS Package Bundle', hint: 'OS', run: () => { gotoStep(4); startJob('export-bundle'); } },
      { label: 'Check Upstream Updates (Free)', hint: 'KB', run: () => { gotoStep(3); document.getElementById('btn-scan-radar').click(); } },
      { label: 'Smart Auto-Research (Local AI)', hint: 'AI', run: () => { gotoStep(3); document.getElementById('btn-smart-refresh').click(); } },
      { label: 'Toggle Pro Mode', hint: 'UI', run: () => { const el = document.getElementById('pro-toggle'); el.checked = !el.checked; el.dispatchEvent(new Event('change')); } },
    ];
  }

  function renderCmdk() {
    const q = (cmdkInput.value || '').trim().toLowerCase();
    cmdkActions = buildCmdkActions().filter((a) => !q || a.label.toLowerCase().includes(q) || a.hint.toLowerCase().includes(q));
    cmdkIndex = Math.min(cmdkIndex, Math.max(0, cmdkActions.length - 1));
    cmdkList.innerHTML = cmdkActions.length
      ? cmdkActions.map((a, i) => `<button type="button" class="cmdk-item ${i === cmdkIndex ? 'active' : ''}" data-cmdk-idx="${i}"><span>${esc(a.label)}</span><span class="cmdk-kbd">${esc(a.hint)}</span></button>`).join('')
      : '<div class="hint" style="padding:12px">No matching commands.</div>';
  }

  function openCmdk() {
    cmdkBackdrop.classList.remove('hidden');
    cmdkInput.value = '';
    cmdkIndex = 0;
    renderCmdk();
    cmdkInput.focus();
  }

  function closeCmdk() {
    cmdkBackdrop.classList.add('hidden');
  }

  document.getElementById('btn-open-cmdk').addEventListener('click', openCmdk);
  document.getElementById('foot-cmdk-btn').addEventListener('click', openCmdk);
  cmdkBackdrop.addEventListener('click', (ev) => { if (ev.target === cmdkBackdrop) closeCmdk(); });
  cmdkInput.addEventListener('input', () => { cmdkIndex = 0; renderCmdk(); });
  cmdkList.addEventListener('click', (ev) => {
    const btn = ev.target.closest('button[data-cmdk-idx]');
    if (!btn) return;
    const act = cmdkActions[Number(btn.dataset.cmdkIdx)];
    closeCmdk();
    if (act) act.run();
  });

  document.addEventListener('keydown', (ev) => {
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === 'k') {
      ev.preventDefault();
      if (cmdkBackdrop.classList.contains('hidden')) openCmdk();
      else closeCmdk();
      return;
    }
    if (!cmdkBackdrop.classList.contains('hidden')) {
      if (ev.key === 'Escape') { closeCmdk(); return; }
      if (ev.key === 'ArrowDown') { ev.preventDefault(); cmdkIndex = Math.min(cmdkActions.length - 1, cmdkIndex + 1); renderCmdk(); return; }
      if (ev.key === 'ArrowUp') { ev.preventDefault(); cmdkIndex = Math.max(0, cmdkIndex - 1); renderCmdk(); return; }
      if (ev.key === 'Enter' && cmdkActions[cmdkIndex]) { ev.preventDefault(); const act = cmdkActions[cmdkIndex]; closeCmdk(); act.run(); return; }
      return;
    }
    const tag = (ev.target && ev.target.tagName) || '';
    if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
    if (['1', '2', '3', '4'].includes(ev.key)) gotoStep(Number(ev.key));
  });

  loadOverview();
  loadLayers();
  applyProVisibility();
  loadCiStatus();
  startCiPolling();
})();
