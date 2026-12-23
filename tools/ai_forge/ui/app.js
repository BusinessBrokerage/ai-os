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

  let currentStep = 1;
  let activeProfile = 'default';
  let proMode = false;
  let activeJobId = null;
  let activeSSE = null;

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
    toast(proMode ? 'Pro Mode enabled — advanced controls visible' : 'Guided Mode — showing simple controls');
  });

  function gotoStep(n) {
    currentStep = Math.max(1, Math.min(5, Number(n)));
    document.querySelectorAll('.step-pill').forEach((b) => {
      const s = Number(b.dataset.step);
      b.classList.toggle('active', s === currentStep);
      b.classList.toggle('done', s < currentStep);
    });
    document.querySelectorAll('.wizard-step').forEach((sec) => {
      sec.classList.toggle('active', sec.id === `step-${currentStep}`);
    });
    if (currentStep === 2) loadLayers();
    if (currentStep === 3) loadModels();
    if (currentStep === 4) loadResearch();
    if (currentStep === 5) {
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
  });

  async function loadOverview() {
    const data = await api('/api/overview');
    const sel = document.getElementById('profile-select');
    sel.innerHTML = (data.profiles || ['default']).map(
      (p) => `<option value="${esc(p)}" ${p === activeProfile ? 'selected' : ''}>${esc(p)}</option>`
    ).join('');

    const aiPill = document.getElementById('ai-pill');
    aiPill.textContent = data.health.healthy
      ? `Local AI: Ready (${data.model})`
      : 'Local AI: Standby (Offline)';
    aiPill.className = 'pill ' + (data.health.healthy ? 'ok' : '');

    const h = data.host;
    const ramGb = Math.round(h.ram_mb / 1024);
    const vramGb = (h.vram_mb / 1024).toFixed(1).replace(/\.0$/, '');
    document.querySelector('.pc-title').textContent = `Your PC: ${ramGb} GB RAM • ${h.cpu_threads} CPU threads • ${vramGb} GB GPU (${h.gpu_name})`;
    document.getElementById('pc-chips').innerHTML = [
      `${ramGb >= 16 ? '✓' : '•'} ${ramGb >= 16 ? 'Great for AI-OS' : 'Use Battery OS preset'}`,
      `0 MB GPU while designing`,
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
    toast(`Switched to OS project: ${activeProfile}`);
  });

  document.getElementById('btn-new-profile').addEventListener('click', async () => {
    const name = prompt('Name your new AI-OS (lowercase letters, numbers, - or _):');
    if (!name) return;
    const res = await api('/api/profiles', { name, base_profile: activeProfile });
    if (res.ok) {
      activeProfile = res.profile;
      await loadOverview();
      toast(`Created OS project: ${res.profile}`);
    } else {
      toast(res.error || 'Could not create OS project');
    }
  });

  document.getElementById('preset-grid').addEventListener('click', async (ev) => {
    const card = ev.target.closest('.preset-card');
    if (!card) return;
    const presetKey = card.dataset.preset;
    const preset = PRESETS[presetKey];
    if (!preset) return;
    document.querySelectorAll('.preset-card').forEach((c) => c.classList.toggle('active', c === card));
    const current = await api(`/api/layers?profile=${encodeURIComponent(activeProfile)}`);
    const existingIds = new Set((current.layers || []).map((l) => l.id));
    for (const id of preset.enable) {
      if (existingIds.has(id)) await api('/api/layers/toggle', { profile: activeProfile, layer_id: id, enabled: true });
    }
    for (const id of preset.disable) {
      if (existingIds.has(id)) await api('/api/layers/toggle', { profile: activeProfile, layer_id: id, enabled: false });
    }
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
        ? `Detected active local AI: ${res.model}`
        : `No local AI running yet (defaulted to ${res.model})`;
      toast(res.healthy ? `Connected to ${res.model}` : 'No local AI server detected');
      await loadOverview();
    } finally {
      ev.target.disabled = false;
    }
  });

  document.getElementById('btn-toggle-custom-layer').addEventListener('click', () => {
    document.getElementById('custom-layer-drawer').classList.toggle('hidden');
  });

  async function loadLayers() {
    const data = await api(`/api/layers?profile=${encodeURIComponent(activeProfile)}`);
    const warns = data.warnings || [];
    document.getElementById('layer-warnings').innerHTML = warns.map(
      (w) => `<div class="alert ${w.severity === 'error' ? 'error' : ''}">${esc(w.message)}</div>`
    ).join('');

    document.getElementById('layers-grid').innerHTML = (data.layers || []).map((l) => {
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
      out.innerHTML = '<div class="hint">No results found. Try a broader search.</div>';
      return;
    }
    out.innerHTML = items.map((it) => `
      <div class="layer-card on ${it.risk_level === 'lab_warning' ? 'warn' : ''}">
        <div class="layer-top">
          <div>
            <div class="layer-name">${esc(it.name)}</div>
            <span class="layer-cat">${esc(it.language)} • ${it.source === 'crates' ? 'downloads' : '★'} ${Number(it.stars).toLocaleString()}${it.risk_level === 'lab_warning' ? ' • Experimental' : ''}</span>
          </div>
          <button type="button" class="btn-primary btn-add-found"
            data-id="${esc(it.id)}" data-name="${esc(it.name)}" data-url="${esc(it.repo_url)}"
            data-ref="${esc(it.default_branch)}" data-desc="${esc(it.description)}" data-risk="${esc(it.risk_level)}">+ Add</button>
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
      btn.textContent = 'Added ✓';
      await loadLayers();
      toast(`Added ${btn.dataset.name} to your OS`);
    } else {
      btn.disabled = false;
      toast(res.error || 'Could not add layer');
    }
  });

  async function loadModels() {
    const ext = document.getElementById('model-ext-toggle').checked ? '1' : '0';
    const data = await api(`/api/models?external=${ext}`);
    document.getElementById('models-grid').innerHTML = (data.models || []).map((m) => {
      const [label, cls] = FRIENDLY_FIT[m.fit] || [m.fit, ''];
      const disk = m.installed ? `Downloaded (${(m.size_bytes / (1024 * 1024)).toFixed(1)} MB)` : 'Not downloaded yet';
      return `
        <div class="model-card">
          <div class="row-between">
            <div class="model-role">${esc(m.name)}</div>
            <span class="pill ${cls}">${esc(label)}</span>
          </div>
          <div class="model-file">${esc(m.model_file)}</div>
          <div class="hint">${esc(disk)}</div>
          <div class="model-foot">
            <span class="hint">${m.device === 'cpu' ? 'Runs on CPU' : 'Uses GPU'}</span>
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

  async function loadResearch() {
    const data = await api(`/api/research?profile=${encodeURIComponent(activeProfile)}`);
    const last = data.meta.last_scan_ts ? new Date(data.meta.last_scan_ts * 1000).toLocaleString() : 'never';
    document.getElementById('radar-meta').textContent = `Last checked: ${last} • ${data.meta.scan_due ? 'Check recommended' : 'Up to date'}`;
    const byId = {};
    (data.state || []).forEach((s) => { byId[s.layer_id] = s; });

    document.getElementById('radar-list').innerHTML = (data.layers || []).filter((l) => l.upstream_repo).map((l) => {
      const s = byId[l.id] || {};
      const st = s.status || 'NOT_CHECKED';
      const friendly = st === 'UP_TO_DATE' ? ['Up to date', 'ok'] : (st === 'UPDATE_AVAILABLE' ? ['Update available', 'warn'] : (st === 'UNREACHABLE' ? ['Offline / Unreachable', ''] : ['Not checked yet', '']));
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

    document.getElementById('packets-list').innerHTML = (data.packets || []).length
      ? data.packets.map((p) => `<div class="mini-item"><strong>${esc(p.name)}</strong><div class="hint">${esc(p.preview)}</div></div>`).join('')
      : '<div class="hint">No saved summaries yet. Click "Check for Updates (Free)" first.</div>';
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
      toast('Scanning repos & summarizing top updates locally…');
      const res = await api('/api/research/smart-refresh', { profile: activeProfile });
      await loadResearch();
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
        toast(res.ok ? `Backed up & updated ${up.dataset.upgradePin} → ${res.new_ref}` : `Rolled back: ${res.error || 'validation failed'}`);
        await loadResearch();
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
      toast(res.ok ? `Saved summary: ${res.packet_path}` : `Local AI unavailable: ${res.error || res.status}`);
      await loadResearch();
    } finally {
      btn.disabled = false;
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

  async function startJob(recipe) {
    const term = document.getElementById('build-console');
    const pill = document.getElementById('job-pill');
    const btnCancel = document.getElementById('btn-cancel-job');
    const btnDiag = document.getElementById('btn-diagnose-job');
    term.textContent = '';
    btnDiag.disabled = true;
    const res = await api('/api/jobs/start', { recipe, profile: activeProfile });
    if (!res.ok) {
      term.textContent = JSON.stringify(res, null, 2);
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
      toast(ok ? `${recipe} completed!` : `${recipe}: ${summary.status}`);
    });
  }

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
        <td>${t.attempts}/${t.max_attempts}</td>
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
      'Removing unused toolchains so CUDA + Bazzite base layers fit comfortably on the free runner.',
    'Sign pushed image digest (keyless OIDC)':
      'Signing the published container digest with Sigstore Cosign.',
  };

  function fmtDur(sec) {
    if (sec === null || sec === undefined || Number.isNaN(Number(sec))) return '';
    const s = Math.max(0, Math.floor(Number(sec)));
    const m = Math.floor(s / 60);
    const r = s % 60;
    return `${String(m).padStart(2, '0')}:${String(r).padStart(2, '0')}`;
  }

  let ciPollEnabled = true;
  let ciPollTimer = null;

  function ciPillInfo(status, conclusion) {
    if (status === 'completed') {
      if (conclusion === 'success') return ['Passed ✓', 'ok'];
      if (conclusion === 'failure') return ['Failed ✗', 'bad'];
      return [conclusion || 'Completed', 'warn'];
    }
    if (status === 'in_progress') return ['Building…', 'warn'];
    if (status === 'queued' || status === 'waiting') return ['Queued', ''];
    return [status || 'Idle', ''];
  }

  async function loadCiStatus() {
    const badge = document.getElementById('ci-status-badge');
    const meta = document.getElementById('ci-meta');
    const list = document.getElementById('ci-jobs-list');
    if (!badge || !meta || !list) return;
    try {
      const data = await api('/api/ci-status');
      if (!data.ok) {
        badge.textContent = 'Offline';
        badge.className = 'pill bad';
        meta.textContent = data.error || 'Could not reach GitHub Actions.';
        list.textContent = '';
        return;
      }
      const runs = data.runs || [];
      if (!runs.length) {
        badge.textContent = 'No Runs';
        badge.className = 'pill';
        meta.textContent = `${data.repo} • No workflow runs yet.`;
        list.textContent = '';
        return;
      }
      const latest = runs[0];
      const [label, cls] = ciPillInfo(latest.status, latest.conclusion);
      badge.textContent = label;
      badge.className = 'pill ' + cls;
      const updated = latest.updated_at ? new Date(latest.updated_at).toLocaleTimeString() : '';
      const warnNote = data.warning ? ` • ${data.warning}` : '';
      meta.textContent = `${data.repo} • Run #${latest.id} (${latest.head_branch}@${latest.head_sha}) • ${latest.display_title || latest.name}${updated ? ' • Updated ' + updated : ''}${warnNote}`;

      const jobs = data.jobs || [];
      list.innerHTML = jobs.map((j) => {
        const icon = j.status === 'completed' ? (CI_ICON[j.conclusion] || '•') : (CI_ICON[j.status] || '○');
        const [, jcls] = ciPillInfo(j.status, j.conclusion);
        const jdur = fmtDur(j.duration_s);
        const activeBanner = j.active_step
          ? `<div class="hint mt" style="padding:8px 10px;border-radius:8px;background:rgba(245,158,11,0.12);border:1px solid rgba(245,158,11,0.3)"><strong>Currently Working On:</strong> ${esc(j.active_step)}${CI_STEP_INFO[j.active_step] ? '<br />' + esc(CI_STEP_INFO[j.active_step]) : ''}</div>`
          : '';
        const stepsHtml = (j.steps || []).map((s) => {
          const sicon = s.status === 'completed' ? (CI_ICON[s.conclusion] || '•') : (CI_ICON[s.status] || '○');
          const sdur = fmtDur(s.duration_s);
          const durHtml = sdur ? `<span style="opacity:0.75;font-variant-numeric:tabular-nums">${esc(sdur)}</span>` : '';
          return `<div class="hint row-between" style="padding:2px 0 2px 14px"><span>${esc(sicon)} ${esc(s.name)}</span>${durHtml}</div>`;
        }).join('');
        return `
          <div style="border:1px solid rgba(148,163,184,0.22);border-radius:10px;padding:10px 12px;margin-bottom:8px">
            <div class="row-between">
              <strong>${esc(icon)} ${esc(j.name)}${jdur ? ' <span class="hint" style="font-weight:400">(' + esc(jdur) + ')</span>' : ''}</strong>
              <div class="inline-group">
                <button type="button" class="btn-soft" data-ci-logs="${esc(j.id)}">View Logs</button>
                <span class="pill ${esc(jcls)}">${esc(j.conclusion || j.status)}</span>
              </div>
            </div>
            ${activeBanner}
            <div class="mt">${stepsHtml}</div>
            <pre class="code-box mt hidden" id="ci-log-${esc(j.id)}"></pre>
          </div>`;
      }).join('');
    } catch (err) {
      badge.textContent = 'Error';
      badge.className = 'pill bad';
      meta.textContent = String(err);
    }
  }

  document.getElementById('ci-jobs-list').addEventListener('click', async (ev) => {
    const btn = ev.target.closest('button[data-ci-logs]');
    if (!btn) return;
    const jobId = btn.dataset.ciLogs;
    const box = document.getElementById(`ci-log-${jobId}`);
    if (!box) return;
    box.classList.remove('hidden');
    box.textContent = 'Loading job logs…';
    const res = await api(`/api/ci-logs?job_id=${encodeURIComponent(jobId)}`);
    box.textContent = res.ok ? (res.lines || []).join('\n') : (res.error || 'Logs unavailable.');
  });

  function startCiPolling() {
    clearInterval(ciPollTimer);
    if (ciPollEnabled) {
      ciPollTimer = setInterval(() => {
        if (currentStep === 5) loadCiStatus();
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

  loadOverview();
  applyProVisibility();
  loadCiStatus();
  startCiPolling();
})();
