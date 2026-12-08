function showToast(msg) {
  const el = document.getElementById('toast');
  if (!el) return;
  el.textContent = msg;
  el.classList.add('show');
  setTimeout(() => el.classList.remove('show'), 2800);
}

function escapeHtml(str) {
  return String(str || '').replace(/[&<>"']/g, m => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[m]));
}

async function loadStatus() {
  try {
    const res = await fetch('/api/status');
    if (!res.ok) return;
    const payload = await res.json();
    if (payload.status === 'ok' && payload.data) renderData(payload.data);
  } catch (e) {}
}

function renderData(d) {
  const badge = document.getElementById('status-badge');
  const toggleBtn = document.getElementById('btn-toggle');
  if (badge) {
    badge.className = 'badge';
    if (d.paused_seconds > 0) {
      badge.classList.add('paused');
      badge.textContent = `Paused (${Math.ceil(d.paused_seconds / 60)}m)`;
    } else if (d.active && d.dnsmasq_running) {
      badge.classList.add('active');
      badge.textContent = 'Blocking Active';
    } else if (d.enabled) {
      badge.classList.add('paused');
      badge.textContent = 'Pending Update';
    } else {
      badge.classList.add('disabled');
      badge.textContent = 'Disabled';
    }
  }
  if (toggleBtn) {
    toggleBtn.textContent = d.active ? 'Disable' : 'Enable';
    toggleBtn.dataset.active = d.active ? '1' : '0';
  }
  document.getElementById('dns-ip').textContent = d.dns_ip || '127.0.0.1';
  document.getElementById('stat-total').textContent = (d.total_queries ?? 0).toLocaleString();
  document.getElementById('stat-blocked').textContent = (d.blocked_queries ?? 0).toLocaleString();
  document.getElementById('stat-percent').textContent = `${d.percent_blocked ?? 0}%`;
  document.getElementById('stat-domains').textContent = (d.domains_count ?? 0).toLocaleString();
  document.getElementById('last-updated').textContent = `Last updated: ${d.last_updated || 'Never'}`;
  document.getElementById('upstream-select').value = d.upstream || 'cloudflare';

  const listsWrap = document.getElementById('lists-wrap');
  listsWrap.innerHTML = '';
  (d.lists || []).forEach(lst => {
    const lbl = document.createElement('label');
    lbl.className = 'list-item';
    const cb = document.createElement('input');
    cb.type = 'checkbox';
    cb.checked = !!lst.enabled;
    cb.addEventListener('change', async () => {
      showToast(`Updating ${lst.name}...`);
      const r = await fetch('/api/list', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ id: lst.id, enabled: cb.checked }),
      });
      if (r.ok) loadStatus();
    });
    const span = document.createElement('span');
    span.textContent = lst.name;
    lbl.append(cb, span);
    listsWrap.appendChild(lbl);
  });

  const rulesWrap = document.getElementById('rules-wrap');
  rulesWrap.innerHTML = '';
  const addChip = (dom, kind) => {
    const chip = document.createElement('span');
    chip.className = `rule-chip ${kind}`;
    chip.textContent = `${kind === 'allow' ? 'Allow' : 'Block'}: ${dom}`;
    const rm = document.createElement('button');
    rm.type = 'button';
    rm.textContent = '×';
    rm.addEventListener('click', async () => {
      await fetch('/api/domain', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: kind === 'allow' ? 'remove_allow' : 'remove_block', domain: dom }),
      });
      loadStatus();
    });
    chip.appendChild(rm);
    rulesWrap.appendChild(chip);
  };
  (d.whitelist || []).forEach(dom => addChip(dom, 'allow'));
  (d.blacklist || []).forEach(dom => addChip(dom, 'block'));

  const topBody = document.getElementById('top-blocked');
  const items = d.top_blocked || [];
  topBody.innerHTML = items.length
    ? items.map(x => `<tr><td>${escapeHtml(x.domain)}</td><td>${x.count}</td></tr>`).join('')
    : '<tr><td colspan="2">No blocked queries yet</td></tr>';

  const qBody = document.getElementById('recent-queries');
  const qs = d.recent_queries || [];
  if (!qs.length) {
    qBody.innerHTML = '<tr><td colspan="4">No DNS queries logged yet</td></tr>';
  } else {
    qBody.innerHTML = '';
    qs.slice(0, 25).forEach(q => {
      const tr = document.createElement('tr');
      const nextAct = q.status === 'blocked' ? 'allow' : 'block';
      tr.innerHTML = `<td>${escapeHtml(q.time)}</td><td>${escapeHtml(q.domain)}</td><td class="st-${escapeHtml(q.status)}">${escapeHtml(q.status)}</td>`;
      const tdAct = document.createElement('td');
      const btn = document.createElement('button');
      btn.className = 'btn';
      btn.style.padding = '2px 8px';
      btn.style.fontSize = '11px';
      btn.textContent = nextAct === 'allow' ? 'Allow' : 'Block';
      btn.addEventListener('click', async () => {
        const r = await fetch('/api/domain', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ action: nextAct, domain: q.domain }),
        });
        if (r.ok) { showToast(`${nextAct}ed ${q.domain}`); loadStatus(); }
      });
      tdAct.appendChild(btn);
      tr.appendChild(tdAct);
      qBody.appendChild(tr);
    });
  }
}

document.getElementById('btn-toggle').addEventListener('click', async (e) => {
  const active = e.target.dataset.active === '1';
  const r = await fetch('/api/toggle', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ enabled: !active }),
  });
  if (r.ok) { const p = await r.json(); renderData(p.data); }
});

document.getElementById('btn-pause').addEventListener('click', async () => {
  const r = await fetch('/api/toggle', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ pause_minutes: 5 }),
  });
  if (r.ok) { const p = await r.json(); renderData(p.data); showToast('Paused for 5 minutes'); }
});

document.getElementById('btn-update').addEventListener('click', async (e) => {
  e.target.disabled = true;
  showToast('Downloading blocklists...');
  try {
    const r = await fetch('/api/update', { method: 'POST' });
    const p = await r.json();
    if (r.ok && p.data) {
      showToast(`Updated (${(p.data.domains_count || 0).toLocaleString()} domains)`);
      loadStatus();
    }
  } finally {
    e.target.disabled = false;
  }
});

document.getElementById('upstream-select').addEventListener('change', async (e) => {
  const r = await fetch('/api/upstream', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ upstream: e.target.value }),
  });
  if (r.ok) { showToast('Upstream DNS updated'); loadStatus(); }
});

async function submitDomain(action) {
  const inp = document.getElementById('domain-input');
  const dom = inp.value.trim();
  if (!dom) return;
  const r = await fetch('/api/domain', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ action, domain: dom }),
  });
  const p = await r.json();
  if (r.ok && p.status === 'ok') {
    inp.value = '';
    if (p.adblock) renderData(p.adblock);
    showToast(`${action}ed ${p.domain}`);
  } else {
    showToast(p.message || 'Invalid domain');
  }
}
document.getElementById('btn-allow').addEventListener('click', () => submitDomain('allow'));
document.getElementById('btn-block').addEventListener('click', () => submitDomain('block'));

document.getElementById('btn-add-list').addEventListener('click', async () => {
  const name = document.getElementById('custom-list-name').value.trim();
  const url = document.getElementById('custom-list-url').value.trim();
  if (!url) return;
  showToast('Adding & downloading list...');
  const r = await fetch('/api/add-list', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name, url }),
  });
  const p = await r.json();
  if (r.ok && p.status === 'ok') {
    document.getElementById('custom-list-name').value = '';
    document.getElementById('custom-list-url').value = '';
    loadStatus();
    showToast('Custom list added');
  } else {
    showToast(p.data?.message || 'Failed to add list');
  }
});

loadStatus();
setInterval(loadStatus, 6000);
