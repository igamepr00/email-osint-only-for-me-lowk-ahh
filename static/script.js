/* ── state ─────────────────────────────────────────────────────── */
let currentData = null;

/* ── investigate ────────────────────────────────────────────────── */
async function investigate() {
  const email = document.getElementById('email-input').value.trim();
  if (!email || !email.includes('@')) { setStatus('> Invalid email address', 'error'); return; }

  const btn = document.getElementById('investigate-btn');
  btn.disabled = true;
  setStatus('> Initiating OSINT scan across all sources...', '');
  document.getElementById('results-section').classList.add('hidden');

  const steps = [
    '> Querying holehe (120+ social platforms)...',
    '> Checking HIBP breach database...',
    '> Scanning LeakCheck.io...',
    '> Querying BreachDirectory...',
    '> Checking Proxynova / COMB (3.2B records)...',
    '> Checking DeHashed...',
    '> Scanning infostealer logs (Hudson Rock)...',
    '> Fetching email reputation...',
    '> Aggregating & scoring results...'
  ];
  let stepIdx = 0;
  const stepInterval = setInterval(() => {
    if (stepIdx < steps.length) setStatus(steps[stepIdx++], '');
  }, 2200);

  try {
    const res = await fetch('/api/lookup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email,
        hibp_key:       localStorage.getItem('hibp_key') || '',
        leakcheck_key:  localStorage.getItem('leakcheck_key') || '',
        rapidapi_key:   localStorage.getItem('rapidapi_key') || '',
        dehashed_email: localStorage.getItem('dehashed_email') || '',
        dehashed_key:   localStorage.getItem('dehashed_key') || '',
      })
    });
    clearInterval(stepInterval);
    if (!res.ok) {
      const err = await res.json();
      setStatus('> Error: ' + (err.error || 'Unknown'), 'error');
      btn.disabled = false; return;
    }
    currentData = await res.json();
    setStatus('> Scan complete', 'ok');
    renderResults(currentData);
  } catch (e) {
    clearInterval(stepInterval);
    setStatus('> Connection error: ' + e.message, 'error');
  } finally {
    btn.disabled = false;
  }
}

/* ── render ─────────────────────────────────────────────────────── */
function renderResults(data) {
  document.getElementById('result-email').textContent = data.email;

  const risk = data.risk || {};
  const badge = document.getElementById('risk-badge');
  badge.textContent = (risk.level || 'UNKNOWN') + ' RISK';
  badge.className = 'risk-badge ' + (risk.level || '');

  const rf = document.getElementById('risk-factors');
  rf.innerHTML = '';
  (risk.factors || []).forEach(f => {
    const tag = document.createElement('span');
    tag.className = 'risk-factor-tag'; tag.textContent = f; rf.appendChild(tag);
  });

  const socialAccounts = (data.social_accounts || []).filter(s => s.exists);
  const realBreaches   = (data.breaches || []).filter(b => !b.skipped && !b.error);
  document.getElementById('social-count').textContent = socialAccounts.length;
  document.getElementById('breach-count').textContent = realBreaches.length;

  renderSummary(data, socialAccounts, realBreaches);
  renderSocial(socialAccounts);
  renderBreaches(data.breaches || []);
  renderLogs(data.infostealer || {});
  switchTab('summary');

  document.getElementById('results-section').classList.remove('hidden');
  document.getElementById('results-section').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function renderSummary(data, social, breaches) {
  document.getElementById('stat-social').textContent = social.length;
  const hibpSkipped = (data.breaches || []).some(b => b.skipped && b.source === 'HIBP');
  document.getElementById('stat-breaches').textContent = breaches.length + (hibpSkipped ? '+?' : '');
  const stealerEl = document.getElementById('stat-stealer');
  stealerEl.textContent = data.infostealer?.error ? '?' : (data.infostealer?.found ? '⚠ YES' : 'CLEAN');
  stealerEl.style.color = data.infostealer?.found ? 'var(--accent2)' : 'var(--accent3)';
  stealerEl.style.textShadow = data.infostealer?.found ? 'var(--glow-red)' : 'var(--glow-green)';
  document.getElementById('stat-rep').textContent = (data.reputation?.reputation || '?').toUpperCase();

  // Source breakdown
  const sourceMap = {};
  (data.breaches || []).forEach(b => {
    const src = b.source || 'Unknown';
    if (!sourceMap[src]) sourceMap[src] = { found: 0, skipped: false, error: false };
    if (b.skipped) sourceMap[src].skipped = true;
    else if (b.error) sourceMap[src].error = true;
    else sourceMap[src].found++;
  });

  const rep = data.reputation || {};
  const details = rep.details || {};
  const lines = [];
  lines.push('── BREACH SOURCES ────────────────────────');
  Object.entries(sourceMap).forEach(([src, s]) => {
    if (s.skipped) lines.push(`  ${src}: [SKIPPED — add key in Settings]`);
    else if (s.error) lines.push(`  ${src}: [ERROR]`);
    else lines.push(`  ${src}: ${s.found} breach(es) found`);
  });
  lines.push('');
  lines.push('── EMAIL INTELLIGENCE ────────────────────');
  if (rep.references !== undefined)    lines.push(`  References:         ${rep.references}`);
  if (details.deliverable !== undefined) lines.push(`  Deliverable:        ${details.deliverable}`);
  if (details.free_provider !== undefined) lines.push(`  Free provider:      ${details.free_provider}`);
  if (details.disposable !== undefined) lines.push(`  Disposable:         ${details.disposable}`);
  if (details.spam !== undefined)       lines.push(`  Known spam source:  ${details.spam}`);
  if (details.malicious_activity !== undefined) lines.push(`  Malicious activity: ${details.malicious_activity}`);
  if (details.blacklisted !== undefined) lines.push(`  Blacklisted:        ${details.blacklisted}`);
  if (details.mx_records !== undefined) lines.push(`  MX records:         ${details.mx_records}`);
  if (details.valid_mx !== undefined)   lines.push(`  Valid MX:           ${details.valid_mx}`);
  if (rep.profiles?.length)             lines.push(`  Known profiles:     ${rep.profiles.join(', ')}`);

  document.getElementById('summary-details').innerHTML = lines.join('\n');
}

function renderSocial(accounts) {
  const el = document.getElementById('social-list');
  if (!accounts.length) { el.innerHTML = '<div class="empty-state">No social accounts found.</div>'; return; }
  el.innerHTML = accounts.map(a => `
    <div class="result-card">
      <div class="card-title">
        <span class="tag-found">✓</span> ${escHtml(a.platform)}
        ${a.url ? `<a href="${escHtml(a.url)}" target="_blank" rel="noopener">↗ visit</a>` : ''}
      </div>
      ${a.method ? `<div class="card-meta">Method: ${escHtml(a.method)}</div>` : ''}
    </div>`).join('');
}

/* ── BREACH CARDS (the big upgrade) ────────────────────────────── */
function renderBreaches(breaches) {
  const el = document.getElementById('breach-list');

  // Separate skipped/error messages from real results
  const skipped = breaches.filter(b => b.skipped);
  const errors  = breaches.filter(b => b.error && !b.skipped);
  const real    = breaches.filter(b => !b.skipped && !b.error);

  if (!real.length && !skipped.length && !errors.length) {
    el.innerHTML = '<div class="empty-state">No breaches found across all sources.</div>';
    return;
  }

  // Sort: sensitive first, then by pwn_count desc
  real.sort((a, b) => {
    if (a.is_sensitive && !b.is_sensitive) return -1;
    if (!a.is_sensitive && b.is_sensitive) return 1;
    return (b.pwn_count || 0) - (a.pwn_count || 0);
  });

  const cards = real.map((b, i) => buildBreachCard(b, i)).join('');

  const skipNotes = skipped.map(s => `
    <div class="skip-note">
      <span class="skip-src">${escHtml(s.source || '?')}</span>
      ${escHtml(s.reason || 'Skipped')} —
      <a href="/settings" style="color:var(--accent)">Add key in Settings ↗</a>
    </div>`).join('');

  const errorNotes = errors.map(e => `
    <div class="skip-note error-note">
      <span class="skip-src">${escHtml(e.source || '?')}</span>
      Error: ${escHtml(e.error || 'Unknown error')}
    </div>`).join('');

  el.innerHTML = (skipNotes || errorNotes)
    ? `<div class="source-notes">${skipNotes}${errorNotes}</div>${cards}`
    : cards;
}

function buildBreachCard(b, idx) {
  const id = 'breach-' + idx;
  const pwnFmt = b.pwn_count ? formatNumber(b.pwn_count) : null;

  // Flags row
  const flags = [];
  if (b.is_verified)    flags.push(`<span class="flag flag-ok">✓ VERIFIED</span>`);
  if (b.is_fabricated)  flags.push(`<span class="flag flag-warn">⚠ FABRICATED</span>`);
  if (b.is_sensitive)   flags.push(`<span class="flag flag-red">🔒 SENSITIVE</span>`);
  if (b.is_retired)     flags.push(`<span class="flag flag-dim">RETIRED</span>`);
  if (b.is_spam_list)   flags.push(`<span class="flag flag-warn">SPAM LIST</span>`);
  if (b.is_malware)     flags.push(`<span class="flag flag-red">MALWARE</span>`);

  // Data class chips
  const chips = (b.data_classes || []).map(dc =>
    `<span class="data-chip ${chipClass(dc)}">${escHtml(dc)}</span>`
  ).join('');

  // Source badge colour
  const srcColor = {
    'HIBP': '#00e5ff', 'LeakCheck': '#39ff7e', 'Proxynova/COMB': '#a78bfa',
    'BreachDirectory': '#fb923c', 'DeHashed': '#f472b6'
  }[b.source] || '#4a6a8a';

  // Extra detail rows
  const extras = [];
  if (b.added_date)    extras.push(`<div class="detail-row"><span class="dl">ADDED TO DB</span><span class="dv">${escHtml(b.added_date)}</span></div>`);
  if (b.modified_date) extras.push(`<div class="detail-row"><span class="dl">LAST MODIFIED</span><span class="dv">${escHtml(b.modified_date)}</span></div>`);
  if (b.is_subscription_free !== undefined)
    extras.push(`<div class="detail-row"><span class="dl">FREE SUBSCRIPTION</span><span class="dv">${b.is_subscription_free ? 'YES' : 'NO'}</span></div>`);

  // DeHashed entries table
  let entriesHtml = '';
  if (b.entries?.length) {
    const rows = b.entries.slice(0,10).map(e => {
      const cells = Object.entries(e).map(([k,v]) =>
        `<td class="etd"><span class="ek">${escHtml(k)}</span> <span class="ev">${escHtml(String(v))}</span></td>`
      ).join('');
      return `<tr>${cells}</tr>`;
    }).join('');
    entriesHtml = `
      <div class="entries-section">
        <div class="entries-label">LEAKED RECORDS (${b.entries.length} shown):</div>
        <div class="entries-scroll"><table class="entries-table">${rows}</table></div>
      </div>`;
  }

  // LeakCheck sample / BreachDirectory password hint
  let sampleHtml = '';
  if (b.sample && Object.keys(b.sample).length) {
    const srows = Object.entries(b.sample).map(([k,v]) =>
      `<div class="detail-row"><span class="dl">${escHtml(k.toUpperCase())}</span><span class="dv">${escHtml(String(v))}</span></div>`
    ).join('');
    sampleHtml = `<div class="sample-section"><div class="entries-label">LEAKED FIELD SAMPLES:</div>${srows}</div>`;
  }
  if (b.password_hint) {
    sampleHtml += `<div class="detail-row"><span class="dl">PASSWORD HINT</span><span class="dv tag-breach">${escHtml(b.password_hint)}</span></div>`;
  }
  if (b.redacted_samples?.length) {
    sampleHtml += `<div class="sample-section"><div class="entries-label">REDACTED COMB SAMPLES:</div>` +
      b.redacted_samples.map(s => `<div class="detail-row"><span class="dv" style="color:var(--text-dim)">${escHtml(s)}</span></div>`).join('') +
      `</div>`;
  }
  if (b.sample_count)
    extras.push(`<div class="detail-row"><span class="dl">COMB MATCHES</span><span class="dv tag-breach">${b.sample_count} record(s)</span></div>`);

  return `
  <div class="breach-card" id="${id}">
    <div class="breach-header" onclick="toggleBreachCard('${id}')">
      <div class="breach-left">
        <span class="breach-source-badge" style="border-color:${srcColor};color:${srcColor}">${escHtml(b.source || '?')}</span>
        <div class="breach-title-block">
          <span class="breach-name">${escHtml(b.title || b.name || 'Unknown Breach')}</span>
          ${b.domain ? `<span class="breach-domain">· ${escHtml(b.domain)}</span>` : ''}
        </div>
      </div>
      <div class="breach-right">
        ${pwnFmt ? `<span class="pwn-count">${pwnFmt} <span style="font-size:.65rem;opacity:.7">ACCOUNTS</span></span>` : ''}
        <span class="expand-arrow" id="${id}-arrow">▼</span>
      </div>
    </div>

    <div class="breach-meta-row">
      ${b.date ? `<span class="meta-pill">📅 ${escHtml(b.date)}</span>` : ''}
      ${flags.join('')}
    </div>

    ${chips ? `<div class="data-chips">${chips}</div>` : ''}

    <div class="breach-body hidden" id="${id}-body">
      ${b.description ? `<div class="breach-description">${escHtml(b.description)}</div>` : ''}

      <div class="detail-grid">
        ${b.domain ? `<div class="detail-row"><span class="dl">DOMAIN</span><span class="dv">${escHtml(b.domain)}</span></div>` : ''}
        ${b.date ? `<div class="detail-row"><span class="dl">BREACH DATE</span><span class="dv">${escHtml(b.date)}</span></div>` : ''}
        ${pwnFmt ? `<div class="detail-row"><span class="dl">PWNED ACCOUNTS</span><span class="dv tag-breach">${pwnFmt}</span></div>` : ''}
        ${extras.join('')}
        <div class="detail-row"><span class="dl">VERIFIED</span><span class="dv ${b.is_verified?'tag-found':'tag-dim'}">${b.is_verified ? 'YES' : 'NO'}</span></div>
        <div class="detail-row"><span class="dl">FABRICATED</span><span class="dv ${b.is_fabricated?'tag-breach':'tag-found'}">${b.is_fabricated ? 'YES' : 'NO'}</span></div>
        <div class="detail-row"><span class="dl">SENSITIVE</span><span class="dv ${b.is_sensitive?'tag-breach':'tag-dim'}">${b.is_sensitive ? 'YES' : 'NO'}</span></div>
        <div class="detail-row"><span class="dl">SPAM LIST</span><span class="dv">${b.is_spam_list ? 'YES' : 'NO'}</span></div>
        <div class="detail-row"><span class="dl">MALWARE</span><span class="dv ${b.is_malware?'tag-breach':'tag-dim'}">${b.is_malware ? 'YES' : 'NO'}</span></div>
        <div class="detail-row"><span class="dl">RETIRED</span><span class="dv">${b.is_retired ? 'YES' : 'NO'}</span></div>
      </div>

      ${entriesHtml}
      ${sampleHtml}
    </div>
  </div>`;
}

function toggleBreachCard(id) {
  const body  = document.getElementById(id + '-body');
  const arrow = document.getElementById(id + '-arrow');
  const card  = document.getElementById(id);
  if (body.classList.contains('hidden')) {
    body.classList.remove('hidden');
    arrow.textContent = '▲';
    card.classList.add('expanded');
  } else {
    body.classList.add('hidden');
    arrow.textContent = '▼';
    card.classList.remove('expanded');
  }
}

function chipClass(dc) {
  const d = dc.toLowerCase();
  if (d.includes('password'))  return 'chip-red';
  if (d.includes('email'))     return 'chip-blue';
  if (d.includes('phone'))     return 'chip-orange';
  if (d.includes('address') || d.includes('location')) return 'chip-yellow';
  if (d.includes('ip'))        return 'chip-purple';
  if (d.includes('credit') || d.includes('payment') || d.includes('bank')) return 'chip-red';
  if (d.includes('social security') || d.includes('ssn')) return 'chip-red';
  if (d.includes('date of birth') || d.includes('dob')) return 'chip-orange';
  if (d.includes('name'))      return 'chip-dim';
  return 'chip-dim';
}

function formatNumber(n) {
  if (n >= 1e9) return (n / 1e9).toFixed(1) + 'B';
  if (n >= 1e6) return (n / 1e6).toFixed(1) + 'M';
  if (n >= 1e3) return (n / 1e3).toFixed(1) + 'K';
  return String(n);
}

/* ── logs ───────────────────────────────────────────────────────── */
function renderLogs(stealer) {
  const el = document.getElementById('logs-content');
  if (stealer.error) { el.innerHTML = `<div class="log-error">> Hudson Rock API error: ${escHtml(stealer.error)}</div>`; return; }
  if (stealer.found) {
    const list = (stealer.stealers || []).map(s => {
      const lines = Object.entries(s).filter(([k]) => k !== '_id')
        .map(([k, v]) => `  ${k}: ${JSON.stringify(v)}`).join('\n');
      return `<div class="result-card" style="margin-bottom:10px"><div class="card-meta">${escHtml(lines)}</div></div>`;
    }).join('');
    el.innerHTML = `<div class="log-found">⚠ EMAIL FOUND IN INFOSTEALER LOGS<br>Total records: ${stealer.count || '?'}<br>Appears in malware-harvested credential databases.</div>${list ? '<div style="margin-top:16px">'+list+'</div>' : ''}`;
  } else {
    el.innerHTML = `<div class="log-clean">✓ NOT FOUND IN INFOSTEALER LOGS<br>No records in Hudson Rock's database.</div>`;
  }
}

/* ── D3 graph ───────────────────────────────────────────────────── */
function renderGraph(data) {
  const svg = d3.select('#osint-graph');
  svg.selectAll('*').remove();
  const container = document.getElementById('graph-container');
  const W = container.clientWidth, H = container.clientHeight;
  svg.attr('viewBox', `0 0 ${W} ${H}`);

  const nodes = [{ id: data.email, type: 'email', label: data.email }];
  const links = [];

  (data.social_accounts || []).filter(s => s.exists).forEach(s => {
    const id = 'social_' + s.platform;
    nodes.push({ id, type: 'social', label: s.platform });
    links.push({ source: data.email, target: id });
  });

  (data.breaches || []).filter(b => !b.skipped && !b.error && b.name).forEach(b => {
    const id = 'breach_' + b.name + '_' + (b.source||'');
    if (!nodes.find(n => n.id === id)) {
      nodes.push({ id, type: 'breach', label: b.name, source: b.source });
      links.push({ source: data.email, target: id });
    }
  });

  if (data.infostealer?.found) {
    nodes.push({ id: 'stealer', type: 'stealer', label: 'Infostealer' });
    links.push({ source: data.email, target: 'stealer' });
  }

  const colorMap = { email: '#00e5ff', social: '#39ff7e', breach: '#ff3864', stealer: '#ffb300' };
  const sim = d3.forceSimulation(nodes)
    .force('link', d3.forceLink(links).id(d => d.id).distance(110))
    .force('charge', d3.forceManyBody().strength(-280))
    .force('center', d3.forceCenter(W / 2, H / 2))
    .force('collision', d3.forceCollide(38));

  const g = svg.append('g');
  svg.call(d3.zoom().scaleExtent([0.2, 4]).on('zoom', e => g.attr('transform', e.transform)));

  const link = g.append('g').selectAll('line').data(links).join('line')
    .attr('stroke', '#1e2d3d').attr('stroke-width', 1.5);

  const node = g.append('g').selectAll('g').data(nodes).join('g')
    .call(d3.drag()
      .on('start', (e, d) => { if (!e.active) sim.alphaTarget(0.3).restart(); d.fx = d.x; d.fy = d.y; })
      .on('drag',  (e, d) => { d.fx = e.x; d.fy = e.y; })
      .on('end',   (e, d) => { if (!e.active) sim.alphaTarget(0); d.fx = null; d.fy = null; })
    );

  node.append('circle')
    .attr('r', d => d.type === 'email' ? 22 : 13)
    .attr('fill', d => colorMap[d.type] + '22')
    .attr('stroke', d => colorMap[d.type])
    .attr('stroke-width', d => d.type === 'email' ? 2.5 : 1.5)
    .style('filter', d => `drop-shadow(0 0 6px ${colorMap[d.type]}88)`);

  node.append('text')
    .text(d => d.label.length > 14 ? d.label.slice(0, 12) + '…' : d.label)
    .attr('text-anchor', 'middle').attr('dy', d => d.type === 'email' ? 36 : 26)
    .attr('fill', d => colorMap[d.type])
    .attr('font-family', 'Share Tech Mono, monospace')
    .attr('font-size', d => d.type === 'email' ? '11px' : '9px')
    .style('pointer-events', 'none');

  sim.on('tick', () => {
    link.attr('x1', d => d.source.x).attr('y1', d => d.source.y)
        .attr('x2', d => d.target.x).attr('y2', d => d.target.y);
    node.attr('transform', d => `translate(${d.x},${d.y})`);
  });
}

/* ── tabs ───────────────────────────────────────────────────────── */
function switchTab(name) {
  document.querySelectorAll('.tab-pane').forEach(p => { p.classList.remove('active'); p.classList.add('hidden'); });
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  const pane = document.getElementById('tab-' + name);
  if (pane) { pane.classList.remove('hidden'); pane.classList.add('active'); }
  document.querySelectorAll('.tab-btn').forEach(b => { if (b.getAttribute('onclick')?.includes(name)) b.classList.add('active'); });
  if (name === 'graph' && currentData) renderGraph(currentData);
}

/* ── exports ────────────────────────────────────────────────────── */
function exportJSON() {
  if (!currentData) return;
  downloadBlob(new Blob([JSON.stringify(currentData, null, 2)], {type:'application/json'}), 'osint-report.json');
}

function exportCSV() {
  if (!currentData) return;
  const d = currentData;
  const rows = [
    ['Email OSINT Report'],
    ['Email', d.email],
    ['Risk Level', d.risk?.level || ''], ['Risk Score', d.risk?.score || ''],
    [],
    ['=== Social Accounts ==='], ['Platform','URL'],
    ...(d.social_accounts||[]).filter(s=>s.exists).map(s=>[s.platform, s.url||'']),
    [],
    ['=== Breaches ==='],
    ['Source','Name','Domain','Breach Date','Pwn Count','Data Classes','Verified','Fabricated','Sensitive','Spam List','Malware','Retired','Description'],
    ...(d.breaches||[]).filter(b=>!b.skipped&&!b.error).map(b=>[
      b.source||'', b.title||b.name||'', b.domain||'', b.date||'',
      b.pwn_count||'', (b.data_classes||[]).join('; '),
      b.is_verified?'YES':'NO', b.is_fabricated?'YES':'NO',
      b.is_sensitive?'YES':'NO', b.is_spam_list?'YES':'NO',
      b.is_malware?'YES':'NO', b.is_retired?'YES':'NO',
      (b.description||'').slice(0,300)
    ]),
    [],
    ['=== Infostealer ==='], ['Found', d.infostealer?.found?'YES':'NO'], ['Count', d.infostealer?.count||0],
    [],
    ['=== Reputation ==='], ['Score', d.reputation?.reputation||''],
    ['Suspicious', d.reputation?.suspicious?'YES':'NO'], ['References', d.reputation?.references||0],
  ];
  const csv = rows.map(r => r.map(c => `"${String(c??'').replace(/"/g,'""')}"`).join(',')).join('\n');
  downloadBlob(new Blob([csv], {type:'text/csv'}), 'osint-report.csv');
}

function exportPDF() {
  if (!currentData) return;
  const { jsPDF } = window.jspdf;
  const doc = new jsPDF({orientation:'p', unit:'mm', format:'a4'});
  const d = currentData;
  let y = 20;

  const ln = (text, size=10, bold=false, color=[200,220,240]) => {
    doc.setFontSize(size); doc.setTextColor(...color);
    doc.setFont('courier', bold?'bold':'normal');
    doc.splitTextToSize(String(text), 175).forEach(l => {
      if (y > 270) { doc.addPage(); y = 20; }
      doc.text(l, 16, y); y += size * 0.5 + 1;
    });
  };

  doc.setFillColor(8,12,16); doc.rect(0,0,210,297,'F');
  ln('EMAIL OSINT REPORT', 18, true, [0,229,255]); y += 3;
  ln(`Target: ${d.email}`, 11, false, [200,220,240]);
  ln(`Generated: ${new Date().toISOString()}`, 9, false, [74,106,138]); y += 3;

  const rc = d.risk?.level==='HIGH' ? [255,56,100] : d.risk?.level==='MEDIUM' ? [255,179,0] : [57,255,126];
  ln(`Risk: ${d.risk?.level||'?'} (score ${d.risk?.score||0}/100)`, 13, true, rc);
  if (d.risk?.factors?.length) ln('Factors: ' + d.risk.factors.join(', '), 9); y += 4;

  ln('SOCIAL ACCOUNTS', 13, true, [57,255,126]);
  const socials = (d.social_accounts||[]).filter(s=>s.exists);
  socials.length ? socials.forEach(s => ln(`  [+] ${s.platform}`, 9)) : ln('  None found.', 9, false, [74,106,138]);
  y += 4;

  ln('DATA BREACHES', 13, true, [255,56,100]);
  const breaches = (d.breaches||[]).filter(b=>!b.skipped&&!b.error);
  if (!breaches.length) { ln('  No breaches found.', 9, false, [74,106,138]); }
  else breaches.forEach(b => {
    ln(`  [${b.source||'?'}] ${b.title||b.name||'?'}`, 10, true, [255,100,120]);
    if (b.date)        ln(`    Date: ${b.date}`, 8, false, [180,200,220]);
    if (b.pwn_count)   ln(`    Pwned: ${formatNumber(b.pwn_count)} accounts`, 8, false, [180,200,220]);
    if (b.data_classes?.length) ln(`    Data: ${b.data_classes.slice(0,8).join(', ')}`, 8, false, [150,170,190]);
    const flags = [b.is_verified&&'Verified', b.is_sensitive&&'Sensitive', b.is_fabricated&&'Fabricated', b.is_malware&&'Malware'].filter(Boolean);
    if (flags.length) ln(`    Flags: ${flags.join(', ')}`, 8, false, [150,170,190]);
    if (b.description) ln(`    ${b.description.slice(0,200)}`, 7, false, [120,150,170]);
    y += 1;
  });
  y += 4;

  ln('INFOSTEALER LOGS', 13, true, [255,179,0]);
  d.infostealer?.found ? ln(`  FOUND — ${d.infostealer.count} record(s)`, 9, false, [255,56,100]) : ln('  CLEAN', 9, false, [57,255,126]);
  y += 4;

  ln('EMAIL REPUTATION', 13, true, [0,229,255]);
  const rep = d.reputation || {};
  ln(`  Score: ${(rep.reputation||'?').toUpperCase()}`, 9);
  ln(`  Suspicious: ${rep.suspicious ? 'YES' : 'NO'}`, 9);
  ln(`  References: ${rep.references ?? '?'}`, 9);

  doc.save('osint-report.pdf');
}

/* ── utils ──────────────────────────────────────────────────────── */
function setStatus(msg, type) {
  const el = document.getElementById('status-line');
  el.textContent = msg;
  el.className = 'status-line' + (type ? ' ' + type : '');
}

function escHtml(str) {
  return String(str ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('email-input')?.addEventListener('keydown', e => { if (e.key === 'Enter') investigate(); });
});