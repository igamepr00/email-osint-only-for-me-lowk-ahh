/* ── state ─────────────────────────────────────────────────────── */
let currentData = null;

/* ── investigate ────────────────────────────────────────────────── */
async function investigate() {
  const email = document.getElementById('email-input').value.trim();
  if (!email || !email.includes('@')) {
    setStatus('> Invalid email address', 'error');
    return;
  }

  const hibpKey = localStorage.getItem('hibp_key') || '';
  const btn = document.getElementById('investigate-btn');
  btn.disabled = true;

  setStatus('> Initiating OSINT scan...', '');
  document.getElementById('results-section').classList.add('hidden');

  const steps = [
    '> Querying holehe social account scanner...',
    '> Checking breach databases...',
    '> Scanning infostealer logs...',
    '> Fetching email reputation...',
    '> Aggregating results...'
  ];
  let stepIdx = 0;
  const stepInterval = setInterval(() => {
    if (stepIdx < steps.length) {
      setStatus(steps[stepIdx++], '');
    }
  }, 1800);

  try {
    const res = await fetch('/api/lookup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, hibp_key: hibpKey })
    });

    clearInterval(stepInterval);

    if (!res.ok) {
      const err = await res.json();
      setStatus('> Error: ' + (err.error || 'Unknown error'), 'error');
      btn.disabled = false;
      return;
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

  // risk badge
  const risk = data.risk || {};
  const badge = document.getElementById('risk-badge');
  badge.textContent = (risk.level || 'UNKNOWN') + ' RISK';
  badge.className = 'risk-badge ' + (risk.level || '');

  // risk factors
  const rf = document.getElementById('risk-factors');
  rf.innerHTML = '';
  (risk.factors || []).forEach(f => {
    const tag = document.createElement('span');
    tag.className = 'risk-factor-tag';
    tag.textContent = f;
    rf.appendChild(tag);
  });

  // counts
  const socialAccounts = (data.social_accounts || []).filter(s => s.exists);
  const breaches = (data.breaches || []).filter(b => !b.skipped && !b.error);
  document.getElementById('social-count').textContent = socialAccounts.length;
  document.getElementById('breach-count').textContent = breaches.length;

  renderSummary(data, socialAccounts, breaches);
  renderSocial(socialAccounts);
  renderBreaches(data.breaches || []);
  renderLogs(data.infostealer || {});

  switchTab('summary');

  document.getElementById('results-section').classList.remove('hidden');
  document.getElementById('results-section').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function renderSummary(data, social, breaches) {
  document.getElementById('stat-social').textContent = social.length;
  document.getElementById('stat-breaches').textContent =
    (data.breaches || []).some(b => b.skipped) ? '—' : breaches.length;
  document.getElementById('stat-stealer').textContent =
    data.infostealer?.error ? '?' : (data.infostealer?.found ? '⚠ YES' : 'CLEAN');
  document.getElementById('stat-rep').textContent =
    (data.reputation?.reputation || '?').toUpperCase();

  // Style the stealer stat
  const stealerEl = document.getElementById('stat-stealer');
  if (data.infostealer?.found) {
    stealerEl.style.color = 'var(--accent2)';
    stealerEl.style.textShadow = 'var(--glow-red)';
  } else {
    stealerEl.style.color = 'var(--accent3)';
    stealerEl.style.textShadow = 'var(--glow-green)';
  }

  const rep = data.reputation || {};
  const details = rep.details || {};
  const lines = [];
  if (rep.references !== undefined) lines.push(`> References found: ${rep.references}`);
  if (details.deliverable !== undefined) lines.push(`> Deliverable: ${details.deliverable}`);
  if (details.free_provider !== undefined) lines.push(`> Free provider: ${details.free_provider}`);
  if (details.disposable !== undefined) lines.push(`> Disposable: ${details.disposable}`);
  if (details.spam !== undefined) lines.push(`> Known spam source: ${details.spam}`);
  if (details.malicious_activity !== undefined) lines.push(`> Malicious activity: ${details.malicious_activity}`);
  if (rep.profiles?.length) lines.push(`> Known profiles: ${rep.profiles.join(', ')}`);

  const hibpSkipped = (data.breaches || []).some(b => b.skipped);
  if (hibpSkipped) lines.push('> HIBP breach check skipped — add API key in Settings');

  document.getElementById('summary-details').innerHTML = lines.join('\n') || '> No additional details available.';
}

function renderSocial(accounts) {
  const el = document.getElementById('social-list');
  if (!accounts.length) {
    el.innerHTML = '<div class="empty-state">No social accounts found.</div>';
    return;
  }
  el.innerHTML = accounts.map(a => `
    <div class="result-card">
      <div class="card-title">
        <span class="tag-found">✓</span>
        ${escHtml(a.platform)}
        ${a.url ? `<a href="${escHtml(a.url)}" target="_blank" rel="noopener">↗ ${escHtml(a.url)}</a>` : ''}
      </div>
      ${a.method ? `<div class="card-meta">Detection: ${escHtml(a.method)}</div>` : ''}
    </div>
  `).join('');
}

function renderBreaches(breaches) {
    const el = document.getElementById('breach-list');
    const realBreaches = (breaches || []).filter(b => 
        b && b.name && !b.error && !b.skipped
    );
    const hasHibpError = (breaches || []).some(b => b.skipped && b.reason);

    if (realBreaches.length === 0) {
        if (hasHibpError) {
            el.innerHTML = `<div class="empty-state">HIBP breach check skipped — add API key in Settings.</div>`;
        } else {
            el.innerHTML = '<div class="empty-state">No breaches found for this email.</div>';
        }
        return;
    }

    el.innerHTML = realBreaches.map(b => {
        const safeId = (b.name || '').replace(/[^a-z0-9]/gi, '_');
        const breachDate = b.breachDate || b.date || 'Unknown';
        const pwnCount = b.pwnCount ?? b.pwn_count ?? 0;
        return `
            <div class="breach-card">
                <div class="breach-header">
                    ${b.logoPath ? `<img class="breach-logo" src="${b.logoPath}" onerror="this.style.display='none'">` : ''}
                    <div class="breach-title">
                        <strong>${escHtml(b.name)}</strong>
                        ${b.domain ? `<span class="breach-domain">${escHtml(b.domain)}</span>` : ''}
                    </div>
                    <div class="breach-flags">
                        ${b.isVerified ? '<span class="flag verified" title="Verified">✓</span>' : ''}
                        ${b.isFabricated ? '<span class="flag fabricated" title="Fabricated">✗</span>' : ''}
                        ${b.isSensitive ? '<span class="flag sensitive" title="Sensitive">⚠️</span>' : ''}
                        ${b.isSpam ? '<span class="flag spam" title="Spam list">📧</span>' : ''}
                        ${b.isRetired ? '<span class="flag retired" title="Retired">💀</span>' : ''}
                    </div>
                </div>
                <div class="breach-meta">
                    <span>📅 ${breachDate}</span>
                    <span>👥 ${formatNumber(pwnCount)} accounts</span>
                    <span>🔗 ${b.source || 'HIBP'}</span>
                </div>
                <div class="data-classes">
                    ${(b.dataClasses || b.data_classes || []).map(c => `<span class="data-chip">${escHtml(c)}</span>`).join('')}
                </div>
                <div class="breach-description hidden" id="desc-${safeId}">
                    ${escHtml(b.description || 'No description available.')}
                </div>
                <button class="toggle-desc" data-id="${safeId}">Show description</button>
                ${b.addedDate ? `<div class="breach-timeline">Added: ${b.addedDate} | Modified: ${b.modifiedDate || 'unknown'}</div>` : ''}
            </div>
        `;
    }).join('');

    document.querySelectorAll('.toggle-desc').forEach(btn => {
        btn.addEventListener('click', () => {
            const id = btn.getAttribute('data-id');
            const desc = document.getElementById(`desc-${id}`);
            if (desc.classList.contains('hidden')) {
                desc.classList.remove('hidden');
                btn.textContent = 'Hide description';
            } else {
                desc.classList.add('hidden');
                btn.textContent = 'Show description';
            }
        });
    });
}

function formatNumber(num) {
    if (!num) return '?';
    return num.toLocaleString();
}

function renderLogs(stealer) {
  const el = document.getElementById('logs-content');
  if (stealer.error) {
    el.innerHTML = `<div class="log-error">> Hudson Rock API error: ${escHtml(stealer.error)}</div>`;
    return;
  }
  if (stealer.found) {
    const stealerList = (stealer.stealers || []).map(s => {
      const lines = Object.entries(s)
        .filter(([k]) => !['_id'].includes(k))
        .map(([k, v]) => `  ${k}: ${JSON.stringify(v)}`)
        .join('\n');
      return `<div class="result-card" style="margin-bottom:10px"><div class="card-meta">${escHtml(lines)}</div></div>`;
    }).join('');
    el.innerHTML = `
      <div class="log-found">
        ⚠ EMAIL FOUND IN INFOSTEALER LOGS<br>
        Total records: ${stealer.count || 'unknown'}<br>
        This email appears in malware-harvested credential databases.
      </div>
      ${stealerList ? '<div style="margin-top:16px">' + stealerList + '</div>' : ''}
    `;
  } else {
    el.innerHTML = `
      <div class="log-clean">
        ✓ NOT FOUND IN INFOSTEALER LOGS<br>
        No records in Hudson Rock's infostealer database.
      </div>
    `;
  }
}

/* ── D3 graph ───────────────────────────────────────────────────── */
function renderGraph(data) {
  const svg = d3.select('#osint-graph');
  svg.selectAll('*').remove();

  const container = document.getElementById('graph-container');
  const W = container.clientWidth;
  const H = container.clientHeight;
  svg.attr('viewBox', `0 0 ${W} ${H}`);

  const nodes = [{ id: data.email, type: 'email', label: data.email }];
  const links = [];

  (data.social_accounts || []).filter(s => s.exists).forEach(s => {
    const id = 'social_' + s.platform;
    nodes.push({ id, type: 'social', label: s.platform });
    links.push({ source: data.email, target: id });
  });

  (data.breaches || []).filter(b => !b.skipped && !b.error && b.name).forEach(b => {
    const id = 'breach_' + b.name;
    nodes.push({ id, type: 'breach', label: b.name });
    links.push({ source: data.email, target: id });
  });

  if (data.infostealer?.found) {
    nodes.push({ id: 'stealer', type: 'stealer', label: 'Infostealer' });
    links.push({ source: data.email, target: 'stealer' });
  }

  const colorMap = {
    email: '#00e5ff',
    social: '#39ff7e',
    breach: '#ff3864',
    stealer: '#ffb300'
  };

  const sim = d3.forceSimulation(nodes)
    .force('link', d3.forceLink(links).id(d => d.id).distance(100))
    .force('charge', d3.forceManyBody().strength(-300))
    .force('center', d3.forceCenter(W / 2, H / 2))
    .force('collision', d3.forceCollide(40));

  const g = svg.append('g');

  // zoom
  svg.call(d3.zoom().scaleExtent([0.3, 3]).on('zoom', e => g.attr('transform', e.transform)));

  // links
  const link = g.append('g')
    .selectAll('line')
    .data(links)
    .join('line')
    .attr('stroke', '#1e2d3d')
    .attr('stroke-width', 1.5);

  // nodes
  const node = g.append('g')
    .selectAll('g')
    .data(nodes)
    .join('g')
    .call(d3.drag()
      .on('start', (e, d) => { if (!e.active) sim.alphaTarget(0.3).restart(); d.fx = d.x; d.fy = d.y; })
      .on('drag', (e, d) => { d.fx = e.x; d.fy = e.y; })
      .on('end', (e, d) => { if (!e.active) sim.alphaTarget(0); d.fx = null; d.fy = null; })
    );

  node.append('circle')
    .attr('r', d => d.type === 'email' ? 22 : 14)
    .attr('fill', d => colorMap[d.type] + '22')
    .attr('stroke', d => colorMap[d.type])
    .attr('stroke-width', d => d.type === 'email' ? 2.5 : 1.5)
    .style('filter', d => `drop-shadow(0 0 6px ${colorMap[d.type]}88)`);

  node.append('text')
    .text(d => d.label.length > 14 ? d.label.slice(0, 12) + '…' : d.label)
    .attr('text-anchor', 'middle')
    .attr('dy', d => d.type === 'email' ? 36 : 28)
    .attr('fill', d => colorMap[d.type])
    .attr('font-family', 'Share Tech Mono, monospace')
    .attr('font-size', d => d.type === 'email' ? '11px' : '9px')
    .style('pointer-events', 'none');

  sim.on('tick', () => {
    link
      .attr('x1', d => d.source.x).attr('y1', d => d.source.y)
      .attr('x2', d => d.target.x).attr('y2', d => d.target.y);
    node.attr('transform', d => `translate(${d.x},${d.y})`);
  });
}

/* ── tabs ───────────────────────────────────────────────────────── */
function switchTab(name) {
  document.querySelectorAll('.tab-pane').forEach(p => {
    p.classList.remove('active');
    p.classList.add('hidden');
  });
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));

  const pane = document.getElementById('tab-' + name);
  if (pane) { pane.classList.remove('hidden'); pane.classList.add('active'); }

  document.querySelectorAll('.tab-btn').forEach(b => {
    if (b.getAttribute('onclick')?.includes(name)) b.classList.add('active');
  });

  if (name === 'graph' && currentData) renderGraph(currentData);
}

/* ── exports ────────────────────────────────────────────────────── */
function exportJSON() {
  if (!currentData) return;
  const blob = new Blob([JSON.stringify(currentData, null, 2)], { type: 'application/json' });
  downloadBlob(blob, 'osint-report.json');
}

function exportCSV() {
  if (!currentData) return;
  const d = currentData;
  const rows = [
    ['Email OSINT Report'],
    ['Email', d.email],
    ['Risk Level', d.risk?.level || ''],
    ['Risk Score', d.risk?.score || ''],
    [],
    ['=== Social Accounts ==='],
    ['Platform', 'URL'],
    ...(d.social_accounts || []).filter(s => s.exists).map(s => [s.platform, s.url || '']),
    [],
    ['=== Breaches ==='],
    ['Name', 'Domain', 'Date', 'Pwn Count'],
    ...(d.breaches || []).filter(b => !b.skipped && !b.error).map(b => [b.name, b.domain, b.date, b.pwn_count]),
    [],
    ['=== Infostealer ==='],
    ['Found', d.infostealer?.found ? 'YES' : 'NO'],
    ['Count', d.infostealer?.count || 0],
    [],
    ['=== Reputation ==='],
    ['Score', d.reputation?.reputation || ''],
    ['Suspicious', d.reputation?.suspicious ? 'YES' : 'NO'],
    ['References', d.reputation?.references || 0],
  ];
  const csv = rows.map(r => r.map(c => `"${String(c ?? '').replace(/"/g, '""')}"`).join(',')).join('\n');
  downloadBlob(new Blob([csv], { type: 'text/csv' }), 'osint-report.csv');
}

function exportPDF() {
  if (!currentData) return;
  const { jsPDF } = window.jspdf;
  const doc = new jsPDF({ orientation: 'p', unit: 'mm', format: 'a4' });
  const d = currentData;
  let y = 20;

  const line = (text, size = 10, bold = false, color = [200, 220, 240]) => {
    doc.setFontSize(size);
    doc.setTextColor(...color);
    doc.setFont('courier', bold ? 'bold' : 'normal');
    const lines = doc.splitTextToSize(text, 175);
    lines.forEach(l => {
      if (y > 270) { doc.addPage(); y = 20; }
      doc.text(l, 16, y);
      y += size * 0.5 + 1;
    });
  };

  doc.setFillColor(8, 12, 16);
  doc.rect(0, 0, 210, 297, 'F');

  line('EMAIL OSINT REPORT', 18, true, [0, 229, 255]);
  y += 4;
  line(`Target: ${d.email}`, 11, false, [200, 220, 240]);
  line(`Generated: ${new Date().toISOString()}`, 9, false, [74, 106, 138]);
  y += 4;

  const riskColor = d.risk?.level === 'HIGH' ? [255, 56, 100] : d.risk?.level === 'MEDIUM' ? [255, 179, 0] : [57, 255, 126];
  line(`Risk Level: ${d.risk?.level || '?'} (score: ${d.risk?.score || 0}/100)`, 12, true, riskColor);
  if (d.risk?.factors?.length) line('Factors: ' + d.risk.factors.join(', '), 9, false, [200, 220, 240]);
  y += 4;

  line('SOCIAL ACCOUNTS', 13, true, [57, 255, 126]);
  const socials = (d.social_accounts || []).filter(s => s.exists);
  if (socials.length) socials.forEach(s => line(`  [+] ${s.platform}${s.url ? ' — ' + s.url : ''}`, 9));
  else line('  No accounts found.', 9, false, [74, 106, 138]);
  y += 4;

  line('DATA BREACHES', 13, true, [255, 56, 100]);
  const breaches = (d.breaches || []).filter(b => !b.skipped && !b.error);
  if ((d.breaches || []).some(b => b.skipped)) line('  HIBP check skipped (no API key)', 9, false, [255, 179, 0]);
  else if (breaches.length) breaches.forEach(b => line(`  [!] ${b.name} (${b.date}) – ${b.pwn_count?.toLocaleString() || '?'} accounts`, 9));
  else line('  No breaches found.', 9, false, [74, 106, 138]);
  y += 4;

  line('INFOSTEALER LOGS', 13, true, [255, 179, 0]);
  if (d.infostealer?.found) line(`  FOUND — ${d.infostealer.count} record(s) in stealer databases`, 9, false, [255, 56, 100]);
  else line('  NOT FOUND — clean', 9, false, [57, 255, 126]);
  y += 4;

  line('EMAIL REPUTATION', 13, true, [0, 229, 255]);
  const rep = d.reputation || {};
  line(`  Score: ${(rep.reputation || '?').toUpperCase()}`, 9);
  line(`  Suspicious: ${rep.suspicious ? 'YES' : 'NO'}`, 9);
  line(`  References: ${rep.references ?? '?'}`, 9);

  doc.save('osint-report.pdf');
}

/* ── utils ──────────────────────────────────────────────────────── */
function setStatus(msg, type) {
  const el = document.getElementById('status-line');
  el.textContent = msg;
  el.className = 'status-line' + (type ? ' ' + type : '');
}

function escHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/* ── keyboard shortcut ──────────────────────────────────────────── */
document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('email-input')?.addEventListener('keydown', e => {
    if (e.key === 'Enter') investigate();
  });
});
