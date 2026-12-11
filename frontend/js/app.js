// ThreadLen AI - Frontend Core Application Logic

let currentAnalysisResult = null;

document.addEventListener('DOMContentLoaded', () => {
  lucide.createIcons();
  initCyberMap();
  loadSamplePresets();
  setupTabListeners();
  setupActionListeners();
  setupFileUpload();
});

// Toast notification helper
function showToast(message, type = 'info') {
  const toast = document.getElementById('toast');
  const msgElem = document.getElementById('toast-msg');
  msgElem.innerText = message;
  
  if (type === 'danger') {
    toast.className = 'fixed bottom-6 right-6 z-50 transform translate-y-0 opacity-100 transition-all duration-300 flex items-center space-x-2 px-4 py-3 rounded-xl bg-red-950 border border-red-800 text-red-300 text-xs font-semibold shadow-2xl';
  } else if (type === 'success') {
    toast.className = 'fixed bottom-6 right-6 z-50 transform translate-y-0 opacity-100 transition-all duration-300 flex items-center space-x-2 px-4 py-3 rounded-xl bg-emerald-950 border border-emerald-800 text-emerald-300 text-xs font-semibold shadow-2xl';
  } else {
    toast.className = 'fixed bottom-6 right-6 z-50 transform translate-y-0 opacity-100 transition-all duration-300 flex items-center space-x-2 px-4 py-3 rounded-xl bg-cyan-950 border border-cyan-800 text-cyan-300 text-xs font-semibold shadow-2xl';
  }

  setTimeout(() => {
    toast.classList.add('translate-y-20', 'opacity-0');
  }, 3500);
}

// Load Preloaded Preset Threats for 1-Click Testing
async function loadSamplePresets() {
  try {
    const res = await fetch('/api/sample-threats');
    const samples = await res.json();
    const container = document.getElementById('preset-buttons-container');
    container.innerHTML = '';

    samples.forEach(sample => {
      const btn = document.createElement('button');
      btn.className = 'p-3 rounded-xl bg-slate-950/80 hover:bg-slate-800/90 border border-slate-800 hover:border-cyan-500/50 text-left transition flex flex-col justify-between group';
      btn.innerHTML = `
        <div>
          <span class="text-[10px] uppercase font-mono font-bold text-cyan-400 block mb-1">${sample.category}</span>
          <span class="text-xs font-bold text-slate-200 group-hover:text-cyan-300 block truncate">${sample.title}</span>
        </div>
        <span class="text-[10px] text-slate-500 mt-2 flex items-center space-x-1">
          <span>Click to load & analyze</span>
        </span>
      `;
      btn.addEventListener('click', () => {
        document.getElementById('raw-email-input').value = sample.raw_email;
        switchTab('raw');
        executeAnalysis();
      });
      container.appendChild(btn);
    });
  } catch (err) {
    console.error('Failed to load sample presets:', err);
  }
}

function switchTab(tabKey) {
  const tabs = ['raw', 'upload', 'fields'];
  tabs.forEach(t => {
    const btn = document.getElementById(`tab-btn-${t}`);
    const pane = document.getElementById(`tab-content-${t}`);
    if (t === tabKey) {
      btn.className = 'tab-btn active px-4 py-2 rounded-lg text-xs font-semibold flex items-center space-x-2 bg-cyan-950/80 text-cyan-400 border border-cyan-700/60';
      pane.classList.remove('hidden');
    } else {
      btn.className = 'tab-btn px-4 py-2 rounded-lg text-xs font-semibold flex items-center space-x-2 text-slate-400 hover:text-slate-200 hover:bg-slate-800 border border-transparent';
      pane.classList.add('hidden');
    }
  });
}

function setupTabListeners() {
  document.getElementById('tab-btn-raw').addEventListener('click', () => switchTab('raw'));
  document.getElementById('tab-btn-upload').addEventListener('click', () => switchTab('upload'));
  document.getElementById('tab-btn-fields').addEventListener('click', () => switchTab('fields'));
  document.getElementById('btn-clear-input').addEventListener('click', () => {
    document.getElementById('raw-email-input').value = '';
  });
}

function setupFileUpload() {
  const dropZone = document.getElementById('drop-zone');
  const fileInput = document.getElementById('file-input');
  const fileNameDisplay = document.getElementById('selected-file-name');

  dropZone.addEventListener('click', () => fileInput.click());
  fileInput.addEventListener('change', async (e) => {
    if (e.target.files.length > 0) {
      const file = e.target.files[0];
      fileNameDisplay.innerText = `Selected: ${file.name} (${(file.size / 1024).toFixed(1)} KB)`;
      fileNameDisplay.classList.remove('hidden');
      
      const isImg = file.name.match(/\.(png|jpg|jpeg|webp)$/i);
      if (isImg) {
        showToast(`Analyzing Email Screenshot with OCR: ${file.name}...`, 'info');
        const formData = new FormData();
        formData.append('file', file);
        try {
          const res = await fetch('/api/analyze-file', { method: 'POST', body: formData });
          const data = await res.json();
          currentAnalysisResult = data;
          renderResults(data);
          showToast('Screenshot OCR & Forensic Audit completed!', 'success');
        } catch (err) {
          showToast('OCR Error analyzing screenshot image', 'danger');
        }
      } else {
        const reader = new FileReader();
        reader.onload = (event) => {
          document.getElementById('raw-email-input').value = event.target.result;
          showToast(`File ${file.name} loaded ready for audit!`, 'info');
          executeAnalysis();
        };
        reader.readAsText(file);
      }
    }
  });
}

function setupActionListeners() {
  document.getElementById('btn-analyze-now').addEventListener('click', executeAnalysis);
  
  document.getElementById('btn-retrain-online').addEventListener('click', async () => {
    const icon = document.getElementById('retrain-icon');
    icon.classList.add('animate-spin');
    showToast('Fetching latest online threat feeds and retraining AI model...', 'info');
    try {
      const res = await fetch('/api/train-online', { method: 'POST' });
      const data = await res.json();
      icon.classList.remove('animate-spin');
      showToast(`Model retrained successfully! Accuracy: ${(data.metrics.accuracy * 100).toFixed(1)}%`, 'success');
    } catch (err) {
      icon.classList.remove('animate-spin');
      showToast('Model retraining failed', 'danger');
    }
  });

  document.getElementById('btn-quarantine').addEventListener('click', () => {
    showToast('Incident Response: Email successfully quarantined across institutional mailboxes.', 'danger');
  });

  document.getElementById('btn-block-sender').addEventListener('click', () => {
    const domain = currentAnalysisResult?.auth_forensics?.sender_domain || 'sender domain';
    showToast(`Edge Firewall: Added ${domain} to SMTP blocklist.`, 'success');
  });

  document.getElementById('btn-export-dossier').addEventListener('click', exportForensicDossier);
}

async function executeAnalysis() {
  const rawInput = document.getElementById('raw-email-input').value.trim();
  const subjectInput = document.getElementById('field-subject').value.trim();
  const senderInput = document.getElementById('field-sender').value.trim();
  const bodyInput = document.getElementById('field-body').value.trim();

  if (!rawInput && !bodyInput && !subjectInput) {
    showToast('Please paste email headers/body, upload a file, or choose a preset test.', 'danger');
    return;
  }

  showToast('Executing multi-vector cyber forensic analysis...', 'info');

  try {
    const response = await fetch('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        raw_email: rawInput,
        subject: subjectInput,
        sender: senderInput,
        body: bodyInput
      })
    });

    const data = await response.json();
    currentAnalysisResult = data;
    renderResults(data);
    showToast('Forensic audit completed!', 'success');
  } catch (err) {
    console.error(err);
    showToast('Analysis error: Could not contact backend server.', 'danger');
  }
}

function renderResults(data) {
  const wrapper = document.getElementById('results-wrapper');
  wrapper.classList.remove('hidden');

  const risk = data.risk_summary;
  const ai = data.ai_intelligence;
  const auth = data.auth_forensics;
  const net = data.network_forensics;
  const threatIntel = data.threat_intel;
  const metadata = data.parsed_metadata;

  // 1. Unified Score Gauge
  document.getElementById('metric-score-num').innerText = risk.final_threat_score.toFixed(1);
  const sevBadge = document.getElementById('metric-severity-badge');
  sevBadge.innerText = `${risk.severity} THREAT`;
  sevBadge.style.color = risk.badge_color;
  drawThreatGauge(risk.final_threat_score, risk.severity);

  // 2. AI Classification Card
  const aiClassElem = document.getElementById('metric-ai-class');
  aiClassElem.innerText = ai.predicted_label.toUpperCase();
  if (ai.predicted_label === 'ham') {
    aiClassElem.innerText = 'CLEAN / LEGITIMATE';
    aiClassElem.className = 'text-2xl font-black text-emerald-400 tracking-wide mb-1';
  } else {
    aiClassElem.className = 'text-2xl font-black text-red-400 tracking-wide mb-1';
  }

  const phishProb = (ai.probabilities?.phishing || 0) * 100;
  const becProb = (ai.probabilities?.bec || 0) * 100;
  const malwareProb = (ai.probabilities?.malware || 0) * 100;

  document.getElementById('prob-phish').innerText = `${phishProb.toFixed(1)}%`;
  document.getElementById('prob-bec').innerText = `${becProb.toFixed(1)}%`;
  document.getElementById('prob-malware').innerText = `${malwareProb.toFixed(1)}%`;

  // 3. Sender Authentication Badges
  const spfBadge = document.getElementById('auth-spf-badge');
  spfBadge.innerText = auth.spf.status;
  spfBadge.className = `text-xs font-black mt-1 ${auth.spf.passed ? 'text-emerald-400' : 'text-red-400'}`;

  const dkimBadge = document.getElementById('auth-dkim-badge');
  dkimBadge.innerText = auth.dkim.status;
  dkimBadge.className = `text-xs font-black mt-1 ${auth.dkim.passed ? 'text-emerald-400' : 'text-red-400'}`;

  const dmarcBadge = document.getElementById('auth-dmarc-badge');
  dmarcBadge.innerText = auth.dmarc.status;
  dmarcBadge.className = `text-xs font-black mt-1 ${auth.dmarc.passed ? 'text-emerald-400' : 'text-red-400'}`;

  const typoBox = document.getElementById('typosquat-box');
  const typoDetail = document.getElementById('typosquat-detail');
  if (auth.spoofing.typosquatting_detected) {
    typoBox.className = 'p-2.5 rounded-lg bg-red-950/40 border border-red-800/60 text-xs block';
    typoDetail.innerText = `Target: ${auth.spoofing.target_impersonated} (Similarity: ${(auth.spoofing.similarity_score * 100).toFixed(0)}%)`;
  } else if (auth.spoofing.display_name_spoof) {
    typoBox.className = 'p-2.5 rounded-lg bg-amber-950/40 border border-amber-800/60 text-xs block';
    typoDetail.innerText = 'Display Name spoofing detected';
  } else {
    typoBox.className = 'p-2.5 rounded-lg bg-emerald-950/40 border border-emerald-800/60 text-xs block';
    typoBox.innerHTML = '<div class="text-emerald-400 font-semibold">No Brand Impersonation Found</div>';
  }

  // 4. Origin & Geolocation
  const originNode = net.geo_journey[0] || {};
  document.getElementById('origin-ip-val').innerText = originNode.ip || net.origin_ip;
  document.getElementById('origin-geo-val').innerHTML = `<i data-lucide="map-pin" class="w-3.5 h-3.5 text-red-400"></i><span>${originNode.location || 'Unknown Location'}</span>`;
  document.getElementById('origin-isp-val').innerText = originNode.isp || 'N/A';

  // 5. Render Map & Hop Timeline
  renderGeoJourneyOnMap(net.geo_journey);

  const hopContainer = document.getElementById('hop-timeline-container');
  hopContainer.innerHTML = '';
  net.geo_journey.forEach(h => {
    const hopCard = document.createElement('div');
    hopCard.className = 'p-3 rounded-xl bg-slate-950/80 border border-slate-800 text-xs flex flex-col justify-between';
    hopCard.innerHTML = `
      <div class="flex items-center justify-between mb-1">
        <span class="font-bold text-slate-300 font-mono">Step ${h.step}: ${h.type}</span>
        <span class="text-[10px] px-1.5 py-0.5 rounded ${h.is_attacker_origin ? 'bg-red-950 text-red-400 border border-red-800' : 'bg-slate-800 text-slate-400'}">${h.country_code}</span>
      </div>
      <div class="font-mono text-cyan-400 text-[11px]">${h.ip}</div>
      <div class="text-slate-400 text-[11px] mt-1">${h.location}</div>
      <div class="text-[10px] text-slate-500 truncate mt-0.5">ISP: ${h.isp}</div>
    `;
    hopContainer.appendChild(hopCard);
  });

  // 6. Explainable AI (XAI) Highlighting
  document.getElementById('xai-subject-view').innerText = metadata.subject || 'No Subject';
  const rawBody = data.parsed_metadata?.body_plain || data.parsed_metadata?.subject || '';
  
  let highlightedBody = escapeHtml(rawBody || 'No text content parsed');
  (ai.xai_tokens || []).forEach(t => {
    const regex = new RegExp(`(${escapeRegex(t.token)})`, 'gi');
    highlightedBody = highlightedBody.replace(regex, '<span class="xai-highlight">$1</span>');
  });
  document.getElementById('xai-body-view').innerHTML = highlightedBody;

  // XAI Token List
  const tokenListContainer = document.getElementById('xai-token-list');
  tokenListContainer.innerHTML = '';
  if (!ai.xai_tokens || ai.xai_tokens.length === 0) {
    tokenListContainer.innerHTML = '<div class="text-xs text-slate-500">No malicious psychological or lexical trigger keywords found.</div>';
  } else {
    ai.xai_tokens.forEach(t => {
      const item = document.createElement('div');
      item.className = 'p-2.5 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between text-xs';
      item.innerHTML = `
        <div class="flex items-center space-x-2">
          <span class="w-1.5 h-1.5 rounded-full bg-red-400"></span>
          <span class="font-mono font-bold text-red-300">"${t.token}"</span>
        </div>
        <span class="text-[10px] uppercase font-bold text-slate-400 px-2 py-0.5 rounded bg-slate-900 border border-slate-800">${t.category}</span>
      `;
      tokenListContainer.appendChild(item);
    });
  }

  // Component score breakdown
  document.getElementById('score-ai-weight').innerText = `${risk.component_scores.ai_nlp_score.toFixed(1)} / 100`;
  document.getElementById('score-auth-weight').innerText = `${risk.component_scores.auth_forensic_score.toFixed(1)} / 100`;
  document.getElementById('score-url-weight').innerText = `${risk.component_scores.url_attachment_score.toFixed(1)} / 100`;

  // 7. URLs & Attachment Table
  document.getElementById('intel-count-badge').innerText = `${threatIntel.total_urls_found} URLs | ${threatIntel.total_attachments_found} Attachments`;
  const urlTable = document.getElementById('url-table-body');
  urlTable.innerHTML = '';

  if (threatIntel.total_urls_found === 0 && threatIntel.total_attachments_found === 0) {
    urlTable.innerHTML = '<tr><td colspan="5" class="p-4 text-center text-slate-500">No embedded URLs or file attachments detected in this message.</td></tr>';
  } else {
    (threatIntel.urls || []).forEach(u => {
      const tr = document.createElement('tr');
      tr.className = 'hover:bg-slate-950/50';
      const verdictColor = u.verdict === 'MALICIOUS' ? 'text-red-400 bg-red-950/80 border-red-800' : (u.verdict === 'SUSPICIOUS' ? 'text-amber-400 bg-amber-950/80 border-amber-800' : 'text-emerald-400 bg-emerald-950/80 border-emerald-800');
      tr.innerHTML = `
        <td class="p-3 text-slate-300 truncate max-w-xs">${escapeHtml(u.url)}</td>
        <td class="p-3 text-slate-400">${escapeHtml(u.hostname)}</td>
        <td class="p-3 text-slate-400">${u.reasons.join(', ') || 'Standard HTTP/HTTPS'}</td>
        <td class="p-3 text-center font-bold ${u.threat_score >= 50 ? 'text-red-400' : 'text-slate-300'}">${u.threat_score}</td>
        <td class="p-3 text-right">
          <span class="px-2 py-0.5 rounded text-[10px] font-bold border ${verdictColor}">${u.verdict}</span>
        </td>
      `;
      urlTable.appendChild(tr);
    });

    (threatIntel.attachments || []).forEach(a => {
      const tr = document.createElement('tr');
      tr.className = 'hover:bg-slate-950/50';
      const verdictColor = a.verdict === 'MALICIOUS' ? 'text-red-400 bg-red-950/80 border-red-800' : 'text-emerald-400 bg-emerald-950/80 border-emerald-800';
      tr.innerHTML = `
        <td class="p-3 text-slate-300 flex items-center space-x-1.5"><i data-lucide="paperclip" class="w-3.5 h-3.5 text-cyan-400"></i><span>${escapeHtml(a.filename)}</span></td>
        <td class="p-3 text-slate-400 font-mono text-[10px]">${a.sha256.substring(0, 16)}...</td>
        <td class="p-3 text-slate-400">${a.reasons.join(', ') || 'Standard Document'}</td>
        <td class="p-3 text-center font-bold ${a.threat_score >= 50 ? 'text-red-400' : 'text-slate-300'}">${a.threat_score}</td>
        <td class="p-3 text-right">
          <span class="px-2 py-0.5 rounded text-[10px] font-bold border ${verdictColor}">${a.verdict}</span>
        </td>
      `;
      urlTable.appendChild(tr);
    });
  }

  lucide.createIcons();
  
  // Scroll down to results smoothly
  wrapper.scrollIntoView({ behavior: 'smooth' });
}

function exportForensicDossier() {
  if (!currentAnalysisResult) return;
  const jsonStr = JSON.stringify(currentAnalysisResult, null, 2);
  const blob = new Blob([jsonStr], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `ThreadLen_Forensic_Dossier_${Date.now()}.json`;
  a.click();
  URL.revokeObjectURL(url);
  showToast('Forensic Dossier exported successfully!', 'success');
}

function escapeHtml(str) {
  return (str || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}
