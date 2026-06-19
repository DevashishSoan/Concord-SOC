// Concord SOC — Dashboard Application Logic

(function() {
  // ── State ─────────────────────────────────────────────────────────────────
  let currentIncidentId = null;
  let currentIncidentState = null;
  let knownMessageIds = new Set();
  let startTime = null;
  let closedTime = null;
  let timerInterval = null;
  let pollInterval = null;
  let lastMessageCount = 0;
  let reviseBtnDisabled = false;
  let lastCommsMsgIdSeen = null;

  const POLL_INTERVAL = 3000;

  const SCENARIO_PRESETS = {
    sql_injection: {
      source: 'Cloudflare WAF',
      system: 'api.payments.concordsoc.io',
      description: "WAF rule #7002 triggered: SQL injection pattern detected in POST /api/v2/transactions. Payload: ' OR 1=1 --. Origin IP: 203.0.113.45. User-Agent: sqlmap/1.7.8. Request rate: 847/min from same IP."
    },
    ransomware: {
      source: 'CrowdStrike Falcon EDR',
      system: 'fileserver-prod-03.internal (Windows Server 2022)',
      description: "Ransomware behavior detected: process lsass.exe spawning cmd.exe, mass file rename to .locked extension detected (2,847 files in 4 min), known ransomware signature RYUK_VARIANT_B matched. Host isolated by EDR but network shares still accessible."
    },
    data_exfiltration: {
      source: 'Splunk SIEM — DLP Policy Violation',
      system: 'data-warehouse.internal / S3 bucket: concord-analytics-prod',
      description: "DLP alert: user account dev-analyst-07 downloaded 48.3 GB of data from S3 bucket concord-analytics-prod in the last 6 hours. Normal daily usage for this account is <200 MB. Downloads occurred between 01:00-06:00 local time. Account is still active. No MFA challenge triggered."
    }
  };

  const $ = id => document.getElementById(id);

  // ── Helper functions ──────────────────────────────────────────────────────
  function escapeHtml(str) {
    if (!str) return '';
    return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  function formatTime(ts) {
    if (!ts) return '—';
    return new Date(ts).toLocaleTimeString('en-US', {
      hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false
    });
  }

  function getSeverity(desc) {
    if (!desc) return 'UNKNOWN';
    const d = desc.toLowerCase();
    if (d.includes('ransomware') || d.includes('locked')) return 'CRITICAL';
    if (d.includes('sql injection') || d.includes('union-based')) return 'CRITICAL';
    if (d.includes('exfiltration') || d.includes('mega.nz')) return 'HIGH';
    return 'HIGH';
  }

  // ── Polling & Status Updates ──────────────────────────────────────────────
  async function pollStatus() {
    if (!currentIncidentId) return;
    try {
      const res = await fetch(`/api/incident/${currentIncidentId}/status`);
      if (!res.ok) return;
      const statusData = await res.json();
      updateDashboardUI(statusData);
    } catch (e) {
      console.warn('Poll status failed:', e);
    }
  }

  async function pollMessages() {
    if (!currentIncidentId) return;
    try {
      const res = await fetch(`/api/incident/${currentIncidentId}/messages`);
      if (!res.ok) return;
      const msgs = await res.json();
      renderMessages(msgs);
    } catch (e) {
      console.warn('Poll messages failed:', e);
    }
  }

  function startPolling() {
    stopPolling();
    pollInterval = setInterval(async () => {
      await pollStatus();
      await pollMessages();
    }, POLL_INTERVAL);
    pollStatus();
    pollMessages();
  }

  function stopPolling() {
    if (pollInterval) {
      clearInterval(pollInterval);
      pollInterval = null;
    }
  }

  // ── SLA Timer ─────────────────────────────────────────────────────────────
  function startTimer() {
    if (timerInterval) clearInterval(timerInterval);
    timerInterval = setInterval(updateTimerUI, 1000);
    updateTimerUI();
  }

  function stopTimer() {
    if (timerInterval) {
      clearInterval(timerInterval);
      timerInterval = null;
    }
  }

  function updateTimerUI() {
    if (!startTime) return;
    const ref = closedTime ? closedTime : Date.now();
    const elapsed = Math.max(0, Math.floor((ref - startTime) / 1000));
    const m = Math.floor(elapsed / 60).toString().padStart(2, '0');
    const s = (elapsed % 60).toString().padStart(2, '0');
    const el = $('incident-timer');
    if (el) el.textContent = closedTime ? `${m}:${s} total` : `${m}:${s} elapsed`;

    if (closedTime) {
      stopTimer();
    }
  }

  // ── Dashboard UI Updates ──────────────────────────────────────────────────
  function updateDashboardUI(statusData) {
    if (!statusData || !statusData.incident) return;
    const inc = statusData.incident;
    currentIncidentState = inc.state || statusData.phase;
    const isClosed = currentIncidentState === 'closed';

    // Show ID
    const idEl = $('incident-id');
    if (idEl) {
      idEl.textContent = inc.incident_id;
      idEl.style.display = 'inline';
    }

    // Severity badge
    let alertDesc = '';
    try {
      const parsedAlert = JSON.parse(inc.alert_json || '{}');
      alertDesc = parsedAlert.description || '';
    } catch(e) {}
    
    const severity = getSeverity(alertDesc);
    const sevEl = $('incident-severity');
    if (sevEl) {
      sevEl.textContent = severity;
      sevEl.className = `severity ${severity.toLowerCase()}`;
      sevEl.style.display = 'inline-block';
    }

    // Time status
    if (!startTime) {
      startTime = new Date(inc.created_at).getTime();
      startTimer();
    }
    if (isClosed && !closedTime) {
      closedTime = new Date(inc.updated_at).getTime();
      stopPolling();
      stopTimer();
      updateTimerUI();
    }

    // Live state indicator
    const liveDot = $('live-dot');
    const liveText = $('live-status-text');
    if (liveDot && liveText) {
      if (isClosed) {
        liveDot.className = 'live-dot closed';
        liveText.textContent = 'Closed';
      } else {
        liveDot.className = 'live-dot';
        liveText.textContent = 'Live';
      }
    }

    // Incident banner fields
    const banner = $('incident-banner');
    if (banner) banner.style.display = 'flex';

    try {
      const alert = JSON.parse(inc.alert_json || '{}');
      if ($('banner-source')) $('banner-source').textContent = alert.source || '—';
      if ($('banner-system')) $('banner-system').textContent = alert.affected_system || '—';
      if ($('banner-time')) $('banner-time').textContent = formatTime(inc.created_at);
      if ($('banner-revisions')) $('banner-revisions').textContent = statusData.revision_count ?? '0';
      if ($('banner-phase')) $('banner-phase').textContent = (currentIncidentState || '—').replace(/_/g, ' ');
    } catch (e) {}

    // Specialist statuses
    const agents = statusData.agent_statuses || statusData.agents || {};
    const agentPillsMap = {
      triage: 'pill-triage',
      forensics: 'pill-forensics',
      containment: 'pill-containment',
      comms: 'pill-communications',
      rca: 'pill-rca'
    };

    Object.entries(agentPillsMap).forEach(([key, pillId]) => {
      const pill = $(pillId);
      if (pill) {
        const state = (agents[key] || 'dormant').toLowerCase();
        pill.className = `status-badge ${state}`;
        pill.textContent = state;
      }
    });

    // Gate
    const gateStatus = {
      forensics_ready: (agents.forensics === 'complete'),
      containment_ready: (agents.containment === 'complete')
    };
    updateGateUI(gateStatus);

    // Timeline
    updateTimelineUI(statusData);

    // Action center
    updateActionCenterUI(statusData);
  }

  function updateGateUI(gateStatus) {
    const forensicsCheck = $('gate-forensics');
    const containmentCheck = $('gate-containment');
    const gateStatusEl = $('gate-status');

    if (forensicsCheck) {
      forensicsCheck.className = `gate-check ${gateStatus.forensics_ready ? 'met' : 'unmet'}`;
      forensicsCheck.innerHTML = `
        <span>${gateStatus.forensics_ready ? '✓' : '○'}</span>
        <span>Forensics findings received</span>
      `;
    }

    if (containmentCheck) {
      containmentCheck.className = `gate-check ${gateStatus.containment_ready ? 'met' : 'unmet'}`;
      containmentCheck.innerHTML = `
        <span>${gateStatus.containment_ready ? '✓' : '○'}</span>
        <span>Containment plan received</span>
      `;
    }

    const isOpen = gateStatus.forensics_ready && gateStatus.containment_ready;
    if (gateStatusEl) {
      gateStatusEl.className = `gate-status ${isOpen ? 'open' : 'locked'}`;
      gateStatusEl.textContent = isOpen ? '🔓 Gate open' : '🔒 Gate locked';
    }
  }

  function updateTimelineUI(statusData) {
    const inc = statusData.incident || {};
    const agents = statusData.agent_statuses || statusData.agents || {};
    const isClosed = currentIncidentState === 'closed';

    const phases = [
      { id: 'intake', state: 'complete', time: inc.created_at },
      { id: 'triage', state: agents.triage || 'dormant', time: null },
      { id: 'forensics', state: agents.forensics || 'dormant', time: null },
      { id: 'containment', state: agents.containment || 'dormant', time: null },
      { id: 'comms', state: statusData.awaiting_approval ? 'active' : (agents.comms || 'dormant'), time: null },
      { id: 'report', state: isClosed ? 'complete' : 'dormant', time: isClosed ? inc.updated_at : null }
    ];

    phases.forEach((p) => {
      const el = $(`beat-${p.id}`);
      if (!el) return;
      const dot = el.querySelector('.timeline-dot');
      const label = el.querySelector('.timeline-phase');
      const timeEl = el.querySelector('.timeline-elapsed');

      let dotClass = 'pending';
      let labelClass = 'timeline-phase pending';
      let timeText = '—';
      let timeClass = 'timeline-elapsed';

      if (p.state === 'complete') {
        dotClass = 'complete';
        labelClass = 'timeline-phase';
        timeText = p.time ? formatTime(p.time) : 'Complete';
      } else if (p.state === 'active') {
        dotClass = 'active';
        labelClass = 'timeline-phase';
        timeText = 'Running...';
        timeClass = 'timeline-elapsed active';
      }

      if (dot) dot.className = `timeline-dot ${dotClass}`;
      if (label) label.className = labelClass;
      if (timeEl) {
        timeEl.textContent = timeText;
        timeEl.className = timeClass;
      }
    });
  }

  function updateActionCenterUI(statusData) {
    const card = $('action-card');
    if (!card) return;

    if (statusData.awaiting_approval) {
      card.classList.add('visible');
      // If we just entered pending_approval and button is disabled, reset it
      if (reviseBtnDisabled) {
        // Wait for comms check to re-enable
      } else {
        $('btn-approve').disabled = false;
        $('btn-revise').disabled = false;
      }
    } else {
      card.classList.remove('visible');
    }
  }

  // ── Message Render (Part 5.5) ─────────────────────────────────────────────
  function renderMessages(msgs) {
    if (!Array.isArray(msgs)) return;
    const container = $('feed-scroll');
    if (!container) return;

    const empty = $('empty-feed');
    if (empty && msgs.length > 0) empty.remove();

    const feedPanel = $('feed-panel');
    const isNearBottom = feedPanel ? (feedPanel.scrollHeight - feedPanel.scrollTop - feedPanel.clientHeight <= 100) : true;

    msgs.forEach(msg => {
      const msgId = msg.message_id || msg.id;
      if (knownMessageIds.has(msgId)) return;
      knownMessageIds.add(msgId);

      const agentKey = (msg.agent || msg.author || '').toLowerCase().replace(/[\s-]/g, '');
      const agentClass = {
        triage: 'triage',
        forensics: 'forensics',
        containment: 'containment',
        communications: 'comms',
        comms: 'comms',
        humananalyst: 'human',
        human: 'human',
        rootcauseanalyst: 'rca',
        rca: 'rca'
      }[agentKey] || 'triage';

      const agentLabel = {
        triage: 'TRIAGE',
        forensics: 'FORENSICS',
        containment: 'CONTAINMENT',
        comms: 'COMMUNICATIONS',
        human: 'HUMAN ANALYST',
        rca: 'ROOT-CAUSE ANALYST'
      }[agentClass] || (msg.agent || msg.author || '').toUpperCase();

      const hasCode = /🔬|🛡️|BLOCK |REVOKE |CVE-|IoC|INC-/i.test(msg.content);
      const timestamp = msg.timestamp || msg.posted_at || new Date().toISOString();

      const rowHtml = `
        <div class="message-row" data-id="${msgId}">
          <div class="msg-border ${agentClass}"></div>
          <div class="msg-body">
            <div class="msg-meta">
              <span class="msg-agent ${agentClass}">${agentLabel}</span>
              <span class="msg-time">${formatTime(timestamp)}</span>
            </div>
            ${hasCode
              ? `<pre class="msg-code">${escapeHtml(msg.content)}</pre>`
              : `<div class="msg-text">${escapeHtml(msg.content)}</div>`
            }
          </div>
        </div>
      `;

      container.insertAdjacentHTML('beforeend', rowHtml);
    });

    // Update count badge
    const badge = $('message-count-badge');
    if (badge) {
      badge.textContent = msgs.length;
      badge.style.display = msgs.length > 0 ? 'inline-block' : 'none';
    }

    // Scroll
    if (isNearBottom && msgs.length !== lastMessageCount) {
      if (feedPanel) feedPanel.scrollTop = feedPanel.scrollHeight;
    }
    lastMessageCount = msgs.length;

    // Check if new Comms draft arrived to enable buttons
    const commsMsgs = msgs.filter(m => {
      const author = (m.agent || m.author || '').toLowerCase();
      return author === 'communications' || author === 'comms';
    });
    if (commsMsgs.length > 0) {
      const latestCommsId = commsMsgs[commsMsgs.length - 1].id || commsMsgs[commsMsgs.length - 1].message_id;
      if (reviseBtnDisabled && latestCommsId !== lastCommsMsgIdSeen) {
        reviseBtnDisabled = false;
        $('btn-revise').disabled = false;
        $('btn-approve').disabled = false;
        const sendBtn = $('btn-revise-send');
        if (sendBtn) sendBtn.disabled = false;
      }
      lastCommsMsgIdSeen = latestCommsId;
    }

    // Render revisions history list
    const revisionHistoryList = $('revision-history-list');
    if (revisionHistoryList) {
      const revisions = msgs.filter(m => {
        const author = (m.agent || m.author || '').toLowerCase();
        return (author.includes('human') || author.includes('analyst')) && m.content.includes('REVISE');
      });

      if (revisions.length === 0) {
        revisionHistoryList.innerHTML = '<span style="color:var(--text-muted);">No revisions</span>';
      } else {
        revisionHistoryList.innerHTML = revisions.map((m, index) => {
          const ts = m.timestamp || m.posted_at;
          return `<div style="margin-bottom:var(--space-1);">Rev. ${index + 1} — requested ${formatTime(ts)}</div>`;
        }).join('');
      }
    }
  }

  // ── Actions ───────────────────────────────────────────────────────────────
  async function selectIncident(incidentId) {
    currentIncidentId = incidentId;
    knownMessageIds = new Set();
    startTime = null;
    closedTime = null;
    lastMessageCount = 0;
    reviseBtnDisabled = false;
    lastCommsMsgIdSeen = null;

    // Highlights selection
    document.querySelectorAll('.incident-list-item').forEach(el => {
      el.classList.toggle('active', el.dataset.id === incidentId);
    });

    // Reset timeline view
    const phases = ['intake', 'triage', 'forensics', 'containment', 'comms', 'report'];
    phases.forEach(p => {
      const el = $(`beat-${p}`);
      if (el) {
        const dot = el.querySelector('.timeline-dot');
        const label = el.querySelector('.timeline-phase');
        const timeEl = el.querySelector('.timeline-elapsed');
        if (dot) dot.className = 'timeline-dot pending';
        if (label) label.className = 'timeline-phase pending';
        if (timeEl) {
          timeEl.textContent = '—';
          timeEl.className = 'timeline-elapsed';
        }
      }
    });

    // Reset banner and feed container
    const feedScroll = $('feed-scroll');
    if (feedScroll) {
      feedScroll.innerHTML = `<div class="feed-empty" id="empty-feed">Loading...</div>`;
    }

    // Enable buttons
    const exportBtn = $('export-log-btn');
    if (exportBtn) exportBtn.disabled = false;
    const exportBtnSidebar = $('export-log-btn-sidebar');
    if (exportBtnSidebar) exportBtnSidebar.disabled = false;

    // Reset action card UI
    cancelRevise();

    startPolling();
  }

  async function refreshIncidentList() {
    try {
      const res = await fetch('/api/incidents');
      if (!res.ok) return;
      const incidents = await res.json();
      const list = $('incident-selector');
      if (!list) return;

      list.innerHTML = '';
      if (incidents.length === 0) {
        list.innerHTML = '<li style="color:var(--text-muted);font-size:var(--text-sm);padding:var(--space-2) var(--space-3);">No incidents yet</li>';
        return;
      }

      // Render items
      incidents.forEach(inc => {
        const li = document.createElement('li');
        li.className = 'incident-list-item' + (inc.incident_id === currentIncidentId ? ' active' : '');
        li.dataset.id = inc.incident_id;
        li.onclick = () => selectIncident(inc.incident_id);
        
        let stateLabel = inc.state || 'open';
        let stateClass = stateLabel;
        if (stateLabel === 'pending_approval') {
          stateLabel = 'awaiting gate';
        }

        li.innerHTML = `
          <span class="incident-list-id">${inc.incident_id}</span>
          <span class="incident-list-state ${stateClass}">${stateLabel.replace(/_/g, ' ')}</span>
        `;
        list.appendChild(li);
      });

      // Auto-select first incident if none selected
      if (!currentIncidentId && incidents.length > 0) {
        selectIncident(incidents[0].incident_id);
      }
    } catch(e) {
      console.warn('Failed to refresh incident list:', e);
    }
  }

  // Human gate approval
  async function sendApprove() {
    if (!currentIncidentId) return;
    const btnApprove = $('btn-approve');
    const btnRevise = $('btn-revise');
    btnApprove.disabled = true;
    btnRevise.disabled = true;
    btnApprove.textContent = 'Approving...';

    try {
      const res = await fetch(`/api/incident/${currentIncidentId}/human-action`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ decision: 'APPROVE', note: 'Approved via dashboard.' })
      });
      if (res.ok) {
        // Stop approval UI
        $('action-card').classList.remove('visible');
      } else {
        btnApprove.disabled = false;
        btnRevise.disabled = false;
        alert('Failed to submit approval.');
      }
    } catch(err) {
      console.error(err);
      btnApprove.disabled = false;
      btnRevise.disabled = false;
    } finally {
      btnApprove.textContent = 'Approve';
    }
  }

  // Revise flow
  function showReviseInput() {
    $('revise-input').style.display = 'block';
    $('revision-submit-row').style.display = 'flex';
    $('decision-buttons-row').style.display = 'none';
    $('revise-input').focus();
  }

  function cancelRevise() {
    $('revise-input').value = '';
    $('revise-input').style.display = 'none';
    $('revision-submit-row').style.display = 'none';
    $('decision-buttons-row').style.display = 'grid';
  }

  async function sendRevise() {
    const note = $('revise-input').value.trim();
    if (!note) return;

    const sendBtn = $('btn-revise-send');
    sendBtn.disabled = true;
    sendBtn.textContent = 'Sending...';

    try {
      const res = await fetch(`/api/incident/${currentIncidentId}/human-action`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ decision: 'REVISE', note })
      });
      if (res.ok) {
        reviseBtnDisabled = true;
        // Disable the primary Revise and Approve buttons until next draft
        $('btn-revise').disabled = true;
        $('btn-approve').disabled = true;
        cancelRevise();
      } else {
        sendBtn.disabled = false;
        alert('Failed to submit revision.');
      }
    } catch(err) {
      console.error(err);
      sendBtn.disabled = false;
    } finally {
      sendBtn.textContent = 'Send Revision';
    }
  }

  // Export
  async function downloadAuditLog() {
    if (!currentIncidentId) return;
    const btns = [$('export-log-btn'), $('export-log-btn-sidebar')];
    const successMsg = $('download-success-msg');

    btns.forEach(b => { if (b) { b.disabled = true; b.textContent = 'Exporting...'; } });
    if (successMsg) successMsg.style.display = 'none';

    try {
      const res = await fetch(`/api/incident/${currentIncidentId}/export`);
      if (!res.ok) throw new Error('Export failed');
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      
      const a = document.createElement('a');
      a.href = url;
      a.download = `audit-${currentIncidentId}.jsonl`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);

      if (successMsg) {
        successMsg.textContent = `audit-${currentIncidentId}.jsonl downloaded`;
        successMsg.style.display = 'inline-block';
        setTimeout(() => { successMsg.style.display = 'none'; }, 3000);
      }
    } catch(err) {
      console.error('Export error:', err);
      alert('Failed to export log.');
    } finally {
      btns.forEach(b => { if (b) { b.disabled = false; b.textContent = b.id.includes('sidebar') ? 'Download Audit Log' : '↓ Audit Log'; } });
    }
  }

  // Drawer
  function toggleDrawer(show) {
    const drawer = $('custom-alert-drawer');
    const overlay = $('drawer-overlay');
    if (!drawer || !overlay) return;
    if (show) {
      drawer.classList.add('open');
      overlay.classList.add('open');
    } else {
      drawer.classList.remove('open');
      overlay.classList.remove('open');
    }
  }

  function selectScenarioPreset(name) {
    document.querySelectorAll('.scenario-chip').forEach(c => c.classList.remove('selected'));
    const preset = SCENARIO_PRESETS[name];
    if (!preset) return;
    $('alert-source').value = preset.source;
    $('alert-system').value = preset.system;
    $('alert-description').value = preset.description;
    
    const chipMap = { sql_injection: 'chip-sql', ransomware: 'chip-ransomware', data_exfiltration: 'chip-exfil' };
    const chip = $(chipMap[name]);
    if (chip) chip.classList.add('selected');
  }

  async function submitDrawerAlert() {
    const source = $('alert-source').value.trim();
    const system = $('alert-system').value.trim();
    const desc = $('alert-description').value.trim();
    if (!source || !system || !desc) {
      alert('Please fill out all fields.');
      return;
    }
    const btn = $('fire-alert-btn');
    btn.disabled = true;
    btn.textContent = 'Firing...';
    try {
      const res = await fetch('/alert', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ source, affected_system: system, description: desc, timestamp: new Date().toISOString() })
      });
      const data = await res.json();
      
      // Clear drawer
      $('alert-source').value = '';
      $('alert-system').value = '';
      $('alert-description').value = '';
      document.querySelectorAll('.scenario-chip').forEach(c => c.classList.remove('selected'));
      toggleDrawer(false);

      // Refresh and select
      await refreshIncidentList();
      if (data.incident_id) {
        selectIncident(data.incident_id);
      }
    } catch(err) {
      console.error('Failed to fire alert:', err);
      alert('Error firing alert.');
    } finally {
      btn.disabled = false;
      btn.textContent = 'Fire Alert';
    }
  }

  // ── Global Bindings ───────────────────────────────────────────────────────
  window.downloadAuditLog = downloadAuditLog;
  window.toggleDrawer = toggleDrawer;
  window.selectScenarioPreset = selectScenarioPreset;
  window.submitDrawerAlert = submitDrawerAlert;
  window.sendApprove = sendApprove;
  window.showReviseInput = showReviseInput;
  window.cancelRevise = cancelRevise;
  window.sendRevise = sendRevise;

  // ── Init ──────────────────────────────────────────────────────────────────
  (async function init() {
    await refreshIncidentList();
    setInterval(refreshIncidentList, 10000);
  })();

})();
