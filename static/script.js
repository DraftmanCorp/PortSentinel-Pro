let currentConnections = new Map(); // key composita PID+porta+proto -> dati
let currentSort = { column: null, ascending: true };
let suppressNextClick = false;
let isResizing = false;

// ── Helpers sicuri contro XSS ──────────────────────────────────────────────
function escapeHTML(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function setTextContent(el, value) {
  el.textContent = (value === null || value === undefined) ? '' : String(value);
}

// ── Sort indicators ────────────────────────────────────────────────────────
function updateSortIndicators() {
  document.querySelectorAll('th[data-sort]').forEach(th => {
    const indicator = th.querySelector('.sort-indicator');
    const column = th.getAttribute('data-sort');
    if (indicator) {
      if (currentSort.column === column) {
        indicator.textContent = currentSort.ascending ? '▲' : '▼';
        indicator.style.color = '#fff';
      } else {
        indicator.textContent = '';
        indicator.style.color = '#aaa';
      }
    }
  });
}

// ── Timestamp ultimo aggiornamento ─────────────────────────────────────────
function updateTimestamp() {
  let el = document.getElementById('last-update');
  if (!el) return;
  const now = new Date();
  const hh = String(now.getHours()).padStart(2, '0');
  const mm = String(now.getMinutes()).padStart(2, '0');
  const ss = String(now.getSeconds()).padStart(2, '0');
  el.textContent = `🟢 Last update: ${hh}:${mm}:${ss}`;
}

// ── Crea una singola cella <td> in modo sicuro ─────────────────────────────
function buildCell(className, text, title) {
  const td = document.createElement('td');
  td.className = className;
  td.title = title !== undefined ? String(title) : String(text ?? '');
  td.textContent = String(text ?? '');
  return td;
}

// ── Costruisce la riga in modo sicuro (no innerHTML con dati untrusted) ────
function buildRow(conn) {
  const row = document.createElement('tr');
  const statusClass = conn.status ? conn.status.toUpperCase().replace(/\s/g, '_') : 'NONE';
  row.id = `conn-row-${CSS.escape(rowKey(conn))}`;
  row.className = statusClass;

  row.appendChild(buildCell('parent_pid', conn.parent_pid));
  row.appendChild(buildCell('pid', conn.pid));
  row.appendChild(buildCell('process', conn.process));
  row.appendChild(buildCell('uptime', conn.uptime));
  row.appendChild(buildCell('user', conn.user));
  row.appendChild(buildCell('description', conn.description));

  // Cella exe_path con bottone copia
  const tdExe = document.createElement('td');
  tdExe.className = 'exe_path';
  tdExe.title = conn.exe_path || '';
  tdExe.dataset.raw = conn.exe_path || '';
  const copyBtn = document.createElement('button');
  copyBtn.className = 'copy-btn';
  copyBtn.textContent = '📋';
  copyBtn.addEventListener('click', () => copyFolderPath(conn.exe_path, copyBtn));
  tdExe.appendChild(copyBtn);
  const exeSpan = document.createElement('span');
  exeSpan.textContent = conn.exe_path || '';
  tdExe.appendChild(exeSpan);
  row.appendChild(tdExe);

  row.appendChild(buildCell('local_address', conn.local_address));

  // Cella remote_address con link
  const tdRemote = document.createElement('td');
  tdRemote.className = 'remote_address';
  tdRemote.title = conn.remote_address || '';
  if (conn.remote_address && conn.remote_address !== '-') {
    const link = document.createElement('a');
    link.href = `https://ipapi.co/${extractIP(conn.remote_address)}/`;
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    link.textContent = conn.remote_address;
    tdRemote.appendChild(link);
  } else {
    tdRemote.textContent = conn.remote_address || '-';
  }
  row.appendChild(tdRemote);

  row.appendChild(buildCell('protocol', conn.protocol));
  row.appendChild(buildCell('status', conn.status));

  // Cella KILL — disabilitata per System Service
  const tdKill = document.createElement('td');
  tdKill.className = 'kill';
  tdKill.style.textAlign = 'center';
  if (conn.killable) {
    const isSystem = conn.description === 'System Service';
    const killBtn = document.createElement('button');
    killBtn.title = isSystem
      ? `⚠️ System Service — kill con cautela (PID ${conn.pid})`
      : `Termina processo ${conn.pid}`;
    killBtn.textContent = isSystem ? '⚠️' : '❌';
    killBtn.style.opacity = isSystem ? '0.5' : '1';
    killBtn.addEventListener('click', () => killProcess(conn.pid, killBtn));
    tdKill.appendChild(killBtn);
  }
  row.appendChild(tdKill);

  return row;
}

// ── Chiave univoca per connessione (PID + porta locale + protocollo) ────────
function rowKey(conn) {
  return `${conn.pid}-${conn.local_address}-${conn.protocol}-${conn.remote_address}`;
}

// ── Aggiornamento tabella ──────────────────────────────────────────────────
function updateTable(newData) {
  const tbody = document.getElementById('connections-body');
  const filterText = document.getElementById('search-input').value.toLowerCase();

  const newMap = new Map(newData.map(conn => [rowKey(conn), conn]));

  // Rimuovi righe non più presenti
  for (const [key] of currentConnections) {
    if (!newMap.has(key)) {
      const oldRow = document.getElementById(`conn-row-${CSS.escape(key)}`);
      if (oldRow) tbody.removeChild(oldRow);
      currentConnections.delete(key);
    }
  }

  // Aggiungi o aggiorna
  for (const [key, conn] of newMap) {
    const combinedText = `${conn.pid} ${conn.process} ${conn.status} ${conn.local_address} ${conn.remote_address} ${conn.user} ${conn.exe_path}`.toLowerCase();
    if (!combinedText.includes(filterText)) continue;

    let row = document.getElementById(`conn-row-${CSS.escape(key)}`);
    if (!row) {
      row = buildRow(conn);
      tbody.appendChild(row);
    } else {
      // Aggiorna solo se qualcosa è cambiato
      const prev = currentConnections.get(key);
      if (JSON.stringify(prev) !== JSON.stringify(conn)) {
        const newRow = buildRow(conn);
        tbody.replaceChild(newRow, row);
        row = newRow;
      }
    }
    currentConnections.set(key, conn);
    applyRowColor(row, conn.status);
  }

  // Riordina le righe nel DOM secondo l'ordine di newData
  newData.forEach(conn => {
    const row = document.getElementById(`conn-row-${CSS.escape(rowKey(conn))}`);
    if (row) tbody.appendChild(row);
  });

  // Messaggio "nessun risultato"
  let emptyMsg = document.getElementById('empty-filter-msg');
  const visibleRows = Array.from(tbody.querySelectorAll('tr')).filter(r => r.style.display !== 'none');
  if (tbody.children.length === 0 && filterText) {
    if (!emptyMsg) {
      emptyMsg = document.createElement('tr');
      emptyMsg.id = 'empty-filter-msg';
      const td = document.createElement('td');
      td.colSpan = 12;
      td.style.textAlign = 'center';
      td.style.color = '#aaa';
      td.style.padding = '20px';
      td.textContent = '🔍 Nessuna connessione trovata per il filtro corrente.';
      emptyMsg.appendChild(td);
      tbody.appendChild(emptyMsg);
    }
  } else {
    if (emptyMsg) emptyMsg.remove();
  }

  updateTimestamp();
}

// ── Fetch connessioni ──────────────────────────────────────────────────────
function fetchConnections() {
  fetch('/connections')
    .then(res => res.json())
    .then(data => {
      if (!currentSort.column) {
        currentSort = { column: 'process', ascending: true };
      }
      const sortedData = sortData(data);
      updateTable(sortedData);
      updateSortIndicators();
    })
    .catch(err => {
      console.error('Errore nel fetch delle connessioni:', err);
      const el = document.getElementById('last-update');
      if (el) el.textContent = '🔴 Connessione al server persa';
    });
}

// ── Kill processo ──────────────────────────────────────────────────────────
function killProcess(pid, btn) {
  if (!pid || pid <= 0) {
    alert('PID non valido.');
    return;
  }

  const conferma = confirm(
    `⚠️ Stai per terminare il processo (PID: ${pid}).\n` +
    `✅ Assicurati che NON sia un processo di sistema (svchost, wininit, ecc).\n` +
    `🔐 Per certi processi è richiesto l'avvio come Amministratore.\n\n` +
    `Continuare?`
  );
  if (!conferma) return;

  btn.disabled = true;

  fetch(`/kill/${pid}`, { method: 'POST', headers: { 'X-CSRF-Token': window.CSRF_TOKEN || '' } })
    .then(res => res.json())
    .then(data => alert(data.message))
    .catch(err => alert('Errore durante la richiesta di terminazione: ' + err))
    .finally(() => { btn.disabled = false; });
}

// ── Event listeners toolbar ────────────────────────────────────────────────
document.getElementById('refresh-btn').addEventListener('click', fetchConnections);
document.getElementById('search-input').addEventListener('input', () => {
  const data = Array.from(currentConnections.values());
  updateTable(sortData(data));
});

// ── Init ───────────────────────────────────────────────────────────────────
window.onload = () => {
  document.querySelectorAll('th[data-sort]').forEach(th => {
    let indicator = th.querySelector('.sort-indicator');
    if (!indicator) {
      indicator = document.createElement('span');
      indicator.classList.add('sort-indicator');
      indicator.style.marginLeft = '5px';
      indicator.style.color = '#aaa';
      th.appendChild(indicator);
    }
    th.style.cursor = 'pointer';
    th.addEventListener('click', (e) => {
      if (isResizing || suppressNextClick) {
        e.stopPropagation();
        e.preventDefault();
        return;
      }
      const column = th.getAttribute('data-sort');
      if (currentSort.column === column) {
        currentSort.ascending = !currentSort.ascending;
      } else {
        currentSort.column = column;
        currentSort.ascending = true;
      }
      const data = Array.from(currentConnections.values());
      updateTable(sortData(data));
      updateSortIndicators();
    });
  });

  fetchConnections();
  autoDistributeColumns();
  setInterval(fetchConnections, 2000);

  document.getElementById('auto-distribute-btn').addEventListener('click', autoDistributeColumns);

  document.querySelectorAll('th').forEach(th => {
    const resizer = document.createElement('div');
    resizer.classList.add('resizer');
    th.style.position = 'relative';
    resizer.style.position = 'absolute';
    resizer.style.top = 0;
    resizer.style.right = 0;
    resizer.style.width = '5px';
    resizer.style.height = '100%';
    resizer.style.cursor = 'col-resize';
    resizer.style.userSelect = 'none';
    th.appendChild(resizer);
    resizer.addEventListener('mousedown', initResize);
    resizer.addEventListener('click', e => e.stopPropagation());
  });
};

// ── Path utils ─────────────────────────────────────────────────────────────
function getFolderPath(fullPath) {
  if (!fullPath) return '';
  const lastBackslashIndex = fullPath.lastIndexOf('\\');
  return lastBackslashIndex !== -1 ? fullPath.substring(0, lastBackslashIndex) : fullPath;
}

function copyFolderPath(fullPath, btn) {
  const folder = getFolderPath(fullPath);
  navigator.clipboard.writeText(folder)
    .then(() => showCopyFeedback(btn, '✅ Copiato!'))
    .catch(() => showCopyFeedback(btn, '❌ Errore!'));
}

function showCopyFeedback(button, message) {
  const feedback = document.createElement('span');
  feedback.textContent = ' ' + message;
  feedback.style.marginLeft = '6px';
  feedback.style.color = '#6aff75';
  feedback.style.fontSize = '0.9em';
  button.insertAdjacentElement('afterend', feedback);
  setTimeout(() => feedback.remove(), 1500);
}

// ── Filtro ─────────────────────────────────────────────────────────────────
function filterTable() {
  const filterText = document.getElementById('search-input').value.toLowerCase();
  const rows = document.querySelectorAll('#connections-body tr');
  rows.forEach(row => {
    const rowText = row.textContent.toLowerCase();
    row.style.display = rowText.includes(filterText) ? '' : 'none';
  });
}

// ── Auto-distribute colonne ────────────────────────────────────────────────
function resetInlineWidths() {
  document.querySelectorAll('th, td').forEach(el => { el.style.width = ''; });
}

function autoDistributeColumns() {
  resetInlineWidths();
  const smallCols  = ['parent_pid', 'pid', 'uptime', 'local_address', 'protocol', 'kill'];
  const mediumCols = ['process', 'description', 'remote_address', 'status', 'user'];
  const smallWidth  = 4;
  const mediumWidth = 10;
  const allCols = ['parent_pid','pid','process','uptime','user','description','exe_path','local_address','remote_address','protocol','status','kill'];
  const totalFixedWidth = (smallCols.length * smallWidth) + (mediumCols.length * mediumWidth);
  const largeCols = allCols.filter(col => !smallCols.includes(col) && !mediumCols.includes(col));
  const largeWidth = (100 - totalFixedWidth) / largeCols.length;

  const styleElementId = 'dynamic-column-widths';
  let styleTag = document.getElementById(styleElementId);
  if (!styleTag) {
    styleTag = document.createElement('style');
    styleTag.id = styleElementId;
    document.head.appendChild(styleTag);
  }

  let css = '';
  for (const col of allCols) {
    let width = smallCols.includes(col) ? smallWidth : mediumCols.includes(col) ? mediumWidth : largeWidth;
    css += `th.${col}, td.${col} { width: ${width}%; }\n`;
  }
  styleTag.textContent = css;
}

// ── Resize colonne ─────────────────────────────────────────────────────────
let currentTh, startX, startWidth;

function initResize(e) {
  isResizing = true;
  currentTh = e.target.parentElement;
  startX = e.pageX;
  startWidth = currentTh.offsetWidth;
  document.documentElement.addEventListener('mousemove', resizeColumn);
  document.documentElement.addEventListener('mouseup', stopResize);
}

function resizeColumn(e) {
  if (!currentTh) return;
  const dx = e.pageX - startX;
  let newWidth = Math.max(30, startWidth + dx);
  currentTh.style.width = newWidth + 'px';
  const index = Array.from(currentTh.parentElement.children).indexOf(currentTh);
  document.querySelectorAll('tbody tr').forEach(row => {
    if (row.children[index]) row.children[index].style.width = newWidth + 'px';
  });
}

function stopResize() {
  document.documentElement.removeEventListener('mousemove', resizeColumn);
  document.documentElement.removeEventListener('mouseup', stopResize);
  currentTh = null;
  isResizing = false;
  suppressNextClick = true;
  setTimeout(() => { suppressNextClick = false; }, 100);
}

// ── Estrai IP da "ip:porta" ────────────────────────────────────────────────
function extractIP(address) {
  if (!address) return '';
  return address.split(':')[0];
}

// ── Sort ───────────────────────────────────────────────────────────────────
function sortData(data) {
  const col = currentSort.column;
  const asc = currentSort.ascending;
  if (!col) return data;
  return [...data].sort((a, b) => {
    let valA = a[col], valB = b[col];
    if (typeof valA === 'number' && typeof valB === 'number') return asc ? valA - valB : valB - valA;
    valA = valA ? String(valA).toLowerCase() : '';
    valB = valB ? String(valB).toLowerCase() : '';
    if (valA < valB) return asc ? -1 : 1;
    if (valA > valB) return asc ? 1 : -1;
    return 0;
  });
}

// ── Colori status ──────────────────────────────────────────────────────────
const DEFAULT_COLORS = {
  LISTEN:      '#f1c40f',
  ESTABLISHED: '#2ecc71',   // FIX: era #e74c3c (rosso) — ora coerente con la legend
  CLOSE_WAIT:  '#e67e22',
  TIME_WAIT:   '#9b59b6',
  NONE:        '#FFFFFF'
};

function getColor(status) {
  const custom = localStorage.getItem(`color-${status}`);
  return custom || DEFAULT_COLORS[status] || '';
}

function applyRowColor(row, status) {
  const colorHex = getColor(status ? status.toUpperCase() : 'NONE');
  row.style.backgroundColor = colorHex ? hexToRGBA(colorHex, 0.3) : '';
}

function initColorCustomization() {
  const popup  = document.getElementById('settings-popup');
  const picker = document.getElementById('color-picker');

  document.getElementById('settings-btn').addEventListener('click', () => {
    popup.style.display = popup.style.display === 'block' ? 'none' : 'block';
    picker.style.display = 'none';
  });

  document.querySelectorAll('.color-box').forEach(box => {
    const status = box.getAttribute('data-status');
    box.style.backgroundColor = localStorage.getItem(`color-${status}`) || DEFAULT_COLORS[status] || '#888';
    box.addEventListener('click', () => {
      const rect = box.getBoundingClientRect();
      showColorPicker(status, box, rect.left, rect.bottom);
    });
  });

  document.addEventListener('click', (e) => {
    if (!popup.contains(e.target) && e.target.id !== 'settings-btn') {
      popup.style.display = 'none';
      picker.style.display = 'none';
    }
  });
}

function showColorPicker(status, box, x, y) {
  const picker = document.getElementById('color-picker');
  picker.innerHTML = '';
  picker.style.left = `${x}px`;
  picker.style.top  = `${y}px`;
  picker.style.display = 'flex';

  const colors = ['#f1c40f','#2ecc71','#e67e22','#9b59b6','#1abc9c','#3498db','#e74c3c','#95a5a6','#ecf0f1','#34495e'];
  colors.forEach(col => {
    const opt = document.createElement('div');
    opt.className = 'color-option';
    opt.style.backgroundColor = col;
    opt.addEventListener('click', () => {
      localStorage.setItem(`color-${status}`, col);
      document.querySelector(`.color-box[data-status="${status}"]`).style.backgroundColor = col;
      picker.style.display = 'none';
      fetchConnections();
    });
    picker.appendChild(opt);
  });
}

function resetColors() {
  Object.keys(DEFAULT_COLORS).forEach(key => localStorage.removeItem(`color-${key}`));
  document.querySelectorAll('.color-box').forEach(box => {
    const status = box.getAttribute('data-status');
    box.style.backgroundColor = DEFAULT_COLORS[status] || '#888';
  });
  fetchConnections();
}

window.addEventListener('load', initColorCustomization);

// ── RGBA helper ────────────────────────────────────────────────────────────
function hexToRGBA(hex, alpha = 0.3) {
  hex = hex.replace('#', '');
  if (hex.length === 3) hex = hex.split('').map(c => c + c).join('');
  const r = parseInt(hex.substring(0, 2), 16);
  const g = parseInt(hex.substring(2, 4), 16);
  const b = parseInt(hex.substring(4, 6), 16);
  return `rgba(${r},${g},${b},${alpha})`;
}

// ── Export CSV ─────────────────────────────────────────────────────────────
document.getElementById('export-btn').addEventListener('click', () => {
  document.getElementById('export-popup').style.display = 'block';
});

function hideExportPopup() {
  document.getElementById('export-popup').style.display = 'none';
}

document.getElementById('export-form').addEventListener('submit', (e) => {
  e.preventDefault();
  const selected = Array.from(document.querySelectorAll('#export-form input[type="checkbox"]:checked'))
                        .map(cb => cb.value);
  if (selected.length === 0) {
    alert('Seleziona almeno una colonna da esportare.');
    return;
  }

  const headerMap = {
    parent_pid: 'Parent PID', pid: 'PID', process: 'Process', uptime: 'Uptime',
    user: 'User', description: 'Description', exe_path: 'Exe Path',
    local_address: 'Local Address', remote_address: 'Remote Address',
    protocol: 'Protocol', status: 'Status'
  };

  let csv = selected.map(col => `"${headerMap[col]}"`).join(',') + '\n';
  const rows = document.querySelectorAll('#connections-body tr');
  const csvRows = [];

  rows.forEach(row => {
    if (row.id === 'empty-filter-msg') return;
    const values = selected.map(col => {
      const td = row.querySelector(`td.${col}`);
      let rawText = '';
      if (td) {
        rawText = td.dataset.raw?.trim() || td.textContent.trim().replace(/\n/g, ' ');
      }
      return `"${rawText.replace(/"/g, '""')}"`;
    });
    csvRows.push(values.join(','));
  });

  csv += csvRows.join('\n');
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const url  = URL.createObjectURL(blob);
  const a    = document.createElement('a');
  a.href     = url;
  a.download = `PortSentinel_Export_${new Date().toISOString().slice(0, 19).replace(/:/g, '-')}.csv`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
  hideExportPopup();
});
