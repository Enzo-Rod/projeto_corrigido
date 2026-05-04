/**
 * ui.js
 * Responsabilidade: toda manipulação de DOM, renderização de componentes
 * e controle de estados visuais. Não contém lógica de negócio.
 */

'use strict';

/* ── HELPERS DOM ────────────────────────────────────────────── */

/** Seleciona um elemento pelo ID. */
const $ = (id) => document.getElementById(id);

/** Cria elemento com classes e atributos opcionais. */
function el(tag, cls = '', attrs = {}) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  Object.entries(attrs).forEach(([k, v]) => e.setAttribute(k, v));
  return e;
}

/** Cria um ícone SVG a partir do sprite. */
function icon(id, cls = '') {
  return `<svg class="${cls}" aria-hidden="true"><use href="assets/icons.svg#icon-${id}"/></svg>`;
}

/* ── ESTADO DE LOADING ──────────────────────────────────────── */

const UI = {
  loadingOverlay: $('loading-overlay'),
  resultsSection: $('results-section'),
  historySection: $('history-section'),

  /**
   * Ativa o overlay de loading e inicializa as etapas.
   */
  showLoading(domain) {
    this.loadingOverlay.classList.add('active');
    $('loader-domain').textContent = domain;

    // Resetar steps
    document.querySelectorAll('.loader-step').forEach(s => {
      s.classList.remove('active', 'done');
    });
  },

  /**
   * Marca a etapa `index` como ativa (e anteriores como concluídas).
   */
  updateLoadingStep(index) {
    const steps = document.querySelectorAll('.loader-step');
    steps.forEach((s, i) => {
      s.classList.remove('active', 'done');
      if (i < index) s.classList.add('done');
      if (i === index) s.classList.add('active');
    });
  },

  /**
   * Desativa o overlay de loading.
   */
  hideLoading() {
    this.loadingOverlay.classList.remove('active');
  },

  /* ── SCORE / GAUGE ────────────────────────────────────────── */

  /**
   * Renderiza o gauge do score com animação.
   * @param {number} score - 0 a 100
   */
  renderScore(score) {
    // Cor baseada no score
    let color, colorVar, statusText, statusClass;

    if (score >= 75) {
      color = '#00ff88'; colorVar = '--green';
      statusText = 'SEGURO';
      statusClass = 'stat-ok';
    } else if (score >= 50) {
      color = '#ffb800'; colorVar = '--amber';
      statusText = 'ATENÇÃO';
      statusClass = 'stat-warn';
    } else {
      color = '#ff3b5c'; colorVar = '--red';
      statusText = 'CRÍTICO';
      statusClass = 'stat-fail';
    }

    // Atualiza score number
    const scoreNum = $('score-number');
    scoreNum.style.color = color;
    scoreNum.style.textShadow = `0 0 30px ${color}60`;

    // Anima o contador
    this._animateCounter(scoreNum, 0, score, 1400);

    // Gauge SVG
    const bar = $('score-gauge-bar');
    const circumference = 376; // 2π × 60
    const offset = circumference - (score / 100) * circumference;
    bar.style.stroke = color;
    bar.style.filter = `drop-shadow(0 0 6px ${color})`;
    setTimeout(() => { bar.style.strokeDashoffset = offset; }, 100);

    // Badge de status
    const badge = $('score-status-badge');
    badge.textContent = statusText;
    badge.className = `score-status-badge ${statusClass}`;

    // Progress bar
    const fill = $('score-progress-fill');
    fill.style.background = score >= 75
      ? 'linear-gradient(90deg, #00ff88, #00cc6a)'
      : score >= 50
        ? 'linear-gradient(90deg, #ffb800, #ff8c00)'
        : 'linear-gradient(90deg, #ff3b5c, #cc0030)';

    setTimeout(() => { fill.style.width = score + '%'; }, 200);

    const pctEl = $('score-progress-pct');
    this._animateCounter(pctEl, 0, score, 1400, '%');
    pctEl.style.color = color;
  },

  /**
   * Anima um número de start a end no elemento dado.
   */
  _animateCounter(el, start, end, duration, suffix = '') {
    const startTime = performance.now();
    const update = (now) => {
      const elapsed = now - startTime;
      const progress = Math.min(elapsed / duration, 1);
      const eased = 1 - Math.pow(1 - progress, 3); // ease-out cubic
      const current = Math.round(start + (end - start) * eased);
      el.textContent = current + suffix;
      if (progress < 1) requestAnimationFrame(update);
    };
    requestAnimationFrame(update);
  },

  /* ── STAT CARDS ───────────────────────────────────────────── */

  /**
   * Renderiza os 4 cards de estatísticas (HTTPS, Headers, CMS, Portas).
   */
  renderStatCards(data) {
    // HTTPS
    const httpsCard = $('stat-https');
    const httpsStatus = data.https.ok ? 'ok' : 'fail';
    httpsCard.className = `stat-mini-card ${httpsStatus}`;
    $('stat-https-value').textContent = data.https.label;
    $('stat-https-status').className = `stat-mini-status stat-${httpsStatus}`;
    $('stat-https-status').textContent = data.https.ok ? 'OK' : 'FALHA';

    // Headers
    const totalHeaders = data.headers.present.length + data.headers.missing.length;
    const headersOk = data.headers.present.length === totalHeaders;
    const headersPct = Math.round((data.headers.present.length / totalHeaders) * 100);
    const headersStatus = headersPct >= 70 ? 'ok' : headersPct >= 40 ? 'warn' : 'fail';
    const headersCard = $('stat-headers');
    headersCard.className = `stat-mini-card ${headersStatus}`;
    $('stat-headers-value').textContent = `${data.headers.present.length}/${totalHeaders} presentes`;
    $('stat-headers-status').className = `stat-mini-status stat-${headersStatus}`;
    $('stat-headers-status').textContent = headersStatus === 'ok' ? 'OK' : headersStatus === 'warn' ? 'PARCIAL' : 'FALHA';

    // CMS
    const cmsCard = $('stat-cms');
    const cmsStatus = data.cms.outdated ? 'warn' : 'info';
    cmsCard.className = `stat-mini-card ${cmsStatus}`;
    $('stat-cms-value').textContent = data.cms.name;
    $('stat-cms-status').className = `stat-mini-status stat-${cmsStatus}`;
    $('stat-cms-status').textContent = data.cms.outdated ? 'DESATUAL.' : 'DETECTADO';

    // Portas
    const sensitivePorts = [21, 22, 3306, 5432, 6379, 27017, 8080, 8443];
    const exposedPorts = data.openPorts.filter(p => sensitivePorts.includes(p));
    const portsStatus = exposedPorts.length === 0 ? 'ok' : exposedPorts.length <= 1 ? 'warn' : 'fail';
    const portsCard = $('stat-ports');
    portsCard.className = `stat-mini-card ${portsStatus}`;
    $('stat-ports-value').textContent = data.openPorts.join(', ');
    $('stat-ports-status').className = `stat-mini-status stat-${portsStatus}`;
    $('stat-ports-status').textContent = portsStatus === 'ok' ? 'SEGURO' : portsStatus === 'warn' ? 'ATENÇÃO' : 'RISCO';
  },

  /* ── VULNERABILITIES LIST ─────────────────────────────────── */

  /**
   * Renderiza a lista de vulnerabilidades.
   * @param {Array} vulns
   * @param {string} filter - 'all' | 'critical' | 'high' | 'medium' | 'low'
   */
  renderVulns(vulns, filter = 'all') {
    const container = $('vuln-list');
    container.innerHTML = '';

    const filtered = filter === 'all' ? vulns : vulns.filter(v => v.severity === filter);

    if (filtered.length === 0) {
      const empty = el('div', 'vuln-empty');
      empty.innerHTML = `${icon('check')} Nenhuma vulnerabilidade nesta categoria`;
      container.appendChild(empty);
      return;
    }

    // Ordenar por severidade
    const sevOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    const sorted = [...filtered].sort((a, b) => sevOrder[a.severity] - sevOrder[b.severity]);

    sorted.forEach((vuln, i) => {
      const card = this._buildVulnCard(vuln, i);
      container.appendChild(card);
    });
  },

  /**
   * Constrói um card de vulnerabilidade.
   */
  _buildVulnCard(vuln, delay = 0) {
    const sevLabels = { critical: 'CRÍTICO', high: 'ALTO', medium: 'MÉDIO', low: 'BAIXO', info: 'INFO' };
    const sevIcons  = { critical: 'alert', high: 'unlock', medium: 'eye', low: 'info', info: 'info' };

    const card = el('div', 'vuln-card');
    card.style.animationDelay = `${delay * 80}ms`;
    card.dataset.vulnId = vuln.id;

    card.innerHTML = `
      <div class="vuln-icon sev-${vuln.severity}">
        ${icon(sevIcons[vuln.severity])}
      </div>
      <div class="vuln-body">
        <div class="vuln-title">
          ${vuln.title}
          <span class="severity-badge sev-${vuln.severity}">${sevLabels[vuln.severity]}</span>
        </div>
        <p class="vuln-desc">${vuln.description}</p>
      </div>
      <button class="fix-btn" data-vuln-id="${vuln.id}" aria-label="Como corrigir ${vuln.title}">
        ${icon('wrench')}
        <span>Como corrigir</span>
      </button>
    `;

    return card;
  },

  /* ── FILTER TABS ──────────────────────────────────────────── */

  /**
   * Atualiza os tabs de filtro com contagens.
   */
  updateFilterTabs(vulns) {
    const counts = { all: vulns.length, critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    vulns.forEach(v => { if (counts[v.severity] !== undefined) counts[v.severity]++; });

    document.querySelectorAll('.filter-tab').forEach(tab => {
      const f = tab.dataset.filter;
      const badge = tab.querySelector('.filter-count');
      if (badge) badge.textContent = counts[f] ?? 0;
    });

    $('vuln-section-count').textContent = `${vulns.length} encontrada${vulns.length !== 1 ? 's' : ''}`;
  },

  /* ── RESULTS HEADER ───────────────────────────────────────── */

  renderResultsHeader(domain, date, server) {
    $('results-domain').textContent = domain;
    $('results-date').textContent = date;
    $('results-server').textContent = `Servidor: ${server}`;
  },

  /* ── SHOW/HIDE RESULTS ────────────────────────────────────── */

  showResults() {
    this.resultsSection.classList.add('visible');
    this.resultsSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
  },

  hideResults() {
    this.resultsSection.classList.remove('visible');
  },

  /* ── MODAL ────────────────────────────────────────────────── */

  /**
   * Abre o modal de explicação para uma vulnerabilidade.
   */
  openModal(vuln) {
    const overlay = $('modal-overlay');
    const sevLabels = { critical: 'CRÍTICO', high: 'ALTO', medium: 'MÉDIO', low: 'BAIXO', info: 'INFORMATIVO' };
    const sevIcons  = { critical: 'alert', high: 'unlock', medium: 'eye', low: 'info', info: 'info' };

    // Header do modal
    $('modal-title').textContent = vuln.title;
    $('modal-subtitle').textContent = 'Análise de segurança · SecureWatch';

    const modalIcon = $('modal-header-icon');
    modalIcon.className = `modal-header-icon sev-${vuln.severity}`;
    modalIcon.innerHTML = icon(sevIcons[vuln.severity]);

    // Severity tag
    const sevTag = $('modal-severity-tag');
    sevTag.className = `modal-severity-tag sev-${vuln.severity}`;
    sevTag.innerHTML = `${icon(sevIcons[vuln.severity])} ${sevLabels[vuln.severity]}`;

    // Explicação
    $('modal-explanation').textContent = vuln.fix.explanation;

    // Steps
    const stepsContainer = $('modal-steps');
    stepsContainer.innerHTML = '';
    vuln.fix.steps.forEach((step, i) => {
      const stepEl = el('div', 'modal-step');
      stepEl.innerHTML = `
        <div class="modal-step-num">${i + 1}</div>
        <div class="modal-step-text">${step}</div>
      `;
      stepsContainer.appendChild(stepEl);
    });

    // Abrir
    overlay.classList.add('active');
    document.body.style.overflow = 'hidden';

    // Efeito de digitação na explicação (sutil)
    this._typewriterEffect($('modal-explanation'), vuln.fix.explanation, 18);
  },

  /**
   * Fecha o modal.
   */
  closeModal() {
    $('modal-overlay').classList.remove('active');
    document.body.style.overflow = '';
  },

  /**
   * Efeito de digitação em um elemento.
   */
  _typewriterEffect(element, text, speed = 20) {
    element.textContent = '';
    let i = 0;
    const type = () => {
      if (i < text.length) {
        element.textContent += text[i++];
        setTimeout(type, speed);
      }
    };
    type();
  },

  /* ── HISTORY ──────────────────────────────────────────────── */

  /**
   * Renderiza a lista de histórico.
   */
  renderHistory(entries, onSelect, onDelete) {
    const container = $('history-list');
    container.innerHTML = '';

    if (entries.length === 0) {
      const empty = el('div', 'history-empty');
      empty.textContent = '[ SEM ANÁLISES ANTERIORES ]';
      container.appendChild(empty);
      return;
    }

    entries.slice().reverse().forEach(entry => {
      const card = this._buildHistoryCard(entry, onSelect, onDelete);
      container.appendChild(card);
    });
  },

  _buildHistoryCard(entry, onSelect, onDelete) {
    const score = entry.score;
    const scoreColor = score >= 75 ? '#00ff88' : score >= 50 ? '#ffb800' : '#ff3b5c';
    const scoreClass = score >= 75 ? 'stat-ok' : score >= 50 ? 'stat-warn' : 'stat-fail';

    const card = el('div', 'history-card');
    card.innerHTML = `
      <div class="history-score ${scoreClass}" style="color:${scoreColor};border-color:${scoreColor}30;background:${scoreColor}10">
        ${score}
      </div>
      <div class="history-info">
        <div class="history-domain" title="${entry.domain}">${entry.domain}</div>
        <div class="history-date">${entry.date}</div>
      </div>
      <button class="history-delete" data-id="${entry.id}" title="Remover do histórico">
        ${icon('trash')}
      </button>
    `;

    card.querySelector('.history-info').addEventListener('click', () => onSelect(entry));
    card.querySelector('.history-delete').addEventListener('click', (e) => {
      e.stopPropagation();
      onDelete(entry.id);
    });

    return card;
  },

  /* ── TOAST ────────────────────────────────────────────────── */

  /**
   * Exibe uma notificação toast temporária.
   */
  toast(message, duration = 3000) {
    const container = document.querySelector('.toast-container');
    const t = el('div', 'toast');
    t.innerHTML = `<span class="toast-icon">${icon('check')}</span><span>${message}</span>`;
    container.appendChild(t);
    setTimeout(() => {
      t.style.opacity = '0';
      t.style.transform = 'translateY(8px)';
      t.style.transition = 'all 0.3s ease';
      setTimeout(() => t.remove(), 300);
    }, duration);
  },

  /* ── SCROLL / FOCUS ───────────────────────────────────────── */

  scrollToResults() {
    const el = $('results-section');
    if (el) el.scrollIntoView({ behavior: 'smooth' });
  },
};

// Exporta para uso em app.js
window.UI = UI;