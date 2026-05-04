/**
 * app.js — SecureWatch
 * Lógica principal: conecta ao backend Spring Boot via API REST.
 * Depende de: UI (ui.js)
 */

'use strict';

/* ── CONFIGURAÇÃO DA API ─────────────────────────────────── */

const API_BASE = 'http://localhost:8080/api';

/* ── ESTADO DA APLICAÇÃO ─────────────────────────────────── */

const AppState = {
  currentScan:    null,
  historyEntries: [],
  activeFilter:   'all',
  isScanning:     false,
};

/* ── API ─────────────────────────────────────────────────── */

const Api = {
  async scan(domain) {
    const res = await fetch(`${API_BASE}/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.error || `Erro HTTP ${res.status}`);
    }
    return res.json();
  },

  async getHistory() {
    const res = await fetch(`${API_BASE}/history`);
    if (!res.ok) throw new Error('Falha ao carregar histórico.');
    return res.json();
  },

  async deleteHistory(id) {
    const res = await fetch(`${API_BASE}/history/${id}`, { method: 'DELETE' });
    if (!res.ok) throw new Error('Falha ao remover entrada.');
  },
};

/* ── VALIDAÇÃO DE DOMÍNIO (client-side) ──────────────────── */

function validateDomain(input) {
  const cleaned = input.trim()
    .replace(/^https?:\/\//i, '')
    .replace(/\/.*$/, '')
    .toLowerCase();

  if (!cleaned) return { valid: false, domain: '', error: 'Digite um domínio para analisar.' };

  const domainRegex = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i;
  if (!domainRegex.test(cleaned)) {
    return { valid: false, domain: cleaned, error: 'Domínio inválido. Exemplo: meusite.com.br' };
  }
  return { valid: true, domain: cleaned };
}

/* ── SIMULAÇÃO DE PROGRESSO DO LOADING ───────────────────── */

function simulateProgress(onStep) {
  const steps   = [0, 1, 2, 3, 4, 5, 6];
  const delays  = [600, 1000, 1500, 2200, 3000, 4000, 5000];
  const timers  = [];

  steps.forEach((step, i) => {
    const t = setTimeout(() => onStep(step), delays[i]);
    timers.push(t);
  });

  return () => timers.forEach(clearTimeout);
}

/* ── LÓGICA DE SCAN ──────────────────────────────────────── */

async function startScan(inputValue) {
  if (AppState.isScanning) return;

  const { valid, domain, error } = validateDomain(inputValue);
  const errorEl  = document.getElementById('scan-error');
  const scanBtn  = document.getElementById('scan-btn');

  if (!valid) {
    errorEl.textContent = error;
    errorEl.classList.add('visible');
    document.getElementById('scan-input').focus();
    return;
  }

  errorEl.classList.remove('visible');
  AppState.isScanning = true;
  scanBtn.disabled    = true;

  UI.showLoading(domain);
  const stopProgress = simulateProgress(UI.updateLoadingStep.bind(UI));

  try {
    const scanData = await Api.scan(domain);

    stopProgress();

    await new Promise(r => setTimeout(r, 400));

    AppState.currentScan = scanData;

    // Recarregar histórico do servidor
    AppState.historyEntries = await Api.getHistory();

    UI.hideLoading();
    renderResults(scanData);
    renderHistory();
    UI.toast(`Análise de ${domain} concluída!`);

  } catch (err) {
    stopProgress();
    console.error('Erro no scan:', err);
    UI.hideLoading();
    UI.toast('Erro: ' + err.message);
  } finally {
    AppState.isScanning = false;
    scanBtn.disabled    = false;
  }
}

/* ── RENDERIZAÇÃO ────────────────────────────────────────── */

function renderResults(data) {
  UI.renderResultsHeader(data.domain, data.scanDate, data.server);
  UI.renderScore(data.score);
  UI.renderStatCards(data);
  AppState.activeFilter = 'all';
  setActiveFilter('all');
  UI.renderVulns(data.vulnerabilities, 'all');
  UI.updateFilterTabs(data.vulnerabilities);
  UI.showResults();
}

function setActiveFilter(filter) {
  AppState.activeFilter = filter;
  document.querySelectorAll('.filter-tab').forEach(tab => {
    tab.classList.toggle('active', tab.dataset.filter === filter);
  });
  if (AppState.currentScan) {
    UI.renderVulns(AppState.currentScan.vulnerabilities, filter);
  }
}

/* ── HISTÓRICO ───────────────────────────────────────────── */

function renderHistory() {
  UI.renderHistory(
    AppState.historyEntries,
    (entry) => {
      AppState.currentScan = entry.data;
      renderResults(entry.data);
      UI.toast(`Análise de ${entry.domain} carregada.`);
      window.scrollTo({ top: 0, behavior: 'smooth' });
    },
    async (id) => {
      try {
        await Api.deleteHistory(id);
        AppState.historyEntries = AppState.historyEntries.filter(e => e.id !== id);
        renderHistory();
        UI.toast('Entrada removida do histórico.');
      } catch (err) {
        UI.toast('Erro ao remover: ' + err.message);
      }
    }
  );
}

/* ── MODAL ───────────────────────────────────────────────── */

function openVulnModal(vulnId) {
  if (!AppState.currentScan) return;
  const vuln = AppState.currentScan.vulnerabilities.find(v => v.id === vulnId);
  if (vuln) UI.openModal(vuln);
}

/* ── EVENT LISTENERS ─────────────────────────────────────── */

function bindEvents() {
  const scanForm  = document.getElementById('scan-form');
  const scanInput = document.getElementById('scan-input');

  scanForm.addEventListener('submit', (e) => {
    e.preventDefault();
    startScan(scanInput.value);
  });

  document.getElementById('new-scan-btn').addEventListener('click', () => {
    UI.hideResults();
    scanInput.value = '';
    scanInput.focus();
    window.scrollTo({ top: 0, behavior: 'smooth' });
  });

  document.getElementById('vuln-list').addEventListener('click', (e) => {
    const btn = e.target.closest('.fix-btn');
    if (btn) openVulnModal(btn.dataset.vulnId);
  });

  document.querySelectorAll('.filter-tab').forEach(tab => {
    tab.addEventListener('click', () => setActiveFilter(tab.dataset.filter));
  });

  document.getElementById('modal-close').addEventListener('click', () => UI.closeModal());
  document.getElementById('modal-overlay').addEventListener('click', (e) => {
    if (e.target === e.currentTarget) UI.closeModal();
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') UI.closeModal();
  });

  scanInput.addEventListener('input', () => {
    document.getElementById('scan-error').classList.remove('visible');
  });
}

/* ── INICIALIZAÇÃO ───────────────────────────────────────── */

async function init() {
  try {
    AppState.historyEntries = await Api.getHistory();
  } catch (err) {
    console.warn('Backend offline ou inacessível:', err.message);
  }

  renderHistory();
  bindEvents();
  document.getElementById('scan-input').focus();
  console.log('%cSecureWatch iniciado (modo API REST).', 'color:#00c8ff;font-family:monospace;font-weight:bold;');
}

document.addEventListener('DOMContentLoaded', init);
