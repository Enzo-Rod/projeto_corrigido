/**
 * app.js
 * Responsabilidade: lógica principal da aplicação, orquestração
 * de módulos, eventos e persistência de dados no localStorage.
 *
 * Depende de: FakeScanner (fakeScanner.js), UI (ui.js)
 */

'use strict';

/* ── CONFIGURAÇÕES ───────────────────────────────────────── */

const APP_CONFIG = {
  storageKey: 'securewatch_history',
  maxHistory:  20,
};

/* ── ESTADO DA APLICAÇÃO ─────────────────────────────────── */

const AppState = {
  currentScan:    null,   // Resultado do scan atual
  historyEntries: [],     // Lista de análises salvas
  activeFilter:   'all',  // Filtro de vulnerabilidades ativo
  isScanning:     false,  // Lock anti-duplo-clique
};

/* ── PERSISTÊNCIA: localStorage ──────────────────────────── */

const Storage = {
  load() {
    try {
      const raw = localStorage.getItem(APP_CONFIG.storageKey);
      return raw ? JSON.parse(raw) : [];
    } catch {
      return [];
    }
  },

  save(entries) {
    try {
      localStorage.setItem(APP_CONFIG.storageKey, JSON.stringify(entries));
    } catch (e) {
      console.warn('SecureWatch: não foi possível salvar no localStorage.', e);
    }
  },

  /**
   * Adiciona uma nova entrada ao histórico.
   * Mantém o limite máximo definido em APP_CONFIG.
   */
  addEntry(scanData) {
    const entry = {
      id:     Date.now().toString(),
      domain: scanData.domain,
      date:   scanData.scanDate,
      score:  scanData.score,
      data:   scanData,
    };

    AppState.historyEntries.unshift(entry);

    // Limitar tamanho do histórico
    if (AppState.historyEntries.length > APP_CONFIG.maxHistory) {
      AppState.historyEntries = AppState.historyEntries.slice(0, APP_CONFIG.maxHistory);
    }

    this.save(AppState.historyEntries);
    return entry;
  },

  removeEntry(id) {
    AppState.historyEntries = AppState.historyEntries.filter(e => e.id !== id);
    this.save(AppState.historyEntries);
  },
};

/* ── VALIDAÇÃO DE DOMÍNIO ────────────────────────────────── */

/**
 * Valida e normaliza um input de domínio.
 * Aceita: "example.com", "www.example.com", "https://example.com/path"
 * @param {string} input
 * @returns {{ valid: boolean, domain: string, error?: string }}
 */
function validateDomain(input) {
  const cleaned = input.trim()
    .replace(/^https?:\/\//i, '')  // Remove protocolo
    .replace(/\/.*$/, '')           // Remove path
    .toLowerCase();

  if (!cleaned) {
    return { valid: false, domain: '', error: 'Digite um domínio para analisar.' };
  }

  // Regex de validação de domínio
  const domainRegex = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i;

  if (!domainRegex.test(cleaned)) {
    return { valid: false, domain: cleaned, error: 'Domínio inválido. Exemplo: meusite.com.br' };
  }

  return { valid: true, domain: cleaned };
}

/* ── LÓGICA DE SCAN ──────────────────────────────────────── */

/**
 * Inicia um scan completo para o domínio fornecido.
 * Orquestra loading, scanner e renderização dos resultados.
 */
async function startScan(inputValue) {
  if (AppState.isScanning) return;

  // Validar input
  const { valid, domain, error } = validateDomain(inputValue);
  const errorEl = document.getElementById('scan-error');

  if (!valid) {
    errorEl.textContent = error;
    errorEl.classList.add('visible');
    document.getElementById('scan-input').focus();
    return;
  }

  errorEl.classList.remove('visible');

  // Travar scan duplo
  AppState.isScanning = true;
  const scanBtn = document.getElementById('scan-btn');
  scanBtn.disabled = true;

  // Mostrar loading
  UI.showLoading(domain);

  try {
    // Executar scan com callbacks de progresso
    const scanData = await FakeScanner.runScan(domain, (stepIndex) => {
      UI.updateLoadingStep(stepIndex);
    });

    // Aguardar um pouco após a última etapa
    await new Promise(r => setTimeout(r, 400));

    // Armazenar no estado
    AppState.currentScan = scanData;

    // Salvar no histórico
    Storage.addEntry(scanData);

    // Ocultar loading
    UI.hideLoading();

    // Renderizar resultados
    renderResults(scanData);

    // Atualizar histórico na UI
    renderHistory();

    // Feedback visual
    UI.toast(`Análise de ${domain} concluída com sucesso!`);

  } catch (err) {
    console.error('Erro no scan:', err);
    UI.hideLoading();
    UI.toast('Erro ao processar a análise. Tente novamente.');
  } finally {
    AppState.isScanning = false;
    scanBtn.disabled = false;
  }
}

/* ── RENDERIZAÇÃO DOS RESULTADOS ─────────────────────────── */

/**
 * Renderiza todos os componentes de resultado para o scanData fornecido.
 */
function renderResults(data) {
  // Header com domain, data e servidor
  UI.renderResultsHeader(data.domain, data.scanDate, data.server);

  // Score gauge + progress bar
  UI.renderScore(data.score);

  // Stat cards (HTTPS, Headers, CMS, Ports)
  UI.renderStatCards(data);

  // Lista de vulnerabilidades
  AppState.activeFilter = 'all';
  setActiveFilter('all');
  UI.renderVulns(data.vulnerabilities, 'all');
  UI.updateFilterTabs(data.vulnerabilities);

  // Mostrar seção
  UI.showResults();
}

/* ── FILTROS DE VULNERABILIDADE ─────────────────────────── */

function setActiveFilter(filter) {
  AppState.activeFilter = filter;

  // Atualizar visual dos tabs
  document.querySelectorAll('.filter-tab').forEach(tab => {
    tab.classList.toggle('active', tab.dataset.filter === filter);
  });

  // Re-renderizar lista
  if (AppState.currentScan) {
    UI.renderVulns(AppState.currentScan.vulnerabilities, filter);
  }
}

/* ── HISTÓRICO ───────────────────────────────────────────── */

function renderHistory() {
  UI.renderHistory(
    AppState.historyEntries,
    // onSelect: recarregar análise do histórico
    (entry) => {
      AppState.currentScan = entry.data;
      renderResults(entry.data);
      UI.toast(`Análise de ${entry.domain} carregada.`);
      window.scrollTo({ top: 0, behavior: 'smooth' });
    },
    // onDelete: remover entrada
    (id) => {
      Storage.removeEntry(id);
      renderHistory();
      UI.toast('Entrada removida do histórico.');
    }
  );
}

/* ── MODAL DE VULNERABILIDADE ────────────────────────────── */

function openVulnModal(vulnId) {
  if (!AppState.currentScan) return;
  const vuln = AppState.currentScan.vulnerabilities.find(v => v.id === vulnId);
  if (vuln) UI.openModal(vuln);
}

/* ── EVENT LISTENERS ─────────────────────────────────────── */

function bindEvents() {
  // Formulário de scan
  const scanForm = document.getElementById('scan-form');
  const scanInput = document.getElementById('scan-input');

  scanForm.addEventListener('submit', (e) => {
    e.preventDefault();
    startScan(scanInput.value);
  });

  // Botão "Novo scan" nos resultados
  document.getElementById('new-scan-btn').addEventListener('click', () => {
    UI.hideResults();
    scanInput.focus();
    window.scrollTo({ top: 0, behavior: 'smooth' });
    // Limpar input
    scanInput.value = '';
  });

  // Delegação de eventos: botões "Como corrigir"
  document.getElementById('vuln-list').addEventListener('click', (e) => {
    const btn = e.target.closest('.fix-btn');
    if (btn) {
      const vulnId = btn.dataset.vulnId;
      openVulnModal(vulnId);
    }
  });

  // Filtros de vulnerabilidade
  document.querySelectorAll('.filter-tab').forEach(tab => {
    tab.addEventListener('click', () => {
      setActiveFilter(tab.dataset.filter);
    });
  });

  // Modal: fechar
  document.getElementById('modal-close').addEventListener('click', () => UI.closeModal());
  document.getElementById('modal-overlay').addEventListener('click', (e) => {
    if (e.target === e.currentTarget) UI.closeModal();
  });

  // Fechar modal com ESC
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') UI.closeModal();
  });

  // Input: remover erro ao digitar
  scanInput.addEventListener('input', () => {
    document.getElementById('scan-error').classList.remove('visible');
  });
}

/* ── INICIALIZAÇÃO ───────────────────────────────────────── */

function init() {
  // Carregar histórico do localStorage
  AppState.historyEntries = Storage.load();

  // Renderizar histórico inicial
  renderHistory();

  // Vincular eventos
  bindEvents();

  // Focar no input ao carregar
  document.getElementById('scan-input').focus();

  console.log('%cSecureWatch iniciado.', 'color:#00c8ff;font-family:monospace;font-weight:bold;');
}

// Aguardar DOM pronto
document.addEventListener('DOMContentLoaded', init);