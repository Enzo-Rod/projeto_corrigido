/**
 * fakeScanner.js
 * Simula uma análise de segurança completa com dados realistas.
 * Responsabilidade: gerar dados de scan de forma convincente e aleatória.
 */

'use strict';

/* ── DADOS DE REFERÊNCIA ──────────────────────────────────── */

const CMS_LIST = [
  { name: 'WordPress 6.3.1', icon: '📦' },
  { name: 'WordPress 5.9.8', icon: '📦', outdated: true },
  { name: 'Joomla! 4.3.0',   icon: '📦' },
  { name: 'Drupal 10.1.2',   icon: '📦' },
  { name: 'Magento 2.4.6',   icon: '🛒' },
  { name: 'WHMCS 8.7',       icon: '🔧' },
  { name: 'Não identificado', icon: '❓' },
  { name: 'Custom/Framework', icon: '💻' },
];

const SERVER_LIST = [
  'Nginx 1.24.0',
  'Apache 2.4.57',
  'Apache 2.4.41 (desatualizado)',
  'Cloudflare',
  'LiteSpeed',
  'IIS 10.0',
  'Node.js (Express)',
  'Não divulgado',
];

const OPEN_PORTS_OPTIONS = [
  [80, 443],
  [80, 443, 8080],
  [80, 443, 22],
  [80, 443, 22, 3306],
  [80, 443, 21, 22, 3306],
  [80, 443, 8443],
  [80, 443, 587, 25],
  [80, 443, 22, 8080, 3000],
];

const SECURITY_HEADERS = [
  'Content-Security-Policy',
  'X-Frame-Options',
  'Strict-Transport-Security',
  'X-Content-Type-Options',
  'Referrer-Policy',
  'Permissions-Policy',
  'X-XSS-Protection',
];

/* ── BANCO DE VULNERABILIDADES ───────────────────────────── */

const VULNERABILITY_POOL = [
  {
    id: 'hsts-missing',
    severity: 'critical',
    title: 'HSTS não configurado',
    description: 'Seu site não instrui os navegadores a sempre usar HTTPS. Isso permite que um invasor intercepte a conexão e redirecione usuários para uma versão HTTP não criptografada — como um espião que lê suas cartas antes de entregá-las.',
    fix: {
      explanation: 'O HTTP Strict Transport Security (HSTS) é um cabeçalho de segurança que força todos os navegadores a se comunicarem com seu site apenas via HTTPS, mesmo que o usuário tente acessar por HTTP. Sem ele, ataques de "downgrade" são possíveis.',
      steps: [
        'Acesse as configurações do seu servidor web (Nginx ou Apache).',
        'Adicione o cabeçalho <code>Strict-Transport-Security: max-age=31536000; includeSubDomains</code> nas configurações HTTPS.',
        'Reinicie o servidor e valide com a ferramenta securityheaders.com.',
        'Após confirmar que tudo funciona, adicione <code>preload</code> ao cabeçalho e submeta seu domínio em hstspreload.org.',
      ],
    },
  },
  {
    id: 'csp-missing',
    severity: 'high',
    title: 'Content Security Policy ausente',
    description: 'Seu site não possui regras que controlam de onde scripts e recursos podem ser carregados. Isso facilita ataques de Cross-Site Scripting (XSS), onde um invasor injeta código malicioso nas suas páginas para roubar dados de usuários.',
    fix: {
      explanation: 'A Content Security Policy (CSP) é como uma lista de "visitantes permitidos" para o seu site. Ela diz ao navegador: "só execute scripts desses servidores confiáveis". Sem isso, qualquer script injetado será executado normalmente.',
      steps: [
        'Mapeie todos os domínios de onde seu site carrega recursos (scripts, imagens, fontes).',
        'Crie um cabeçalho CSP inicial: <code>Content-Security-Policy: default-src \'self\'</code>.',
        'Use o modo "report-only" primeiro: <code>Content-Security-Policy-Report-Only</code> para detectar violações sem bloquear.',
        'Ajuste a política com base nos relatórios e ative em modo de bloqueio após validar.',
      ],
    },
  },
  {
    id: 'x-frame-options',
    severity: 'medium',
    title: 'X-Frame-Options não definido',
    description: 'Seu site pode ser incorporado em iframes de outros domínios, o que permite ataques de "clickjacking" — onde um site malicioso coloca seu site invisível sobre um botão falso para enganar usuários a clicarem sem perceber.',
    fix: {
      explanation: 'O X-Frame-Options impede que seu site seja exibido dentro de um <iframe> em outros domínios. É como colocar uma marca d\'água que não pode ser copiada — qualquer tentativa de incorporar seu site será bloqueada pelo navegador.',
      steps: [
        'Adicione o cabeçalho <code>X-Frame-Options: SAMEORIGIN</code> nas respostas HTTP do seu servidor.',
        'Alternativamente, use a diretiva CSP mais moderna: <code>Content-Security-Policy: frame-ancestors \'self\'</code>.',
        'Teste com o Burp Suite ou DevTools do navegador verificando os cabeçalhos da resposta.',
        'Valide em clickjacker.io para confirmar que o bloqueio está ativo.',
      ],
    },
  },
  {
    id: 'no-https',
    severity: 'critical',
    title: 'HTTPS não habilitado ou mal configurado',
    description: 'Toda a comunicação entre seus usuários e o servidor trafega sem criptografia — como enviar uma carta sem envelope. Senhas, dados pessoais e informações de pagamento ficam expostos para qualquer um na mesma rede.',
    fix: {
      explanation: 'HTTPS usa o protocolo TLS para criar um "túnel criptografado" entre o navegador e o servidor. Sem ele, qualquer pessoa na mesma rede Wi-Fi pode interceptar e ler tudo — isso se chama "man-in-the-middle attack".',
      steps: [
        'Acesse o painel da sua hospedagem e instale um certificado SSL gratuito via Let\'s Encrypt.',
        'Configure redirecionamento automático de HTTP para HTTPS no servidor.',
        'Atualize todas as URLs internas para usar <code>https://</code> (imagens, scripts, links).',
        'Valide o certificado em ssllabs.com/ssltest e verifique se a nota é A ou A+.',
      ],
    },
  },
  {
    id: 'ssl-outdated',
    severity: 'high',
    title: 'Versão antiga de TLS em uso (TLS 1.0/1.1)',
    description: 'Seu servidor ainda aceita conexões com versões antigas e inseguras do protocolo de criptografia (TLS 1.0 ou 1.1). Essas versões possuem falhas conhecidas que permitem descriptografar o tráfego mesmo que ele pareça protegido.',
    fix: {
      explanation: 'TLS é o protocolo que protege sua conexão HTTPS. As versões 1.0 e 1.1 foram depreciadas em 2021 pelo IETF por terem vulnerabilidades sérias como POODLE e BEAST. Apenas TLS 1.2 e 1.3 são considerados seguros hoje.',
      steps: [
        'No Nginx, edite <code>ssl_protocols TLSv1.2 TLSv1.3;</code> no bloco de servidor.',
        'No Apache, configure <code>SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1</code>.',
        'Reinicie o serviço web e teste em ssllabs.com.',
        'Priorize TLS 1.3 com <code>ssl_prefer_server_ciphers on;</code> e ciphers modernos.',
      ],
    },
  },
  {
    id: 'open-ports',
    severity: 'high',
    title: 'Portas sensíveis expostas publicamente',
    description: 'Portas de serviços internos (banco de dados, SSH, FTP) estão acessíveis pela internet. Isso é como deixar a porta dos fundos do seu escritório destrancada — qualquer atacante pode tentar forçar a entrada nesses serviços.',
    fix: {
      explanation: 'Portas como 3306 (MySQL), 5432 (PostgreSQL), 21 (FTP) e 6379 (Redis) nunca devem ser acessíveis publicamente. O acesso deve ser restrito a IPs específicos ou feito via VPN/túnel SSH.',
      steps: [
        'Configure o firewall (iptables, ufw ou painel de controle da hospedagem) para bloquear acesso externo às portas de banco de dados.',
        'Permita acesso SSH apenas a IPs conhecidos: <code>ufw allow from 200.x.x.x to any port 22</code>.',
        'Use um jump server ou VPN para acesso administrativo remoto.',
        'Revise regularmente as portas abertas com <code>nmap -sT seu-ip</code> de uma máquina externa.',
      ],
    },
  },
  {
    id: 'cms-outdated',
    severity: 'high',
    title: 'CMS desatualizado com vulnerabilidades conhecidas',
    description: 'Seu gerenciador de conteúdo (CMS) está em uma versão antiga que possui falhas de segurança já documentadas publicamente. Hackers escaneiam a internet em busca exatamente dessas versões para explorar de forma automatizada.',
    fix: {
      explanation: 'CMS desatualizados são a porta de entrada mais comum para invasões de sites. As atualizações de segurança corrigem vulnerabilidades que, quando descobertas, são publicadas em bancos de dados como o CVE — uma receita pública para atacantes.',
      steps: [
        'Faça um backup completo do site antes de qualquer atualização.',
        'Acesse o painel administrativo e aplique todas as atualizações disponíveis (core, temas e plugins).',
        'Configure atualizações automáticas de segurança quando disponíveis.',
        'Instale um plugin de segurança como Wordfence (WordPress) ou similar para monitoramento contínuo.',
      ],
    },
  },
  {
    id: 'cors-misconfigured',
    severity: 'medium',
    title: 'CORS configurado de forma permissiva',
    description: 'Seu servidor aceita requisições de qualquer origem com o cabeçalho <code>Access-Control-Allow-Origin: *</code>. Isso permite que sites maliciosos façam requisições autenticadas em nome dos seus usuários sem que eles percebam.',
    fix: {
      explanation: 'CORS (Cross-Origin Resource Sharing) define quais sites externos podem fazer requisições para o seu servidor. Usar asterisco (*) é como dizer "qualquer pessoa do mundo pode pedir qualquer coisa para o meu servidor como se fosse você".',
      steps: [
        'Substitua <code>Access-Control-Allow-Origin: *</code> por domínios específicos confiáveis.',
        'Exemplo Nginx: <code>add_header Access-Control-Allow-Origin "https://seudominio.com";</code>',
        'Para APIs que precisam de múltiplas origens, valide a origem no backend e reflita dinamicamente apenas se estiver na allowlist.',
        'Nunca use <code>Access-Control-Allow-Credentials: true</code> combinado com <code>*</code>.',
      ],
    },
  },
  {
    id: 'x-content-type',
    severity: 'low',
    title: 'X-Content-Type-Options ausente',
    description: 'Sem esse cabeçalho, navegadores antigos podem "adivinhar" o tipo de um arquivo e executá-lo de forma diferente do esperado — uma técnica chamada MIME-sniffing que pode transformar um arquivo de texto inocente em código executável.',
    fix: {
      explanation: 'O cabeçalho X-Content-Type-Options com valor "nosniff" instrui o navegador a confiar no Content-Type declarado pelo servidor e nunca tentar adivinhar o tipo real do conteúdo. É uma proteção simples mas eficaz.',
      steps: [
        'Adicione <code>X-Content-Type-Options: nosniff</code> nas configurações do seu servidor web.',
        'No Nginx: <code>add_header X-Content-Type-Options "nosniff" always;</code>',
        'No Apache: <code>Header always set X-Content-Type-Options "nosniff"</code>',
        'Confirme que todos os recursos estão sendo servidos com o Content-Type correto.',
      ],
    },
  },
  {
    id: 'referrer-policy',
    severity: 'low',
    title: 'Referrer-Policy não configurada',
    description: 'Quando usuários clicam em links do seu site para outros domínios, o endereço completo da página atual (incluindo parâmetros de URL) é enviado para o site de destino. Isso pode vazar informações confidenciais de usuários logados.',
    fix: {
      explanation: 'A Referrer-Policy controla quanta informação sobre a URL da página atual é compartilhada quando um usuário navega para outro site. Sem ela, URLs com tokens de sessão, IDs de pedidos ou dados pessoais podem vazar para terceiros.',
      steps: [
        'Adicione <code>Referrer-Policy: strict-origin-when-cross-origin</code> ao seu servidor.',
        'Esta configuração envia o domínio de origem para sites HTTPS, mas nada para HTTP.',
        'Para máxima privacidade, use <code>no-referrer</code> ou <code>same-origin</code>.',
        'Valide o comportamento com as DevTools do navegador na aba Network.',
      ],
    },
  },
  {
    id: 'directory-listing',
    severity: 'medium',
    title: 'Listagem de diretórios habilitada',
    description: 'Algumas pastas do seu servidor estão expondo todos os arquivos contidos nelas, como um arquivo de pasta aberto ao público. Invasores podem mapear toda a estrutura do seu site e encontrar arquivos de configuração ou backups sensíveis.',
    fix: {
      explanation: 'Quando não existe um arquivo index.html ou index.php em uma pasta, alguns servidores exibem automaticamente uma lista de todos os arquivos. Isso é um convite para que invasores encontrem arquivos esquecidos como .env, backups, ou scripts administrativos.',
      steps: [
        'No Nginx, adicione <code>autoindex off;</code> dentro do bloco location.',
        'No Apache, adicione <code>Options -Indexes</code> no arquivo .htaccess ou na configuração do servidor.',
        'Verifique se há arquivos sensíveis (.env, config.php, backup.zip) acessíveis pela web.',
        'Mova arquivos de configuração e backups para fora do document root do servidor.',
      ],
    },
  },
  {
    id: 'clickjacking',
    severity: 'info',
    title: 'Proteção contra Clickjacking não verificada',
    description: 'Não foi possível confirmar que seu site está protegido contra ataques de sobreposição de interface. Esses ataques enganam usuários para clicarem em botões invisíveis, podendo acionar ações indesejadas como transferências ou alterações de conta.',
    fix: {
      explanation: 'Clickjacking funciona colocando seu site dentro de um iframe invisível sobre uma página maliciosa. O usuário acredita estar interagindo com um site legítimo, mas está na verdade clicando em botões do seu site sem saber.',
      steps: [
        'Implemente <code>X-Frame-Options: DENY</code> ou <code>SAMEORIGIN</code> no servidor.',
        'Adicione frame-ancestors à sua Content Security Policy: <code>frame-ancestors \'self\'</code>.',
        'Teste visitando clickjacker.io e inserindo seu domínio.',
        'Para formulários críticos, implemente tokens CSRF como camada adicional de proteção.',
      ],
    },
  },
];

/* ── FUNÇÕES UTILITÁRIAS ──────────────────────────────────── */

/**
 * Retorna um item aleatório de um array.
 * @param {Array} arr
 * @returns {*}
 */
function pick(arr) {
  return arr[Math.floor(Math.random() * arr.length)];
}

/**
 * Embaralha um array (Fisher-Yates).
 * @param {Array} arr
 * @returns {Array}
 */
function shuffle(arr) {
  const a = [...arr];
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}

/**
 * Retorna um número inteiro aleatório no intervalo [min, max].
 */
function randInt(min, max) {
  return Math.floor(Math.random() * (max - min + 1)) + min;
}

/**
 * Decide se algo acontece com a probabilidade dada (0–1).
 */
function chance(prob) {
  return Math.random() < prob;
}

/* ── LÓGICA DO SCANNER ────────────────────────────────────── */

/**
 * Gera o status HTTPS com base no domínio e aleatoriedade.
 */
function generateHttpsStatus(domain) {
  const hasHttps = chance(0.75);
  if (!hasHttps) {
    return { ok: false, label: 'Não detectado', detail: 'Conexão HTTP apenas' };
  }

  const tlsVersion = chance(0.6) ? 'TLS 1.3' : chance(0.7) ? 'TLS 1.2' : 'TLS 1.1 (desatualizado)';
  const isOutdated = tlsVersion.includes('desatualizado');
  const cert = {
    valid: !isOutdated,
    expires: isOutdated ? 'Em 12 dias' : `Em ${randInt(60, 365)} dias`,
    issuer: pick(['Let\'s Encrypt', 'DigiCert', 'Comodo SSL', 'Sectigo', 'Cloudflare']),
  };

  return {
    ok: !isOutdated,
    label: hasHttps ? tlsVersion : 'Não configurado',
    detail: `Cert: ${cert.issuer} · Expira ${cert.expires}`,
    cert,
    tlsVersion,
  };
}

/**
 * Gera quais security headers estão presentes/ausentes.
 */
function generateHeaders() {
  const present = [];
  const missing = [];

  // Cada header tem uma chance diferente de estar presente
  const probabilities = {
    'Content-Security-Policy':  0.35,
    'X-Frame-Options':          0.55,
    'Strict-Transport-Security':0.50,
    'X-Content-Type-Options':   0.60,
    'Referrer-Policy':          0.45,
    'Permissions-Policy':       0.25,
    'X-XSS-Protection':         0.65,
  };

  for (const [header, prob] of Object.entries(probabilities)) {
    if (chance(prob)) {
      present.push(header);
    } else {
      missing.push(header);
    }
  }

  return { present, missing };
}

/**
 * Seleciona vulnerabilidades de forma realista baseada no perfil do site.
 */
function selectVulnerabilities(httpsStatus, headers) {
  const selected = [];
  const pool = shuffle(VULNERABILITY_POOL);

  for (const vuln of pool) {
    // Lógica condicional: algumas vulns dependem do estado
    if (vuln.id === 'no-https' && httpsStatus.ok) continue;
    if (vuln.id === 'ssl-outdated' && (!httpsStatus.ok || httpsStatus.tlsVersion === 'TLS 1.3' || httpsStatus.tlsVersion === 'TLS 1.2')) continue;
    if (vuln.id === 'hsts-missing' && headers.present.includes('Strict-Transport-Security')) continue;
    if (vuln.id === 'csp-missing' && headers.present.includes('Content-Security-Policy')) continue;
    if (vuln.id === 'x-frame-options' && headers.present.includes('X-Frame-Options')) continue;
    if (vuln.id === 'x-content-type' && headers.present.includes('X-Content-Type-Options')) continue;
    if (vuln.id === 'referrer-policy' && headers.present.includes('Referrer-Policy')) continue;

    selected.push(vuln);

    // Limitar entre 3 e 7 vulnerabilidades
    if (selected.length >= randInt(3, 7)) break;
  }

  return selected;
}

/**
 * Calcula o score de segurança (0–100) com base nos dados encontrados.
 */
function calculateScore(httpsStatus, headers, vulns) {
  let score = 100;

  // HTTPS base
  if (!httpsStatus.ok) score -= 35;
  else if (httpsStatus.tlsVersion && httpsStatus.tlsVersion.includes('1.1')) score -= 15;

  // Headers missing
  const headerPenalties = {
    'Content-Security-Policy':  12,
    'Strict-Transport-Security': 8,
    'X-Frame-Options':           6,
    'X-Content-Type-Options':    4,
    'Referrer-Policy':           3,
    'Permissions-Policy':        3,
    'X-XSS-Protection':          2,
  };

  for (const header of headers.missing) {
    score -= (headerPenalties[header] || 3);
  }

  // Penalidade por vulnerabilidades
  const sevPenalty = { critical: 18, high: 10, medium: 5, low: 2, info: 1 };
  for (const vuln of vulns) {
    score -= (sevPenalty[vuln.severity] || 5);
  }

  return Math.max(0, Math.min(100, score));
}

/* ── EXPORTAÇÃO / INTERFACE PÚBLICA ──────────────────────── */

/**
 * Executa um scan completo simulado para o domínio fornecido.
 * Retorna uma Promise que resolve com o relatório completo.
 *
 * @param {string} domain
 * @param {Function} onStepComplete - callback chamado a cada etapa
 * @returns {Promise<Object>}
 */
function runScan(domain, onStepComplete) {
  return new Promise((resolve) => {
    const steps = [
      'Resolvendo DNS...',
      'Verificando certificado SSL/TLS...',
      'Testando cabeçalhos HTTP...',
      'Detectando tecnologias...',
      'Verificando portas abertas...',
      'Analisando vulnerabilidades...',
      'Calculando score...',
    ];

    let stepIndex = 0;

    const interval = setInterval(() => {
      if (stepIndex < steps.length) {
        if (onStepComplete) onStepComplete(stepIndex, steps[stepIndex]);
        stepIndex++;
      } else {
        clearInterval(interval);

        // Gerar todos os dados
        const httpsStatus = generateHttpsStatus(domain);
        const headers     = generateHeaders();
        const cms         = pick(CMS_LIST);
        const server      = pick(SERVER_LIST);
        const openPorts   = pick(OPEN_PORTS_OPTIONS);
        const vulns       = selectVulnerabilities(httpsStatus, headers);
        const score       = calculateScore(httpsStatus, headers, vulns);
        const scanDate    = new Date().toLocaleString('pt-BR');

        resolve({
          domain,
          scanDate,
          score,
          https: httpsStatus,
          headers,
          cms,
          server,
          openPorts,
          vulnerabilities: vulns,
        });
      }
    }, 550);
  });
}

// Exporta para uso em app.js
window.FakeScanner = { runScan };