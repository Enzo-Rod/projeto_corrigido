package com.site.seguranca.service;

import com.site.seguranca.dto.ScanResponseDTO;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.net.*;
import java.util.*;

/**
 * Realiza análises de segurança HTTP reais contra um domínio.
 * Compatível com Java 17.
 */
@Slf4j
@Component
public class SecurityAnalyzer {

    private static final int HTTP_TIMEOUT_MS = 8_000;
    private static final int PORT_TIMEOUT_MS = 1_200;

    private static final List<String> SECURITY_HEADERS = List.of(
            "Content-Security-Policy",
            "X-Frame-Options",
            "Strict-Transport-Security",
            "X-Content-Type-Options",
            "Referrer-Policy",
            "Permissions-Policy",
            "X-XSS-Protection"
    );

    private static final List<Integer> PORTS_TO_CHECK = List.of(
            21, 22, 25, 80, 443, 587, 3306, 5432, 6379, 8080, 8443, 27017
    );

    // ── HTTPS / TLS ──────────────────────────────────────────

    public ScanResponseDTO.HttpsStatus analyzeHttps(String domain) {
        try {
            SSLSocketFactory factory = (SSLSocketFactory) SSLSocketFactory.getDefault();

            try (SSLSocket socket = (SSLSocket) factory.createSocket()) {
                socket.connect(new InetSocketAddress(domain, 443), HTTP_TIMEOUT_MS);
                socket.setSoTimeout(HTTP_TIMEOUT_MS);
                socket.startHandshake();

                String protocol = socket.getSession().getProtocol();
                String cipher   = socket.getSession().getCipherSuite();

                boolean isOld = "TLSv1".equals(protocol) || "TLSv1.1".equals(protocol);
                String tlsLabel = formatTlsVersion(protocol);

                log.debug("HTTPS OK para {} — protocolo={}", domain, protocol);

                return ScanResponseDTO.HttpsStatus.builder()
                        .ok(!isOld)
                        .label(tlsLabel)
                        .detail("Certificado válido · " + cipher)
                        .tlsVersion(protocol)
                        .build();
            }

        } catch (Exception e) {
            log.warn("Falha HTTPS para {}: {}", domain, e.getMessage());
            return ScanResponseDTO.HttpsStatus.builder()
                    .ok(false)
                    .label("Não detectado")
                    .detail("Conexão HTTPS falhou: " + simplifyError(e))
                    .tlsVersion(null)
                    .build();
        }
    }

    // ── Headers HTTP ─────────────────────────────────────────

    public AnalyzedHeaders analyzeHeaders(String domain) {
        Map<String, String> rawHeaders = new LinkedHashMap<>();

        for (int[] cfg : new int[][]{{443, 1}, {80, 0}}) {
            try {
                rawHeaders = fetchHeaders(domain, cfg[0], cfg[1] == 1);
                if (!rawHeaders.isEmpty()) break;
            } catch (Exception e) {
                log.debug("Falha ao buscar headers {}:{} — {}", domain, cfg[0], e.getMessage());
            }
        }

        List<String> present = new ArrayList<>();
        List<String> missing  = new ArrayList<>();

        for (String header : SECURITY_HEADERS) {
            boolean found = rawHeaders.keySet().stream()
                    .anyMatch(k -> k.equalsIgnoreCase(header));
            (found ? present : missing).add(header);
        }

        return new AnalyzedHeaders(present, missing, rawHeaders);
    }

    private Map<String, String> fetchHeaders(String domain, int port, boolean ssl) throws Exception {
        Map<String, String> headers = new LinkedHashMap<>();

        Socket socket;
        if (ssl) {
            SSLSocketFactory factory = (SSLSocketFactory) SSLSocketFactory.getDefault();
            socket = factory.createSocket(domain, port);
        } else {
            socket = new Socket();
            socket.connect(new InetSocketAddress(domain, port), HTTP_TIMEOUT_MS);
        }

        try (socket;
             PrintWriter  out = new PrintWriter(socket.getOutputStream(), true);
             BufferedReader in = new BufferedReader(new InputStreamReader(socket.getInputStream()))) {

            socket.setSoTimeout(HTTP_TIMEOUT_MS);

            out.printf("HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: SecureWatch-Scanner/1.0\r\nConnection: close\r\n\r\n", domain);

            String statusLine = in.readLine();
            log.debug("Status {}:{} → {}", domain, port, statusLine);

            String line;
            while ((line = in.readLine()) != null && !line.isEmpty()) {
                int idx = line.indexOf(':');
                if (idx > 0) {
                    headers.put(line.substring(0, idx).trim(), line.substring(idx + 1).trim());
                }
            }
        }
        return headers;
    }

    // ── Servidor / CMS ───────────────────────────────────────

    public ServerCmsInfo detectServerAndCms(Map<String, String> headers) {
        String serverHeader = getHeader(headers, "Server");
        String poweredBy    = getHeader(headers, "X-Powered-By");
        String generator    = getHeader(headers, "X-Generator");

        String server  = serverHeader.isBlank() ? "Não divulgado" : serverHeader;
        String cmsName = "Não identificado";
        boolean outdated = false;

        if (!generator.isBlank()) {
            cmsName = generator;
        } else if (!poweredBy.isBlank()) {
            cmsName  = poweredBy;
            outdated = poweredBy.matches(".*PHP/(5|7\\.[0-3])\\..*");
        } else if (serverHeader.contains("WordPress")) {
            cmsName = "WordPress";
        } else if (serverHeader.contains("Drupal")) {
            cmsName = "Drupal";
        } else if (serverHeader.contains("Joomla")) {
            cmsName = "Joomla!";
        }

        return new ServerCmsInfo(server, cmsName, outdated);
    }

    // ── Varredura de Portas ──────────────────────────────────

    public List<Integer> scanOpenPorts(String domain) {
        List<Integer> open = new ArrayList<>();

        for (int port : PORTS_TO_CHECK) {
            try (Socket socket = new Socket()) {
                socket.connect(new InetSocketAddress(domain, port), PORT_TIMEOUT_MS);
                open.add(port);
                log.debug("Porta {} aberta em {}", port, domain);
            } catch (Exception ignored) { }
        }

        // Garante que 80 e 443 aparecem na lista (como referência)
        if (!open.contains(80))  open.add(0, 80);
        if (!open.contains(443)) open.add(Math.min(1, open.size()), 443);

        return open;
    }

    // ── Score ────────────────────────────────────────────────

    public int calculateScore(ScanResponseDTO.HttpsStatus https,
                              List<String> missingHeaders,
                              List<ScanResponseDTO.VulnerabilityDTO> vulns) {
        int score = 100;

        if (!https.isOk()) {
            score -= "Não detectado".equals(https.getLabel()) ? 35 : 15;
        }

        Map<String, Integer> headerPenalties = Map.of(
                "Content-Security-Policy",    12,
                "Strict-Transport-Security",   8,
                "X-Frame-Options",             6,
                "X-Content-Type-Options",      4,
                "Referrer-Policy",             3,
                "Permissions-Policy",          3,
                "X-XSS-Protection",            2
        );
        for (String h : missingHeaders) {
            score -= headerPenalties.getOrDefault(h, 3);
        }

        Map<String, Integer> sevPenalty = Map.of(
                "critical", 18, "high", 10, "medium", 5, "low", 2, "info", 1
        );
        for (ScanResponseDTO.VulnerabilityDTO v : vulns) {
            score -= sevPenalty.getOrDefault(v.getSeverity(), 5);
        }

        return Math.max(0, Math.min(100, score));
    }

    // ── Vulnerabilidades ─────────────────────────────────────

    public List<ScanResponseDTO.VulnerabilityDTO> buildVulnerabilities(
            ScanResponseDTO.HttpsStatus https,
            List<String> missingHeaders,
            List<Integer> openPorts) {

        List<ScanResponseDTO.VulnerabilityDTO> vulns = new ArrayList<>();

        if (!https.isOk() && "Não detectado".equals(https.getLabel())) {
            vulns.add(vuln("no-https", "critical",
                    "HTTPS não habilitado",
                    "Toda comunicação trafega sem criptografia — senhas e dados ficam expostos.",
                    "O TLS cria um canal seguro entre o navegador e o servidor. Sem ele qualquer " +
                    "pessoa na mesma rede pode interceptar o tráfego (man-in-the-middle).",
                    List.of(
                        "Instale um certificado SSL gratuito via Let's Encrypt.",
                        "Configure redirecionamento automático HTTP → HTTPS.",
                        "Atualize todas as URLs internas para https://.",
                        "Valide em ssllabs.com/ssltest buscando nota A+."
                    )));
        }

        // Corrigido: verifica null antes de usar tlsVersion no switch
        String tlsRaw = https.getTlsVersion();
        if (tlsRaw != null && ("TLSv1".equals(tlsRaw) || "TLSv1.1".equals(tlsRaw))) {
            vulns.add(vuln("ssl-outdated", "high",
                    "Versão TLS desatualizada (" + formatTlsVersion(tlsRaw) + ")",
                    "O servidor aceita versões antigas do TLS com vulnerabilidades conhecidas.",
                    "TLS 1.0 e 1.1 foram descontinuados em 2021. Ataques como POODLE e BEAST " +
                    "permitem descriptografar conexões aparentemente protegidas.",
                    List.of(
                        "Nginx: ssl_protocols TLSv1.2 TLSv1.3;",
                        "Apache: SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1",
                        "Reinicie o servidor e teste em ssllabs.com.",
                        "Priorize TLS 1.3 para máxima segurança."
                    )));
        }

        if (missingHeaders.contains("Strict-Transport-Security")) {
            vulns.add(vuln("hsts-missing", "critical",
                    "HSTS não configurado",
                    "Sem HSTS, atacantes podem forçar conexões HTTP e interceptar dados.",
                    "O HSTS instrui navegadores a sempre usar HTTPS, prevenindo ataques de downgrade.",
                    List.of(
                        "Nginx: add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;",
                        "Teste em securityheaders.com.",
                        "Após validar, adicione preload e registre em hstspreload.org."
                    )));
        }

        if (missingHeaders.contains("Content-Security-Policy")) {
            vulns.add(vuln("csp-missing", "high",
                    "Content Security Policy ausente",
                    "Sem CSP, scripts injetados por XSS são executados livremente.",
                    "A CSP define fontes confiáveis de conteúdo. Sem ela, scripts maliciosos " +
                    "injetados nas páginas são executados normalmente pelo navegador.",
                    List.of(
                        "Inicie com: Content-Security-Policy: default-src 'self'",
                        "Use Report-Only primeiro para detectar violações sem bloquear.",
                        "Documente todos os CDNs e APIs externas usados.",
                        "Ative o bloqueio após validar que nenhum recurso legítimo é bloqueado."
                    )));
        }

        if (missingHeaders.contains("X-Frame-Options")) {
            vulns.add(vuln("x-frame-options", "medium",
                    "X-Frame-Options não definido",
                    "O site pode ser incorporado em iframes externos (clickjacking).",
                    "Clickjacking coloca seu site invisível sobre um botão falso, induzindo " +
                    "usuários a executar ações indesejadas como aprovações e transferências.",
                    List.of(
                        "Adicione: X-Frame-Options: SAMEORIGIN",
                        "Ou via CSP: frame-ancestors 'self'",
                        "Teste com clickjacker.io para confirmar o bloqueio."
                    )));
        }

        if (missingHeaders.contains("X-Content-Type-Options")) {
            vulns.add(vuln("x-content-type", "low",
                    "X-Content-Type-Options ausente",
                    "Navegadores podem executar arquivos de forma diferente do tipo declarado.",
                    "Sem nosniff, um arquivo de texto pode ser executado como script (MIME sniffing).",
                    List.of(
                        "Nginx: add_header X-Content-Type-Options \"nosniff\" always;",
                        "Apache: Header always set X-Content-Type-Options \"nosniff\""
                    )));
        }

        if (missingHeaders.contains("Referrer-Policy")) {
            vulns.add(vuln("referrer-policy", "low",
                    "Referrer-Policy não configurada",
                    "URLs completas com parâmetros sensíveis podem vazar para sites externos.",
                    "Tokens de sessão ou dados pessoais na URL podem ser enviados para terceiros " +
                    "quando usuários clicam em links externos.",
                    List.of(
                        "Adicione: Referrer-Policy: strict-origin-when-cross-origin",
                        "Para máxima privacidade use: no-referrer ou same-origin."
                    )));
        }

        List<Integer> sensitivePorts = List.of(21, 22, 3306, 5432, 6379, 8080, 27017);
        List<Integer> exposed = openPorts.stream().filter(sensitivePorts::contains).toList();

        if (!exposed.isEmpty()) {
            vulns.add(vuln("open-ports", "high",
                    "Portas sensíveis expostas: " + exposed,
                    "Serviços internos acessíveis pela internet pública.",
                    "Portas como 3306 (MySQL), 22 (SSH) e 21 (FTP) nunca devem ser acessíveis " +
                    "publicamente — apenas via VPN ou IPs específicos no firewall.",
                    List.of(
                        "Bloqueie via firewall: ufw deny " + exposed.get(0),
                        "Permita SSH apenas de IPs conhecidos: ufw allow from SEU_IP to any port 22",
                        "Use VPN ou jump server para acesso remoto.",
                        "Revise regularmente as portas com nmap de uma máquina externa."
                    )));
        }

        return vulns;
    }

    // ── Helpers ──────────────────────────────────────────────

    private ScanResponseDTO.VulnerabilityDTO vuln(String id, String severity, String title,
                                                   String description, String explanation,
                                                   List<String> steps) {
        return ScanResponseDTO.VulnerabilityDTO.builder()
                .id(id).severity(severity).title(title).description(description)
                .fix(ScanResponseDTO.FixInfo.builder()
                        .explanation(explanation).steps(steps).build())
                .build();
    }

    /**
     * Corrigido: trata null explicitamente antes do switch para evitar NullPointerException.
     */
    private String formatTlsVersion(String protocol) {
        if (protocol == null) return "Desconhecido";
        return switch (protocol) {
            case "TLSv1.3" -> "TLS 1.3";
            case "TLSv1.2" -> "TLS 1.2";
            case "TLSv1.1" -> "TLS 1.1 (desatualizado)";
            case "TLSv1"   -> "TLS 1.0 (desatualizado)";
            default        -> protocol;
        };
    }

    private String getHeader(Map<String, String> headers, String name) {
        return headers.entrySet().stream()
                .filter(e -> e.getKey().equalsIgnoreCase(name))
                .map(Map.Entry::getValue)
                .findFirst()
                .orElse("");
    }

    private String simplifyError(Exception e) {
        String msg = e.getMessage() == null ? "" : e.getMessage().toLowerCase();
        if (msg.contains("timeout") || msg.contains("timed out")) return "Timeout";
        if (msg.contains("refused"))    return "Conexão recusada";
        if (msg.contains("unknown host") || msg.contains("hostname")) return "Hostname não resolvido";
        if (msg.contains("certificate")) return "Certificado inválido";
        return "Falha de rede";
    }

    // ── Records ──────────────────────────────────────────────

    public record AnalyzedHeaders(
            List<String> present,
            List<String> missing,
            Map<String, String> rawHeaders) {}

    public record ServerCmsInfo(String server, String cmsName, boolean outdated) {}
}
