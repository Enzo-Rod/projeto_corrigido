package com.site.seguranca.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.site.seguranca.dto.HistoryItemDTO;
import com.site.seguranca.dto.ScanResponseDTO;
import com.site.seguranca.model.ScanHistory;
import com.site.seguranca.repository.ScanHistoryRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.NoSuchElementException;

/**
 * Orquestra a análise de segurança completa e persiste os resultados.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class ScanService {

    private final SecurityAnalyzer analyzer;
    private final ScanHistoryRepository repository;
    private final ObjectMapper objectMapper;

    private static final int MAX_HISTORY_PER_DOMAIN = 50;
    private static final DateTimeFormatter DISPLAY_FMT =
            DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm:ss");

    // ── Scan ─────────────────────────────────────────────────

    @Transactional
    public ScanResponseDTO runScan(String domain) {
        log.info("Iniciando análise para: {}", domain);

        // 1. HTTPS / TLS
        ScanResponseDTO.HttpsStatus httpsStatus = analyzer.analyzeHttps(domain);

        // 2. Security Headers
        SecurityAnalyzer.AnalyzedHeaders analyzedHeaders = analyzer.analyzeHeaders(domain);

        // 3. Servidor / CMS
        SecurityAnalyzer.ServerCmsInfo serverCms =
                analyzer.detectServerAndCms(analyzedHeaders.rawHeaders());

        // 4. Portas abertas
        List<Integer> openPorts = analyzer.scanOpenPorts(domain);

        // 5. Vulnerabilidades
        List<ScanResponseDTO.VulnerabilityDTO> vulns =
                analyzer.buildVulnerabilities(httpsStatus, analyzedHeaders.missing(), openPorts);

        // 6. Score
        int score = analyzer.calculateScore(httpsStatus, analyzedHeaders.missing(), vulns);

        // 7. Monta DTO
        String scanDate = LocalDateTime.now().format(DISPLAY_FMT);
        ScanResponseDTO response = ScanResponseDTO.builder()
                .domain(domain)
                .scanDate(scanDate)
                .score(score)
                .https(httpsStatus)
                .headers(ScanResponseDTO.HeadersInfo.builder()
                        .present(analyzedHeaders.present())
                        .missing(analyzedHeaders.missing())
                        .build())
                .cms(ScanResponseDTO.CmsInfo.builder()
                        .name(serverCms.cmsName())
                        .outdated(serverCms.outdated())
                        .build())
                .server(serverCms.server())
                .openPorts(openPorts)
                .vulnerabilities(vulns)
                .build();

        // 8. Persiste
        ScanHistory saved = persistScan(domain, score, response);
        response.setId(saved.getId());

        log.info("Análise concluída — {}, score={}, vulns={}", domain, score, vulns.size());
        return response;
    }

    // ── Histórico ────────────────────────────────────────────

    @Transactional(readOnly = true)
    public List<HistoryItemDTO> getHistory() {
        return repository.findAllByOrderByScannedAtDesc().stream()
                .map(this::toHistoryItem)
                .toList();
    }

    @Transactional
    public void deleteHistory(Long id) {
        if (!repository.existsById(id)) {
            throw new NoSuchElementException("Análise não encontrada: " + id);
        }
        repository.deleteById(id);
        log.info("Histórico {} removido.", id);
    }

    // ── Helpers ──────────────────────────────────────────────

    private ScanHistory persistScan(String domain, int score, ScanResponseDTO data) {
        try {
            // Remove entradas antigas se o limite foi atingido
            long count = repository.countByDomain(domain);
            if (count >= MAX_HISTORY_PER_DOMAIN) {
                List<ScanHistory> oldest = repository.findOldestByDomain(domain);
                oldest.stream()
                      .limit(count - MAX_HISTORY_PER_DOMAIN + 1)
                      .forEach(repository::delete);
            }

            String json = objectMapper.writeValueAsString(data);
            ScanHistory entity = ScanHistory.builder()
                    .domain(domain)
                    .score(score)
                    .scannedAt(LocalDateTime.now())
                    .scanDataJson(json)
                    .build();

            return repository.save(entity);

        } catch (Exception e) {
            log.error("Falha ao persistir análise para {}: {}", domain, e.getMessage());
            return new ScanHistory(); // retorna sem ID para não bloquear a resposta
        }
    }

    private HistoryItemDTO toHistoryItem(ScanHistory h) {
        ScanResponseDTO data = null;
        try {
            data = objectMapper.readValue(h.getScanDataJson(), ScanResponseDTO.class);
        } catch (Exception e) {
            log.warn("Falha ao desserializar scan {}: {}", h.getId(), e.getMessage());
        }
        return HistoryItemDTO.builder()
                .id(h.getId())
                .domain(h.getDomain())
                .date(h.getScannedAt().format(DISPLAY_FMT))
                .score(h.getScore())
                .data(data)
                .build();
    }
}
