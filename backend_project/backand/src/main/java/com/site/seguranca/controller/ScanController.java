package com.site.seguranca.controller;

import com.site.seguranca.dto.HistoryItemDTO;
import com.site.seguranca.dto.ScanRequestDTO;
import com.site.seguranca.dto.ScanResponseDTO;
import com.site.seguranca.service.ScanService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;

/**
 * Controlador REST da API SecureWatch.
 *
 * Endpoints:
 *   POST   /api/scan            → Iniciar análise de segurança
 *   GET    /api/history         → Listar histórico de análises
 *   DELETE /api/history/{id}    → Remover entrada do histórico
 *   GET    /api/health          → Health check
 */
@Slf4j
@RestController
@RequestMapping("/api")
@RequiredArgsConstructor
public class ScanController {

    private final ScanService scanService;

    // ── POST /api/scan ────────────────────────────────────────

    /**
     * Executa uma análise de segurança completa para o domínio informado.
     *
     * Corpo: { "domain": "exemplo.com.br" }
     * Resposta: JSON completo com score, vulnerabilidades, headers, etc.
     */
    @PostMapping("/scan")
    public ResponseEntity<?> scan(@Valid @RequestBody ScanRequestDTO request) {
        log.info("Requisição de scan recebida para: {}", request.getDomain());

        // Normaliza o domínio (remove protocolo, path)
        String domain = normalizeDomain(request.getDomain());

        try {
            ScanResponseDTO result = scanService.runScan(domain);
            return ResponseEntity.ok(result);
        } catch (Exception e) {
            log.error("Erro ao processar scan para {}: {}", domain, e.getMessage(), e);
            return ResponseEntity.internalServerError()
                    .body(Map.of("error", "Falha ao analisar o domínio: " + e.getMessage()));
        }
    }

    // ── GET /api/history ──────────────────────────────────────

    /**
     * Retorna todo o histórico de análises salvas no banco.
     */
    @GetMapping("/history")
    public ResponseEntity<List<HistoryItemDTO>> getHistory() {
        return ResponseEntity.ok(scanService.getHistory());
    }

    // ── DELETE /api/history/{id} ──────────────────────────────

    /**
     * Remove uma entrada do histórico pelo ID.
     */
    @DeleteMapping("/history/{id}")
    public ResponseEntity<?> deleteHistory(@PathVariable Long id) {
        try {
            scanService.deleteHistory(id);
            return ResponseEntity.ok(Map.of("message", "Entrada removida com sucesso."));
        } catch (NoSuchElementException e) {
            return ResponseEntity.notFound().build();
        } catch (Exception e) {
            log.error("Erro ao remover histórico {}: {}", id, e.getMessage());
            return ResponseEntity.internalServerError()
                    .body(Map.of("error", "Falha ao remover entrada."));
        }
    }

    // ── GET /api/health ───────────────────────────────────────

    /**
     * Endpoint de saúde — confirma que a API está online.
     */
    @GetMapping("/health")
    public ResponseEntity<Map<String, String>> health() {
        return ResponseEntity.ok(Map.of(
                "status", "UP",
                "service", "SecureWatch API",
                "version", "1.0.0"
        ));
    }

    // ── Helper ────────────────────────────────────────────────

    private String normalizeDomain(String input) {
        return input.trim()
                .replaceAll("(?i)^https?://", "")
                .replaceAll("/.*$", "")
                .toLowerCase();
    }
}
