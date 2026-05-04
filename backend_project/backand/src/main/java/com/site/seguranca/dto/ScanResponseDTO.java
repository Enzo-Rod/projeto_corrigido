package com.site.seguranca.dto;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

/**
 * Resposta completa da análise de segurança.
 * Compatível com o formato esperado pelo frontend (app.js / ui.js).
 *
 * IMPORTANTE: todas as classes internas precisam de @NoArgsConstructor
 * para o Jackson conseguir desserializar o JSON salvo no banco.
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@JsonIgnoreProperties(ignoreUnknown = true)
public class ScanResponseDTO {

    private Long id;
    private String domain;
    private String scanDate;
    private int score;

    private HttpsStatus https;
    private HeadersInfo headers;
    private CmsInfo cms;
    private String server;
    private List<Integer> openPorts;
    private List<VulnerabilityDTO> vulnerabilities;

    // ── Tipos aninhados ──────────────────────────────────────

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class HttpsStatus {
        private boolean ok;
        private String label;
        private String detail;
        private String tlsVersion;
    }

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class HeadersInfo {
        private List<String> present;
        private List<String> missing;
    }

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class CmsInfo {
        private String name;
        private boolean outdated;
    }

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class VulnerabilityDTO {
        private String id;
        private String severity;   // critical | high | medium | low | info
        private String title;
        private String description;
        private FixInfo fix;
    }

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class FixInfo {
        private String explanation;
        private List<String> steps;
    }
}
