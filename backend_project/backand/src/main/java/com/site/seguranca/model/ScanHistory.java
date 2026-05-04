package com.site.seguranca.model;

import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

/**
 * Entidade que persiste cada análise de segurança realizada.
 * O resultado completo é armazenado como JSON no campo scanDataJson.
 */
@Entity
@Table(name = "scan_history", indexes = {
        @Index(name = "idx_domain", columnList = "domain"),
        @Index(name = "idx_scanned_at", columnList = "scannedAt")
})
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class ScanHistory {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /** Domínio analisado (ex: example.com) */
    @Column(nullable = false, length = 255)
    private String domain;

    /** Score de segurança calculado (0-100) */
    @Column(nullable = false)
    private Integer score;

    /** Data/hora da análise */
    @Column(nullable = false)
    private LocalDateTime scannedAt;

    /** Resultado completo serializado como JSON */
    @Lob
    @Column(nullable = false, columnDefinition = "LONGTEXT")
    private String scanDataJson;
}
