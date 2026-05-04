package com.site.seguranca.dto;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * Item resumido de histórico retornado pela listagem.
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@JsonIgnoreProperties(ignoreUnknown = true)
public class HistoryItemDTO {
    private Long id;
    private String domain;
    private String date;
    private int score;
    private ScanResponseDTO data;
}
