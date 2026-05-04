package com.site.seguranca.dto;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * Corpo da requisição POST /api/scan
 */
@Data
@NoArgsConstructor
@JsonIgnoreProperties(ignoreUnknown = true)
public class ScanRequestDTO {

    @NotBlank(message = "O domínio não pode estar em branco.")
    @Pattern(
        regexp = "^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\\-]{0,61}[a-zA-Z0-9])?\\.)+[a-zA-Z]{2,}$",
        message = "Domínio inválido. Exemplo: meusite.com.br"
    )
    private String domain;
}
