package com.site.seguranca.repository;

import com.site.seguranca.model.ScanHistory;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface ScanHistoryRepository extends JpaRepository<ScanHistory, Long> {

    /** Retorna as últimas N análises ordenadas da mais recente para a mais antiga. */
    List<ScanHistory> findAllByOrderByScannedAtDesc();

    /** Busca histórico de um domínio específico. */
    List<ScanHistory> findByDomainOrderByScannedAtDesc(String domain);

    /** Conta quantas análises existem para um domínio. */
    long countByDomain(String domain);

    /** Retorna as análises mais antigas de um domínio (para limpeza do histórico). */
    @Query("SELECT s FROM ScanHistory s WHERE s.domain = :domain ORDER BY s.scannedAt ASC")
    List<ScanHistory> findOldestByDomain(String domain);
}
