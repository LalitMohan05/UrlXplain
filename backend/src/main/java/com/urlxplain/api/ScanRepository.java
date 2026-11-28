package com.urlxplain.api;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Query;

public interface ScanRepository extends JpaRepository<ScanRecord, Long>, JpaSpecificationExecutor<ScanRecord> {
    long countByVerdict(String verdict);
    @Query("select coalesce(avg(s.riskScore), 0) from ScanRecord s")
    Double averageRisk();
}
