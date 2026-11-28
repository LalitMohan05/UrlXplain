package com.urlxplain.api;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "scan_records")
public class ScanRecord {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    @Column(nullable = false, length = 4096) private String url;
    @Column(nullable = false, length = 4096) private String normalizedUrl;
    @Column(nullable = false) private String verdict;
    @Column(nullable = false) private int riskScore;
    @Column(nullable = false) private String riskLevel;
    @Column(nullable = false) private double phishingProbability;
    @Column(nullable = false) private String modelUsed;
    @Column(columnDefinition = "text") private String indicatorsJson;
    @Column(columnDefinition = "text") private String featuresJson;
    @Column(nullable = false) private String source;
    @Column(nullable = false, updatable = false) private Instant createdAt;

    @PrePersist void onCreate() { if (createdAt == null) createdAt = Instant.now(); }
    public Long getId() { return id; }
    public String getUrl() { return url; }
    public void setUrl(String value) { url = value; }
    public String getNormalizedUrl() { return normalizedUrl; }
    public void setNormalizedUrl(String value) { normalizedUrl = value; }
    public String getVerdict() { return verdict; }
    public void setVerdict(String value) { verdict = value; }
    public int getRiskScore() { return riskScore; }
    public void setRiskScore(int value) { riskScore = value; }
    public String getRiskLevel() { return riskLevel; }
    public void setRiskLevel(String value) { riskLevel = value; }
    public double getPhishingProbability() { return phishingProbability; }
    public void setPhishingProbability(double value) { phishingProbability = value; }
    public String getModelUsed() { return modelUsed; }
    public void setModelUsed(String value) { modelUsed = value; }
    public String getIndicatorsJson() { return indicatorsJson; }
    public void setIndicatorsJson(String value) { indicatorsJson = value; }
    public String getFeaturesJson() { return featuresJson; }
    public void setFeaturesJson(String value) { featuresJson = value; }
    public String getSource() { return source; }
    public void setSource(String value) { source = value; }
    public Instant getCreatedAt() { return createdAt; }
}
