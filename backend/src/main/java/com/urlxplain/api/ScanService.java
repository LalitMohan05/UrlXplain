package com.urlxplain.api;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import jakarta.persistence.criteria.Predicate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class ScanService {
    private final ScanRepository repository;
    private final MlClient ml;
    private final ObjectMapper mapper;
    public ScanService(ScanRepository repository, MlClient ml, ObjectMapper mapper) {
        this.repository = repository; this.ml = ml; this.mapper = mapper;
    }
    @Transactional
    public Map<String, Object> scan(ScanRequest request) {
        String url = request.url().trim();
        URI uri;
        try {
            uri = URI.create(url.contains("://") ? url : "http://" + url);
            if (uri.getHost() == null || uri.getHost().isBlank()
                    || !("http".equalsIgnoreCase(uri.getScheme()) || "https".equalsIgnoreCase(uri.getScheme()))) {
                throw new IllegalArgumentException();
            }
        } catch (Exception exception) {
            throw new IllegalArgumentException("Invalid URL: an HTTP(S) hostname is required");
        }
        String source = request.source() == null ? "WEB_DASHBOARD" : request.source().trim().toUpperCase();
        if (!source.equals("WEB_DASHBOARD") && !source.equals("CHROME_EXTENSION")) {
            throw new IllegalArgumentException("source must be WEB_DASHBOARD or CHROME_EXTENSION");
        }
        Map<String, Object> result = ml.predict(url);
        ScanRecord record = new ScanRecord();
        record.setUrl(url);
        record.setNormalizedUrl(String.valueOf(result.get("normalized_url")));
        record.setVerdict(String.valueOf(result.get("prediction")));
        record.setRiskScore(((Number) result.get("risk_score")).intValue());
        record.setRiskLevel(String.valueOf(result.get("risk_level")));
        record.setPhishingProbability(((Number) result.get("phishing_probability")).doubleValue());
        record.setModelUsed(String.valueOf(result.get("model_used")));
        record.setIndicatorsJson(json(result.get("top_indicators")));
        record.setFeaturesJson(json(result.get("extracted_features")));
        record.setSource(source);
        repository.save(record);
        result.put("id", record.getId());
        result.put("source", source);
        result.put("created_at", record.getCreatedAt());
        return result;
    }
    private String json(Object value) {
        try { return mapper.writeValueAsString(value); }
        catch (JsonProcessingException exception) { throw new IllegalStateException("Could not serialize scan details", exception); }
    }
    public Page<ScanRecord> history(String verdict, String query, int page, int size) {
        int safePage = Math.max(page, 0), safeSize = Math.min(Math.max(size, 1), 100);
        String normalizedVerdict = blank(verdict), normalizedQuery = blank(query);
        Specification<ScanRecord> specification = (root, criteria, builder) -> {
            List<Predicate> predicates = new ArrayList<>();
            if (normalizedVerdict != null) {
                predicates.add(builder.equal(builder.lower(root.get("verdict")), normalizedVerdict.toLowerCase(Locale.ROOT)));
            }
            if (normalizedQuery != null) {
                String pattern = "%" + normalizedQuery.toLowerCase(Locale.ROOT) + "%";
                predicates.add(builder.or(builder.like(builder.lower(root.get("url")), pattern),
                        builder.like(builder.lower(root.get("normalizedUrl")), pattern)));
            }
            return builder.and(predicates.toArray(Predicate[]::new));
        };
        return repository.findAll(specification, PageRequest.of(safePage, safeSize, Sort.by(Sort.Direction.DESC, "createdAt")));
    }
    private String blank(String value) { return value == null || value.isBlank() ? null : value; }
}
