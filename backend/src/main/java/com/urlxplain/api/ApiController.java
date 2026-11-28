package com.urlxplain.api;

import jakarta.validation.Valid;
import java.util.Map;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@RestController
@RequestMapping("/api/v1")
@CrossOrigin(origins = "*")
public class ApiController {
    private static final Logger logger = LoggerFactory.getLogger(ApiController.class);
    private final ScanService scans;
    private final ScanRepository repository;
    private final MlClient ml;
    public ApiController(ScanService scans, ScanRepository repository, MlClient ml) {
        this.scans = scans; this.repository = repository; this.ml = ml;
    }
    @PostMapping("/scans")
    public Map<String, Object> create(@Valid @RequestBody ScanRequest body) {
        try { return scans.scan(body); }
        catch (IllegalArgumentException exception) { throw new ResponseStatusException(HttpStatus.BAD_REQUEST, exception.getMessage()); }
        catch (org.springframework.web.client.RestClientResponseException exception) {
            logger.warn("ML prediction failed with upstream status {}", exception.getStatusCode());
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,
                    "ML service returned " + exception.getStatusCode() + ": " + exception.getResponseBodyAsString());
        }
        catch (org.springframework.web.client.RestClientException exception) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "ML service unavailable");
        }
    }
    @GetMapping("/scans")
    public Map<String, Object> list(@RequestParam(required = false) String verdict,
            @RequestParam(required = false) String q, @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size) {
        Page<ScanRecord> result = scans.history(verdict, q, page, size);
        return Map.of("content", result.getContent(), "page", result.getNumber(), "size", result.getSize(),
                "total_elements", result.getTotalElements(), "total_pages", result.getTotalPages());
    }
    @GetMapping("/scans/{id}")
    public ScanRecord detail(@PathVariable long id) {
        return repository.findById(id).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
    }
    @GetMapping("/analytics/summary")
    public Map<String, Object> summary() {
        long total = repository.count(), phishing = repository.countByVerdict("Phishing"), legitimate = repository.countByVerdict("Legitimate");
        var recent = repository.findAll(PageRequest.of(0, 8, Sort.by(Sort.Direction.DESC, "createdAt"))).getContent();
        return Map.of("total_scans", total, "phishing_count", phishing, "legitimate_count", legitimate,
                "average_risk_score", repository.averageRisk(), "recent_activity", recent);
    }
    @GetMapping("/models/evaluation")
    public Map<String, Object> evaluation() {
        try { return ml.evaluation(); }
        catch (Exception exception) { throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Evaluation service unavailable"); }
    }
    @GetMapping("/health")
    public Map<String, Object> health() {
        boolean database;
        try { repository.count(); database = true; } catch (Exception exception) { database = false; }
        boolean model = ml.healthy();
        return Map.of("status", database && model ? "healthy" : "degraded", "database", database, "ml_service", model);
    }
}
