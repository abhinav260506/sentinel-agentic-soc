# Security Telemetry Ingestion & Normalization Architecture

## 1. Pipeline Overview

The Phase 2 Ingestion Framework is engineered to handle heterogeneous security logs at high velocity, enforce strict data validation, sanitize untrusted strings, prevent duplicate ingestion, and output a clean, unified `SecurityEvent` model.

```
       Incoming Security Telemetry (REST API)
      ┌──────────────────────────────────────┐
      │ • POST /api/v1/events                │
      │ • POST /api/v1/events/bulk (JSON)    │
      │ • POST /api/v1/events/bulk (NDJSON)  │
      └──────────────────┬───────────────────┘
                         │
      ┌──────────────────▼───────────────────┐
      │ Defensive Pre-Validation             │
      │ • Size limit checks (<1MB/event)     │
      │ • Timestamp drift check (<+5m UTC)   │
      │ • Null-byte & control char strip     │
      └──────────────────┬───────────────────┘
                         │
      ┌──────────────────▼───────────────────┐
      │ Normalization Pipeline Dispatcher    │
      │ ┌──────────────────────────────────┐ │
      │ │ 1. WindowsEventNormalizer        │ │
      │ │ 2. EDRNormalizer (CrowdStrike)   │ │
      │ │ 3. FirewallNormalizer (PaloAlto) │ │
      │ │ 4. DNSNormalizer (CoreDNS)       │ │
      │ │ 5. IAMNormalizer (Okta)          │ │
      │ │ 6. CloudTrailNormalizer (AWS)    │ │
      │ │ 7. ZeekNetworkNormalizer         │ │
      │ │ 8. GenericNormalizer (Fallback)  │ │
      │ └──────────────────────────────────┘ │
      └──────────────────┬───────────────────┘
                         │
      ┌──────────────────▼───────────────────┐
      │ Deterministic Deduplication Engine   │
      │ SHA-256(source + type + ts + host... )│
      └──────────────────┬───────────────────┘
                         │
      ┌──────────────────▼───────────────────┐
      │ Database Persistence & Metrics       │
      │ • Batch commit                       │
      │ • Thread-safe metrics update         │
      │ • Audit log entry                    │
      └──────────────────────────────────────┘
```

---

## 2. Ingestion Protocols Supported

### 1. JSON Array Ingestion
- `Content-Type: application/json`
- Endpoint: `POST /api/v1/events/bulk`
- Body: Standard JSON array of objects `[ {...}, {...} ]`.

### 2. NDJSON Streaming
- `Content-Type: application/x-ndjson` or `text/plain`
- Endpoint: `POST /api/v1/events/bulk`
- Format: Each line is an independent JSON object separated by `\n`. Efficient for streaming log shippers (Fluentbit, Logstash, Vector).

### 3. Single Event Ingestion
- Endpoint: `POST /api/v1/events`
- Body: Single raw or pre-normalized JSON object.

---

## 3. Idempotency & Deduplication Engine

To eliminate duplicate alerts downstream, the ingestion engine calculates a deterministic SHA-256 fingerprint:

$$\text{dedup\_hash} = \text{SHA256}(\text{source} \parallel \text{event\_type} \parallel \text{timestamp} \parallel \text{host} \parallel \text{user} \parallel \text{source\_ip} \parallel \dots)$$

When an incoming event's `event_id` or `dedup_hash` is already registered, the ingestion pipeline:
1. Skips re-insertion into the database.
2. Increments `duplicate_count` in real-time metrics.
3. Returns `duplicate_count` in the response envelope without failing the batch.

---

## 4. Partial Batch Failure Handling

If a batch of 100 events contains 98 valid events and 2 malformed events (e.g. forward-dated timestamps), the pipeline returns:
```json
{
  "status": "partial_success",
  "accepted_count": 98,
  "rejected_count": 2,
  "duplicate_count": 0,
  "errors": [
    {
      "index": 45,
      "error": "Timestamp cannot be in the future (max allowed drift: +5 minutes): 2099-01-01T00:00:00Z",
      "raw_snippet": "..."
    }
  ],
  "event_ids": ["..."]
}
```
All 98 valid events are persisted, and the client receives precise indices of the failed records.
