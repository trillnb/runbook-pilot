---
runbook_id: "RB-tls-mtls-expiry"
title: "TLS and mTLS Certificate Expiration"
service: "edge-gateway"
owner: "security-net-sre"
last_verified_date: "2026-11-25"
ttl_days: 90
tags: ["tls", "mtls", "x509", "certificate", "edge-gateway"]
language: "en"
source_type: "runbook"
---

# TLS and mTLS Certificate Expiration

## Symptoms

Ingress or service-to-service handshakes fail abruptly with `x509: certificate has expired or is not yet valid` or `ERR_TLS_HANDSHAKE_FAILED`.

- `edge-gateway` reports elevated 4xx/5xx errors across multiple downstream routes simultaneously.
- Internal mTLS callers fail health checks even when target pods report `healthy` locally.

## Diagnostics

### 1. Check Active Certificate Chain and NotAfter Date

Verify the presented certificate dates on the affected endpoint without printing private key material:

```bash
openssl s_client -connect "$EDGE_HOST:443" -servername "$EDGE_HOST" </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates
```

### 2. Inspect cert-manager or Vault Renewal Logs

Check whether ACME/internal CA renewal failed due to DNS-01 timeout, rate limits, or expired intermediate trust bundles:

```bash
kubectl get certificate -A | grep -E "False|Ready"
kubectl describe certificate edge-gateway-tls -n ingress-system
```

## Mitigation

1. Trigger renewal through the automated certificate controller (`cert-manager` / Vault PKI) instead of manually copying PEM files onto nodes.
2. Verify the new leaf certificate and intermediate chain are reloaded cleanly on every `edge-gateway` replica.
3. For internal mTLS expiry, rotate client and server trust bundles in two phases (add new CA, roll workloads, remove expired CA) to prevent split-brain outages.
4. Confirm handshake error logs subside and `get_service_status` reports `healthy`.

## Escalation

- Page `security-net-sre` immediately for root/intermediate CA expiry or suspected private key compromise (do not paste PEM blocks into tickets or LLM prompts).
