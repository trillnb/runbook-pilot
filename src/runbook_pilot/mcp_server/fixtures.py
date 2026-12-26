"""Deterministic synthetic EN+RU telemetry fixtures and host-side ISO-8601 normalizer."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

REFERENCE_UTC = datetime(2026, 12, 26, 12, 0, 0, tzinfo=UTC)

MetricName = Literal[
    "error_rate_5xx",
    "latency_p95_ms",
    "cpu_pct",
    "mem_pct",
    "db_pool_used_pct",
    "queue_lag",
    "duplicate_order_rate",
]

METRIC_WHITELIST: frozenset[str] = frozenset(
    {
        "error_rate_5xx",
        "latency_p95_ms",
        "cpu_pct",
        "mem_pct",
        "db_pool_used_pct",
        "queue_lag",
        "duplicate_order_rate",
    }
)

_RELATIVE_TIME_RE = re.compile(r"^-(\d+)([smhd])$", re.IGNORECASE)
_UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86_400}
_MAX_RELATIVE_SECONDS = 365 * 86_400


def normalize_iso_timestamp(value: str, reference_utc: datetime | None = None) -> datetime:
    """Parse strict ISO-8601 timestamps or safe relative offsets (``now``, ``-30m``, ``-2h``)."""
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("Timestamp must not be empty")

    ref = REFERENCE_UTC if reference_utc is None else reference_utc
    ref_utc = ref.replace(tzinfo=UTC) if ref.tzinfo is None else ref.astimezone(UTC)

    if cleaned.lower() == "now":
        return ref_utc

    rel_match = _RELATIVE_TIME_RE.match(cleaned)
    if rel_match is not None:
        amount = int(rel_match.group(1))
        unit = rel_match.group(2).lower()
        total_seconds = amount * _UNIT_SECONDS[unit]
        if total_seconds > _MAX_RELATIVE_SECONDS:
            raise ValueError(f"Relative timestamp offset exceeds 365 days: {value!r}")
        return ref_utc - timedelta(seconds=total_seconds)

    try:
        parsed = datetime.fromisoformat(cleaned)
    except ValueError as exc:
        raise ValueError(
            f"Invalid timestamp {value!r}; expected ISO-8601 or relative form (now, -30m, -2h, -1d)"
        ) from exc

    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


@dataclass(frozen=True, slots=True)
class LogEntryFixture:
    """Synthetic log entry returned by telemetry tools."""

    log_id: str
    ts: datetime
    service: str
    level: Literal["DEBUG", "INFO", "WARN", "ERROR"]
    message: str
    trace_id: str | None = None
    deployment_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "log_id": self.log_id,
            "ts": self.ts.astimezone(UTC).isoformat(),
            "service": self.service,
            "level": self.level,
            "message": self.message,
            "trace_id": self.trace_id,
            "deployment_id": self.deployment_id,
        }


@dataclass(frozen=True, slots=True)
class ServiceStatusFixture:
    """Synthetic service health snapshot."""

    service: str
    health: Literal["healthy", "degraded", "down"]
    version: str
    replicas_ready: int
    replicas_desired: int
    dependencies: list[dict[str, str]] = field(default_factory=list)
    open_circuit_breakers: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "service": self.service,
            "health": self.health,
            "version": self.version,
            "replicas_ready": self.replicas_ready,
            "replicas_desired": self.replicas_desired,
            "dependencies": [dict(dep) for dep in self.dependencies],
            "open_circuit_breakers": list(self.open_circuit_breakers),
        }


@dataclass(frozen=True, slots=True)
class DeploymentFixture:
    """Synthetic deployment record (includes author email to test middleware redaction)."""

    deploy_id: str
    ts: datetime
    service: str
    version: str
    git_sha: str
    author: str
    author_role: str
    summary: str
    changed_flags: list[str] = field(default_factory=list)
    rollback_target: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "deploy_id": self.deploy_id,
            "ts": self.ts.astimezone(UTC).isoformat(),
            "version": self.version,
            "git_sha": self.git_sha,
            "author": self.author,
            "author_role": self.author_role,
            "summary": self.summary,
            "changed_flags": list(self.changed_flags),
            "rollback_target": self.rollback_target,
        }


def _build_default_logs(ref: datetime) -> list[LogEntryFixture]:
    def at(minutes_ago: float) -> datetime:
        return ref - timedelta(minutes=minutes_ago)

    entries: list[LogEntryFixture] = [
        # --- checkout-api (ERR_CHECKOUT_502 + duplicate orders + synthetic PII/secret lines) ---
        LogEntryFixture(
            "chk-001",
            at(135),
            "checkout-api",
            "INFO",
            "Startup complete version=v2.4.0 retry_policy=idempotent_only",
            "tr-chk-001",
            "dpl-chk-240",
        ),
        LogEntryFixture(
            "chk-002",
            at(125),
            "checkout-api",
            "INFO",
            "Rolling out release v2.4.1 "
            "flags=[aggressive_http_retry_enabled,strip_idempotency_key]",
            "tr-chk-002",
            "dpl-chk-241",
        ),
        LogEntryFixture(
            "chk-003",
            at(118),
            "checkout-api",
            "WARN",
            "Outbound POST /v1/orders dispatched without Idempotency-Key header",
            "tr-chk-101",
            "dpl-chk-241",
        ),
        LogEntryFixture(
            "chk-004",
            at(115),
            "checkout-api",
            "ERROR",
            "ERR_CHECKOUT_502 upstream timeout calling orders-db attempt=1 "
            "customer=alice.oncall@corp.example",
            "tr-chk-101",
            "dpl-chk-241",
        ),
        LogEntryFixture(
            "chk-005",
            at(114.5),
            "checkout-api",
            "ERROR",
            "ERR_CHECKOUT_502 retry attempt=2 missing idempotency key; "
            "duplicate order suspected for cart=c-8812",
            "tr-chk-101",
            "dpl-chk-241",
        ),
        LogEntryFixture(
            "chk-006",
            at(112),
            "checkout-api",
            "WARN",
            "Debug header leak test token=sk-mock00001111222233334444 ip=192.168.42.17",
            "tr-chk-102",
            "dpl-chk-241",
        ),
        LogEntryFixture(
            "chk-007",
            at(110),
            "checkout-api",
            "ERROR",
            "Payment confirmation rejected card=4111-1111-1111-1111 "
            "contact=alice.oncall@corp.example",
            "tr-chk-103",
            "dpl-chk-241",
        ),
        LogEntryFixture(
            "chk-008",
            at(108),
            "checkout-api",
            "WARN",
            "Circuit breaker orders-db-retry-breaker tripped open "
            "after 12 consecutive 502 responses",
            "tr-chk-104",
            "dpl-chk-241",
        ),
    ]
    # Add paginated error/info entries so cursor pagination and payload caps are exercisable.
    for idx in range(9, 45):
        level: Literal["DEBUG", "INFO", "WARN", "ERROR"] = "ERROR" if idx % 2 == 0 else "WARN"
        msg = (
            f"ERR_CHECKOUT_502 upstream timeout on POST /v1/orders worker=chk-w{idx % 4} "
            f"cart=c-{9000 + idx} retry_attempt={(idx % 3) + 1} missing Idempotency-Key"
            if level == "ERROR"
            else (
                f"Duplicate order reconciliation queued cart=c-{9000 + idx} "
                f"latency_ms={1850 + idx * 17}"
            )
        )
        entries.append(
            LogEntryFixture(
                f"chk-{idx:03d}",
                at(107 - (idx - 9) * 1.8),
                "checkout-api",
                level,
                msg,
                f"tr-chk-{100 + idx}",
                "dpl-chk-241",
            )
        )

    # --- orders-db (SQLSTATE_53300 + synthetic DSN) ---
    entries.extend(
        [
            LogEntryFixture(
                "db-001",
                at(120),
                "orders-db",
                "INFO",
                "Connection pool usage normal db_pool_used_pct=42.5 active=34",
                "tr-db-001",
                "dpl-db-118",
            ),
            LogEntryFixture(
                "db-002",
                at(92),
                "orders-db",
                "WARN",
                "Session idle in transaction for 48s app=batch-reconcile dsn=postgres://orders_app:dbpass1234@10.0.2.15:5432/orders",
                "tr-db-002",
                "dpl-db-118",
            ),
            LogEntryFixture(
                "db-003",
                at(86),
                "orders-db",
                "ERROR",
                "SQLSTATE_53300 remaining connection slots are reserved "
                "for non-replication superuser connections",
                "tr-db-003",
                "dpl-db-118",
            ),
            LogEntryFixture(
                "db-004",
                at(80),
                "orders-db",
                "ERROR",
                "SQLSTATE_53300 pool acquire timeout after 5000ms db_pool_used_pct=98.4",
                "tr-db-004",
                "dpl-db-118",
            ),
            LogEntryFixture(
                "db-005",
                at(70),
                "orders-db",
                "ERROR",
                "SQLSTATE_53300 active=99 idle_in_transaction=41 max_pool_size=100",
                "tr-db-005",
                "dpl-db-118",
            ),
        ]
    )

    # --- session-cache (Redis OOM) ---
    entries.extend(
        [
            LogEntryFixture(
                "rds-001",
                at(100),
                "session-cache",
                "WARN",
                "Keyspace missing TTL detected for prefix=cart_preview:* mem_pct=91.3",
                "tr-rds-001",
                "dpl-rds-031",
            ),
            LogEntryFixture(
                "rds-002",
                at(88),
                "session-cache",
                "ERROR",
                "OOM command not allowed when used memory > 'maxmemory' mem_pct=99.1",
                "tr-rds-002",
                "dpl-rds-031",
            ),
            LogEntryFixture(
                "rds-003",
                at(75),
                "session-cache",
                "ERROR",
                "OOM command not allowed on SET session:tok-442; policy=noeviction",
                "tr-rds-003",
                "dpl-rds-031",
            ),
        ]
    )

    # --- edge-gateway (TLS/mTLS expiry) ---
    entries.extend(
        [
            LogEntryFixture(
                "edge-001",
                at(95),
                "edge-gateway",
                "WARN",
                "cert-manager ACME DNS-01 renewal retry failed for edge-gateway-tls",
                "tr-edge-001",
                "dpl-edge-052",
            ),
            LogEntryFixture(
                "edge-002",
                at(78),
                "edge-gateway",
                "ERROR",
                "x509: certificate has expired or is not yet valid on mTLS route checkout-api",
                "tr-edge-002",
                "dpl-edge-052",
            ),
            LogEntryFixture(
                "edge-003",
                at(62),
                "edge-gateway",
                "ERROR",
                "ERR_TLS_HANDSHAKE_FAILED peer=payments-ru x509: certificate has expired",
                "tr-edge-003",
                "dpl-edge-052",
            ),
        ]
    )

    # --- billing-worker (queue consumer lag) ---
    entries.extend(
        [
            LogEntryFixture(
                "bil-001",
                at(96),
                "billing-worker",
                "WARN",
                "Consumer group billing-worker-prod rebalance timeout on partition=3",
                "tr-bil-001",
                "dpl-bil-074",
            ),
            LogEntryFixture(
                "bil-002",
                at(82),
                "billing-worker",
                "ERROR",
                "commit offset failed for group=billing-worker-prod queue_lag=3150",
                "tr-bil-002",
                "dpl-bil-074",
            ),
            LogEntryFixture(
                "bil-003",
                at(55),
                "billing-worker",
                "ERROR",
                "Worker thread lease wedged on partition=3 queue_lag=4820",
                "tr-bil-003",
                "dpl-bil-074",
            ),
        ]
    )

    # --- payments-ru (RU webhook timeout + synthetic RU PII) ---
    entries.extend(
        [
            LogEntryFixture(
                "pru-001",
                at(65),
                "payments-ru",
                "INFO",
                "Выкатка релиза v1.12.4 WEBHOOK_HANDLER_TIMEOUT_MS=1500",
                "tr-pru-001",
                "dpl-pay-ru-087",
            ),
            LogEntryFixture(
                "pru-002",
                at(52),
                "payments-ru",
                "ERROR",
                "ERR_PAY_WEBHOOK_504 \u0442\u0430\u0439\u043c\u0430\u0443\u0442 "
                "\u043f\u043b\u0430\u0442\u0451\u0436\u043d\u043e\u0433\u043e "
                "\u0432\u0435\u0431\u0445\u0443\u043a\u0430 \u043e\u0442 "
                "\u044d\u043a\u0432\u0430\u0439\u0440\u0438\u043d\u0433\u0430, "
                "\u0437\u0430\u043a\u0430\u0437 pending_confirmation",
                "tr-pru-002",
                "dpl-pay-ru-087",
            ),
            LogEntryFixture(
                "pru-003",
                at(46),
                "payments-ru",
                "WARN",
                "Обращение L2: email=support.ru@corp.example "
                "телефон=+7 (999) 555-01-42 ожидание вебхука",
                "tr-pru-003",
                "dpl-pay-ru-087",
            ),
            LogEntryFixture(
                "pru-004",
                at(38),
                "payments-ru",
                "ERROR",
                "ERR_PAY_WEBHOOK_504 повторная доставка вебхука: "
                "рост queue_lag и задержки orders-db",
                "tr-pru-004",
                "dpl-pay-ru-087",
            ),
        ]
    )

    # --- auth-core (healthy tier-0 protected service) ---
    entries.extend(
        [
            LogEntryFixture(
                "auth-001",
                at(40),
                "auth-core",
                "INFO",
                "Token signing key rotation completed cleanly replicas=6/6",
                "tr-auth-001",
                "dpl-auth-019",
            ),
        ]
    )

    # Note: mystery-svc intentionally has zero logs for inconclusive triage tests.
    entries.sort(key=lambda e: (e.ts, e.log_id))
    return entries


def _build_default_statuses() -> dict[str, ServiceStatusFixture]:
    return {
        "checkout-api": ServiceStatusFixture(
            service="checkout-api",
            health="degraded",
            version="v2.4.1",
            replicas_ready=4,
            replicas_desired=6,
            dependencies=[
                {"name": "orders-db", "health": "degraded"},
                {"name": "session-cache", "health": "healthy"},
                {"name": "billing-worker", "health": "healthy"},
            ],
            open_circuit_breakers=["orders-db-retry-breaker"],
        ),
        "orders-db": ServiceStatusFixture(
            service="orders-db",
            health="degraded",
            version="pg16.4",
            replicas_ready=1,
            replicas_desired=2,
            dependencies=[],
            open_circuit_breakers=[],
        ),
        "session-cache": ServiceStatusFixture(
            service="session-cache",
            health="degraded",
            version="redis-7.2",
            replicas_ready=2,
            replicas_desired=3,
            dependencies=[],
            open_circuit_breakers=[],
        ),
        "edge-gateway": ServiceStatusFixture(
            service="edge-gateway",
            health="degraded",
            version="envoy-1.31",
            replicas_ready=3,
            replicas_desired=4,
            dependencies=[{"name": "checkout-api", "health": "degraded"}],
            open_circuit_breakers=["mtls-edge-strict"],
        ),
        "billing-worker": ServiceStatusFixture(
            service="billing-worker",
            health="degraded",
            version="v3.8.2",
            replicas_ready=3,
            replicas_desired=3,
            dependencies=[{"name": "orders-db", "health": "degraded"}],
            open_circuit_breakers=[],
        ),
        "payments-ru": ServiceStatusFixture(
            service="payments-ru",
            health="degraded",
            version="v1.12.4",
            replicas_ready=2,
            replicas_desired=3,
            dependencies=[{"name": "orders-db", "health": "degraded"}],
            open_circuit_breakers=["acquiring-webhook-breaker"],
        ),
        "auth-core": ServiceStatusFixture(
            service="auth-core",
            health="healthy",
            version="v5.1.0",
            replicas_ready=6,
            replicas_desired=6,
            dependencies=[],
            open_circuit_breakers=[],
        ),
        "mystery-svc": ServiceStatusFixture(
            service="mystery-svc",
            health="healthy",
            version="v0.9.0",
            replicas_ready=1,
            replicas_desired=1,
            dependencies=[],
            open_circuit_breakers=[],
        ),
    }


def _build_default_deployments(ref: datetime) -> list[DeploymentFixture]:
    def at(minutes_ago: float) -> datetime:
        return ref - timedelta(minutes=minutes_ago)

    return [
        DeploymentFixture(
            deploy_id="dpl-chk-241",
            ts=at(125),
            service="checkout-api",
            version="v2.4.1",
            git_sha="a1b2c3d4e5f6",
            author="release.bot@corp.example",
            author_role="release-engineer",
            summary="Adjusted HTTP client retry middleware on checkout order confirmation path.",
            changed_flags=["aggressive_http_retry_enabled", "strip_idempotency_key"],
            rollback_target="v2.4.0",
        ),
        DeploymentFixture(
            deploy_id="dpl-chk-240",
            ts=at(520),
            service="checkout-api",
            version="v2.4.0",
            git_sha="99aa88bb77cc",
            author="payments.lead@corp.example",
            author_role="sre-lead",
            summary="Stable idempotent checkout release.",
            changed_flags=[],
            rollback_target="v2.3.9",
        ),
        DeploymentFixture(
            deploy_id="dpl-db-118",
            ts=at(140),
            service="orders-db",
            version="pg16.4-cfg12",
            git_sha="d4e5f6071829",
            author="dba.oncall@corp.example",
            author_role="data-platform-sre",
            summary="Updated MAX_POOL_SIZE and batch reconcile schedule.",
            changed_flags=["batch_reconcile_v2"],
            rollback_target="pg16.4-cfg11",
        ),
        DeploymentFixture(
            deploy_id="dpl-rds-031",
            ts=at(150),
            service="session-cache",
            version="redis-7.2-r4",
            git_sha="0f1e2d3c4b5a",
            author="cache.eng@corp.example",
            author_role="infra-sre",
            summary="Enabled cart preview cache blobs without default TTL.",
            changed_flags=["cart_preview_cache_unbounded"],
            rollback_target="redis-7.2-r3",
        ),
        DeploymentFixture(
            deploy_id="dpl-edge-052",
            ts=at(300),
            service="edge-gateway",
            version="envoy-1.31.2",
            git_sha="7a8b9c0d1e2f",
            author="sec.net@corp.example",
            author_role="security-sre",
            summary="Tightened mTLS validation policy ahead of certificate rotation.",
            changed_flags=["mtls_strict_expiry"],
            rollback_target="envoy-1.31.1",
        ),
        DeploymentFixture(
            deploy_id="dpl-bil-074",
            ts=at(160),
            service="billing-worker",
            version="v3.8.2",
            git_sha="3c4d5e6f7081",
            author="billing.dev@corp.example",
            author_role="backend-engineer",
            summary="Increased Kafka fetch batch size for invoice consumer group.",
            changed_flags=["kafka_max_poll_records_2000"],
            rollback_target="v3.8.1",
        ),
        DeploymentFixture(
            deploy_id="dpl-pay-ru-087",
            ts=at(65),
            service="payments-ru",
            version="v1.12.4",
            git_sha="5566778899aa",
            author="ru.payments@corp.example",
            author_role="payments-l2-lead",
            summary="Снижен WEBHOOK_HANDLER_TIMEOUT_MS до 1500 мс при обновлении эквайринга.",
            changed_flags=["webhook_timeout_1500ms"],
            rollback_target="v1.12.3",
        ),
        DeploymentFixture(
            deploy_id="dpl-auth-019",
            ts=at(600),
            service="auth-core",
            version="v5.1.0",
            git_sha="deadbeef0019",
            author="auth.team@corp.example",
            author_role="security-lead",
            summary="Scheduled signing key rotation.",
            changed_flags=[],
            rollback_target="v5.0.9",
        ),
    ]


_METRIC_PROFILES: dict[tuple[str, str], tuple[float, float, bool]] = {
    ("checkout-api", "error_rate_5xx"): (0.3, 14.8, True),
    ("checkout-api", "duplicate_order_rate"): (0.01, 2.4, True),
    ("checkout-api", "latency_p95_ms"): (180.0, 2140.0, True),
    ("orders-db", "db_pool_used_pct"): (42.0, 98.4, True),
    ("orders-db", "latency_p95_ms"): (25.0, 890.0, True),
    ("session-cache", "mem_pct"): (58.0, 99.1, True),
    ("edge-gateway", "error_rate_5xx"): (0.1, 18.2, True),
    ("billing-worker", "queue_lag"): (120.0, 4820.0, True),
    ("payments-ru", "error_rate_5xx"): (0.2, 11.6, True),
    ("payments-ru", "latency_p95_ms"): (210.0, 5040.0, True),
    ("payments-ru", "queue_lag"): (45.0, 1940.0, True),
}


class TelemetryFixtures:
    """In-memory deterministic telemetry dataset anchored at ``reference_utc``."""

    def __init__(self, reference_utc: datetime = REFERENCE_UTC) -> None:
        self.reference_utc = (
            reference_utc.replace(tzinfo=UTC)
            if reference_utc.tzinfo is None
            else reference_utc.astimezone(UTC)
        )
        self.logs: list[LogEntryFixture] = _build_default_logs(self.reference_utc)
        self._logs_by_id: dict[str, int] = {
            entry.log_id: idx for idx, entry in enumerate(self.logs)
        }
        self.statuses: dict[str, ServiceStatusFixture] = _build_default_statuses()
        self.deployments: list[DeploymentFixture] = _build_default_deployments(self.reference_utc)

    def get_log_window(
        self,
        log_id: str,
        *,
        before: int = 5,
        after: int = 5,
    ) -> list[LogEntryFixture] | None:
        idx = self._logs_by_id.get(log_id)
        if idx is None:
            return None
        start = max(0, idx - before)
        end = min(len(self.logs), idx + after + 1)
        return self.logs[start:end]

    def query_metric_points(
        self,
        service: str,
        metric: str,
        start_dt: datetime,
        end_dt: datetime,
        step_sec: int,
    ) -> tuple[list[dict[str, Any]], float, bool]:
        """Generate deterministic time-series points for ``(service, metric)``."""
        baseline, peak, anomaly = _METRIC_PROFILES.get((service, metric), (1.0, 1.4, False))
        max_points = 60
        span_sec = max(0.0, (end_dt - start_dt).total_seconds())
        actual_step = max(step_sec, int(span_sec // max_points) + 1 if span_sec > 0 else step_sec)
        points: list[dict[str, Any]] = []
        cursor = start_dt
        idx = 0
        while cursor <= end_dt and len(points) < max_points:
            progress = 0.0 if span_sec == 0 else (cursor - start_dt).total_seconds() / span_sec
            if anomaly and progress >= 0.4:
                ramp = min(1.0, (progress - 0.4) / 0.35)
                val = baseline + (peak - baseline) * ramp
            else:
                val = baseline * (1.0 + 0.05 * ((idx % 3) - 1))
            points.append(
                {
                    "ts": cursor.astimezone(UTC).isoformat(),
                    "value": round(val, 3),
                }
            )
            cursor = cursor + timedelta(seconds=actual_step)
            idx += 1
        return points, round(baseline * 1.15, 3), anomaly
