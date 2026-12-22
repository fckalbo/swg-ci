"""ML classification orchestration (Triton, Milvus, triage, verdict)."""

from __future__ import annotations

import asyncio
import logging
import time
import urllib.parse

import httpx
from fastapi import BackgroundTasks
from starlette.responses import JSONResponse

from ..auth import Identity
from .. import config
from ..models import ClassifyRequest
from prometheus_client import Histogram
classify_latency_seconds = Histogram(
    "swg_classify_latency_seconds", "End-to-end classify path latency", ["stage"]
)

from ..classifier_io import _ClassifyPhaseTimer
from ..classifier_metrics import (
    TRITON_URL_EDGE,
    edge_score_histogram,
    heavy_score_histogram,
    request_duration,
    swg_rbi_unreachable_total,
    swg_unhandled_errors_total,
    total_requests,
    verdict_counter,
)
from ..classifier_ml import MilvusUnavailableError, TritonTimeoutError, TritonUnavailableError
from ..policy.service import PolicyService, record_ml_path
from ..warn_proceed import ai_only_verdict

logger = logging.getLogger(__name__)


def _facade():
    from ..policy.deps import get_classifier_facade

    return get_classifier_facade()


class ClassifyService:
    """Compute-heavy classify path after policy and cache do not resolve the URL."""

    @staticmethod
    async def run_ml_scoring(
        *,
        url: str,
        safe_url: str,
        method: str,
        ja3_hash: str,
        user_id: str,
        peer_ip: str | None,
        identity: Identity,
        classify_request: ClassifyRequest,
        background_tasks: BackgroundTasks,
        _timing: _ClassifyPhaseTimer | None,
        start: float,
    ):
        """Triton edge → triage → verdict → optional RBI; writes Redis cache on success."""
        record_ml_path()
        clf = _facade()

        edge_score: float = 0.0

        async def _ml_pipeline():
            nonlocal edge_score
            clf._timing_mark(_timing, "before_triton_milvus_pipeline")
            edge_score = await clf.call_triton(url, TRITON_URL_EDGE)
            edge_score_histogram.observe(edge_score)
            logger.info("[Edge AI] Score: %.4f for %s", edge_score, safe_url)
            tenant = (identity.tenant_id or "global").strip() or "global"
            return await clf._apply_edge_score_triage(edge_score, url, safe_url, tenant_id=tenant)

        try:
            from ..ml_inflight import MlSlotWaitTimeout, acquire_ml_slot

            async with acquire_ml_slot():
                final_score, heavy_score, page_text, milvus_only_path_taken = await asyncio.wait_for(
                    _ml_pipeline(),
                    timeout=config.CLASSIFY_PIPELINE_TIMEOUT_SECONDS,
                )
            clf._timing_mark(_timing, "triton_milvus_pipeline")
        except MlSlotWaitTimeout:
            clf._timing_emit(_timing, "ml_slot_wait_timeout", url=url, mongo_background_scheduled=False)
            tenant_id = (identity.tenant_id or "global").strip() or "global"
            return await clf._degraded_classify_response_for_tenant(
                "ml_slot_wait_timeout",
                tenant_id,
                extra={"ml_slot_wait": True},
                degraded_header="classify_overloaded",
            )
        except asyncio.TimeoutError:
            clf._timing_emit(_timing, "classify_pipeline_timeout", url=url, mongo_background_scheduled=False)
            tenant_id = (identity.tenant_id or "global").strip() or "global"
            return await clf._degraded_classify_response_for_tenant(
                "classify_pipeline_timeout",
                tenant_id,
                extra={"pipeline_timeout": True},
                degraded_header="classify_timeout",
            )
        except TritonUnavailableError as exc:
            # Before the timeout clause (subclass). Same per-tenant fail-open/closed choice.
            clf._timing_emit(_timing, "triton_unavailable", url=url, mongo_background_scheduled=False)
            tenant_id = (identity.tenant_id or "global").strip() or "global"
            return await clf._degraded_classify_response_for_tenant(
                "triton_unavailable",
                tenant_id,
                extra={"triton_unavailable": True, "triton_reason": exc.reason},
                degraded_header="triton_unavailable",
            )
        except MilvusUnavailableError as exc:
            # W6F: the per-tenant degraded answer the pipeline timeout gave while a lazy Milvus
            # connect hung (same fail-open/closed, not cacheable), without the 9.5 s wait.
            clf._timing_emit(_timing, "milvus_unavailable", url=url, mongo_background_scheduled=False)
            tenant_id = (identity.tenant_id or "global").strip() or "global"
            return await clf._degraded_classify_response_for_tenant(
                "milvus_unavailable",
                tenant_id,
                extra={"milvus_unavailable": True, "milvus_reason": exc.reason},
                degraded_header="milvus_unavailable",
            )
        except TritonTimeoutError:
            clf._timing_emit(_timing, "triton_timeout", url=url, mongo_background_scheduled=False)
            tenant_id = (identity.tenant_id or "global").strip() or "global"
            return await clf._degraded_classify_response_for_tenant(
                "triton_timeout",
                tenant_id,
                extra={"triton_timeout": True},
                degraded_header="triton_timeout",
            )
        except (httpx.HTTPError, asyncio.TimeoutError) as exc:
            logger.warning("Classify scoring HTTP/timeout for %s: %s", safe_url, exc)
            swg_unhandled_errors_total.labels(component="classify_http").inc()
            clf._timing_emit(_timing, "classify_pipeline_error", url=url, mongo_background_scheduled=False)
            tenant_id = (identity.tenant_id or "global").strip() or "global"
            return await clf._degraded_classify_response_for_tenant(
                "classify_pipeline_error",
                tenant_id,
                degraded_header="classify_error",
            )
        except Exception:
            logger.exception("Classify scoring pipeline failed for %s", safe_url)
            swg_unhandled_errors_total.labels(component="classify").inc()
            clf._timing_emit(_timing, "classify_pipeline_error", url=url, mongo_background_scheduled=False)
            tenant_id = (identity.tenant_id or "global").strip() or "global"
            return await clf._degraded_classify_response_for_tenant(
                "classify_pipeline_error",
                tenant_id,
                degraded_header="classify_error",
            )

        verdict = clf.get_verdict(final_score)
        if verdict == "block" and config.AI_ONLY_ACTION == "warn":
            verdict = "warn"  # D14: AI-only suspicion — logged and counted as a warning
        await PolicyService.write_cache(
            url=url,
            safe_url=safe_url,
            final_score=final_score,
            tenant_id=(identity.tenant_id or "global").strip() or "global",
            _timing=_timing,
        )

        log_kwargs = {
            "url": url,
            "edge": edge_score,
            "heavy": heavy_score,
            "final": final_score,
            "verdict": verdict,
            "page_text": page_text,
            "ja3_hash": ja3_hash,
            "user_id": user_id,
            "client_ip": peer_ip,
            "channel": classify_request.channel,
            "decided_by": "ai",
            "ai_used": True,
        }
        # W3-R2: tag ML-path Activity with via=rbi_session when the peer is a live session.
        if peer_ip:
            from .. import rbi_service as _rbi_svc
            from ..policy.service import inject_rbi_session_via_flags

            _sess = await _rbi_svc.find_active_session_by_ip(
                peer_ip,
                tenant_id=(getattr(identity, "tenant_id", None) or "global"),
            )
            if _sess is not None:
                log_kwargs = inject_rbi_session_via_flags(log_kwargs)
        background_tasks.add_task(clf.log_and_update_wildcard, **log_kwargs)
        if milvus_only_path_taken and verdict == "allow" and config.HEAVY_AI_IN_DECISION:
            background_tasks.add_task(
                clf.enqueue_offline_heavy_task,
                url=url,
                user_id=user_id,
                ja3_hash=ja3_hash,
                edge_score=edge_score,
            )

        total_requests.labels(method=method, endpoint="/classify").inc()
        verdict_counter.labels(verdict=verdict).inc()
        request_duration.observe(time.time() - start)
        if heavy_score is not None:
            heavy_score_histogram.observe(heavy_score)

        logger.info(
            "[Verdict] %s | Final Score: %.4f | Duration: %.3fs",
            verdict.upper(),
            final_score,
            time.time() - start,
        )
        if verdict == "rbi":
            from .. import rbi_service

            # W3-R2: a live session address must not re-enter remote browser.
            loop = await rbi_service.apply_session_no_loop(
                verdict="rbi",
                client_ip=peer_ip,
                tenant_id=(getattr(identity, "tenant_id", None) or "global"),
                url=url,
            )
            if loop.get("via") == "rbi_session":
                await rbi_service.record_session_traffic_activity(
                    client_ip=peer_ip,
                    tenant_id=(getattr(identity, "tenant_id", None) or "global"),
                    url=url,
                    verdict=str(loop.get("verdict") or "allow"),
                    decided_by="ai",
                )
                if loop.get("verdict") == "allow":
                    clf._timing_emit(_timing, "rbi_session_no_loop", url=url, mongo_background_scheduled=True)
                    return {
                        "verdict": "allow",
                        "score": final_score,
                        "reason": "rbi_session_no_loop",
                        "via": "rbi_session",
                    }
            clf._timing_mark(_timing, "before_rbi_availability")
            if not await clf.is_rbi_available():
                swg_rbi_unreachable_total.inc()
                clf._timing_emit(_timing, "rbi_isolation_unavailable", url=url, mongo_background_scheduled=True)
                payload = {
                    "verdict": "block",
                    "score": final_score,
                    "reason": "rbi_isolation_unavailable",
                    "cacheable": False,
                    "degraded": True,
                    "decided_by": "degraded",
                }
                return ai_only_verdict(payload, url=url, identity=identity, jwt_raw=classify_request.jwt_token)
            clf._timing_mark(_timing, "after_rbi_availability")

            tenant = (identity.tenant_id or "global").strip() or "global"
            handoff = await rbi_service.begin_saas_rbi_launch(
                url=url,
                user_id=user_id or "anonymous",
                tenant_id=tenant,
                client_ip=peer_ip,
                decided_by="ai",
            )
            session_url = handoff.get("redirect_url") or (
                handoff.get("connect_url")
                if handoff.get("status") in ("ok", "reuse", "preparing")
                else None
            )
            clf._timing_mark(_timing, "after_create_rbi_session")
            clf._timing_emit(_timing, "rbi", url=url, mongo_background_scheduled=True)
            if not session_url:
                payload = {
                    "verdict": "block",
                    "score": final_score,
                    "reason": "rbi_isolation_unavailable",
                    "cacheable": False,
                    "degraded": True,
                    "decided_by": "degraded",
                }
                return ai_only_verdict(payload, url=url, identity=identity, jwt_raw=classify_request.jwt_token)
            out = {"verdict": "rbi", "score": final_score, "redirect_url": session_url}
            if handoff.get("preparing_html"):
                out["block_html"] = handoff["preparing_html"]
            return out
        clf._timing_emit(_timing, verdict, url=url, mongo_background_scheduled=True)
        payload: dict = {"verdict": verdict, "score": final_score}
        if verdict in ("block", "warn"):
            payload = ai_only_verdict(payload, url=url, identity=identity, jwt_raw=classify_request.jwt_token)
        return payload
