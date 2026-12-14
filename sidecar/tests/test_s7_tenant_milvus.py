"""S-7 Option 1: per-tenant Milvus insert/search plumbing (no live Milvus)."""

from types import SimpleNamespace

from sidecar.app import classifier_ml as ml


def test_safe_tenant_rejects_expr_injection() -> None:
    assert ml._safe_tenant("acme.bank") == "acme.bank"
    assert ml._safe_tenant('x" or true') == "global"
    assert ml._safe_tenant("") == "global"
    assert ml._safe_tenant(None) == "global"


def test_search_expr_is_tenant_scoped(monkeypatch) -> None:
    captured = {}

    class FakeCol:
        schema = SimpleNamespace(fields=[SimpleNamespace(name="tenant_id")])

        def search(self, **kwargs):
            captured.update(kwargs)
            return []

    monkeypatch.setattr(ml, "milvus_collection", FakeCol())

    async def _ensure():
        return None

    monkeypatch.setattr(ml, "ensure_milvus", _ensure)
    import asyncio
    import numpy as np

    asyncio.run(ml.milvus_search_async(np.array([0.1], dtype=np.float32), tenant_id="tenant-a"))
    assert captured.get("expr") == 'tenant_id == "tenant-a"'


def test_insert_includes_tenant_column(monkeypatch) -> None:
    rows = []

    class FakeCol:
        schema = SimpleNamespace(fields=[SimpleNamespace(name="tenant_id")])

        def insert(self, data):
            rows.append(data)

        def flush(self):
            return None

    monkeypatch.setattr(ml, "milvus_collection", FakeCol())
    monkeypatch.setattr(ml.config, "MILVUS_INSERTS_DISABLED", False)
    import asyncio
    import numpy as np

    asyncio.run(ml.milvus_insert_async(np.array([0.1], dtype=np.float32), "phishing", tenant_id="tenant-b"))
    assert rows and rows[0][3] == ["tenant-b"]
