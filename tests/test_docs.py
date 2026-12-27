"""The reference stays a reference: disclaimers, fictional data, and documented paths."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

from pam_patterns.endpoints import CCP_GET_DOC, OAUTH_DOC, VERIFIED_ENDPOINTS, WINDOWS_LOGON_PATH

ROOT = Path(__file__).resolve().parents[1]


def _load_payroll():
    path = ROOT / "examples" / "sample_app" / "payroll_job.py"
    spec = importlib.util.spec_from_file_location("payroll_job", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _assert_diagram(markdown: str, *, png: str, source: str, prefix: str) -> None:
    assert f"]({prefix}{png})" in markdown
    assert f"]({prefix}{source})" in markdown
    assert (ROOT / "docs" / "diagrams" / png).is_file()
    assert (ROOT / "docs" / "diagrams" / source).is_file()
    drawio = (ROOT / "docs" / "diagrams" / source).read_text(encoding="utf-8")
    assert "shape=mxgraph." in drawio
    assert "http://" not in drawio
    assert "https://" not in drawio


def test_readme_states_the_demo_boundary() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    lowered = readme.lower()
    assert "reference demo" in lowered
    assert "not a cyberark product" in lowered
    assert "not tied to any real environment" in lowered
    assert "```mermaid" not in readme
    _assert_diagram(
        readme,
        png="jit-safe-membership.png",
        source="jit-safe-membership.drawio",
        prefix="docs/diagrams/",
    )
    _assert_diagram(
        readme,
        png="component-architecture.png",
        source="component-architecture.drawio",
        prefix="docs/diagrams/",
    )


def test_assumptions_include_every_verified_endpoint() -> None:
    text = (ROOT / "docs" / "api-assumptions.md").read_text(encoding="utf-8")
    for _operation, _method, path, url in VERIFIED_ENDPOINTS:
        assert path in text, path
        assert url in text, url
    assert WINDOWS_LOGON_PATH in text
    assert OAUTH_DOC in text
    assert CCP_GET_DOC in text
    assert "12.1" in text
    assert "5 December 2026" in text


def test_design_docs_cover_jit_nist_and_diagrams() -> None:
    jit = (ROOT / "docs" / "jit-access.md").read_text(encoding="utf-8")
    nist = (ROOT / "docs" / "nist-sp-800-53.md").read_text(encoding="utf-8")
    architecture = (ROOT / "docs" / "architecture.md").read_text(encoding="utf-8")
    assert "membershipExpirationDate" in jit
    assert "```mermaid" not in jit
    _assert_diagram(
        jit,
        png="jit-access-sequence.png",
        source="jit-access-sequence.drawio",
        prefix="diagrams/",
    )
    for control in ("AC-2", "AC-2(2)", "AC-6", "AC-6(5)", "IA-5", "IA-5(7)", "AU-12", "SC-8"):
        assert control in nist
    assert "Revision 5" in nist
    assert "not an authorization package" in nist
    assert "```mermaid" not in architecture
    for png, source in (
        ("architecture-layout.png", "architecture-layout.drawio"),
        ("workload-secret-retrieval.png", "workload-secret-retrieval.drawio"),
        ("bulk-onboarding.png", "bulk-onboarding.drawio"),
    ):
        _assert_diagram(architecture, png=png, source=source, prefix="diagrams/")


def test_ci_example_is_not_an_enabled_workflow() -> None:
    workflows = list((ROOT / ".github" / "workflows").glob("*.yml"))
    assert [path.name for path in workflows] == ["ci.yml"]
    example = (ROOT / "examples" / "ci" / "github-actions-conjur-jwt.yml").read_text(
        encoding="utf-8"
    )
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "Reference only" in example
    assert "::add-mask::" in example
    assert "set +x" in example
    assert "authn-jwt" in example
    assert "AIMWebService" not in ci
    assert "contents: read" in ci


def test_sample_job_does_not_embed_or_return_the_secret() -> None:
    source = (ROOT / "examples" / "sample_app" / "payroll_job.py").read_text(encoding="utf-8")
    assert "not-a-real-secret" not in source
    assert 'password = "' not in source
    payroll = _load_payroll()

    class FakeProvider:
        name = "fake"

        def get(self, secret_name: str) -> str:
            assert secret_name == "payroll-db"
            return "not-a-real-secret"

    result = payroll.run(
        FakeProvider(),
        user="payroll_svc",
        host="db-payroll.lab.example",
        database="payroll",
        secret_name="payroll-db",
    )
    rendered = json.dumps(result)
    assert "not-a-real-secret" not in rendered
    assert result["secretPresent"] is True
    assert result["passwordEmbeddedInSource"] is False
    assert result["publicDsn"] == "postgresql://payroll_svc@db-payroll.lab.example/payroll"
