"""Deterministic Slack-report -> MDX body conversion. Pure: no LLM, no git."""
from cybersauce.pipeline import mdx_body


def test_section_header_becomes_h2_with_emoji():
    report = "🔓 *CVEs & KEV*\n`CVE-2026-1` — CVSS 9.9 — bad bug"
    out = mdx_body.render_body(report)
    assert "## 🔓 CVEs & KEV" in out


def test_drops_digest_header_and_monitoring_lines():
    report = (
        "🔐 *CyberSauce Intel — Aug 15, 2026 — 8:00 AM PDT*\n"
        "_Monitoring 60 sources_\n"
        "\n"
        "🔓 *CVEs & KEV*\n"
        "`CVE-2026-1` — CVSS 9.9 — bad bug"
    )
    out = mdx_body.render_body(report)
    assert "CyberSauce Intel" not in out
    assert "Monitoring" not in out


def test_roundup_line_link_token_converted_and_listed():
    report = (
        "🔓 *CVEs & KEV*\n"
        "<https://cve.example.com/CVE-2026-1|CVE-2026-1> — Acme Widget — CVSS 9.9 — heap overflow [KEV]"
    )
    out = mdx_body.render_body(report)
    assert "- [CVE-2026-1](https://cve.example.com/CVE-2026-1) — Acme Widget — CVSS 9.9 — heap overflow [KEV]" in out


def test_rolled_up_vendor_line_bold_converted():
    report = "🔓 *CVEs & KEV*\n*Acme*: 5 CVEs (worst 9.8, 2 in KEV)"
    out = mdx_body.render_body(report)
    assert "- **Acme**: 5 CVEs (worst 9.8, 2 in KEV)" in out


def test_body_lt_from_entity_is_mdx_escaped():
    # escape_mrkdwn rendered "<" as "&lt;" in the report; MDX needs "\<".
    report = "🔓 *CVEs & KEV*\n`CVE-2026-2` — CVSS 7.1 — affects marimo &lt; 0.23.15"
    out = mdx_body.render_body(report)
    assert r"marimo \< 0.23.15" in out


def test_convert_inline_bold_and_link():
    assert mdx_body._convert_inline("*Acme* <https://x.example/a|site>") == "**Acme** [site](https://x.example/a)"
