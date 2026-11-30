from pathlib import Path

from as_mcp_server import tools_access_write

ROOT = Path(__file__).resolve().parents[1]


def _paragraph(text: str, start: str) -> str:
    head = text.index(start)
    end = text.find("\n\n**", head)
    return text[head : end if end != -1 else len(text)]


def test_the_claude_desktop_paragraph_names_every_change_it_cannot_make() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    paragraph = _paragraph(readme, "**Claude Desktop.**")
    needs_a_person = (
        *tools_access_write.TOOLS,
        "reset_user_password",
        "reset_user_mfa",
        "warm_restart",
    )
    for tool in needs_a_person:
        assert f"`{tool}`" in paragraph, tool
    assert "OPENVPN_AS_APPROVAL=auto" in paragraph
    assert "Claude Code" in paragraph
    assert "Codex" in paragraph
    assert "Admin UI" in paragraph
