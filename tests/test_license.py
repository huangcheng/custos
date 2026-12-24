"""Package LICENSE copies must stay byte-identical to the repo root."""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
ROOT_LICENSE = REPO_ROOT / "LICENSE"
COPIES = (
    REPO_ROOT / "cli" / "LICENSE",
    REPO_ROOT / "console" / "LICENSE",
    REPO_ROOT / "mcp" / "LICENSE",
)


def test_package_license_copies_match_root() -> None:
    root = ROOT_LICENSE.read_bytes()
    assert root, "LICENSE is empty"
    for path in COPIES:
        assert path.read_bytes() == root, f"{path.relative_to(REPO_ROOT)} drifted from LICENSE"
