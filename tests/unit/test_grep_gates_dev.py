"""Developer tests for scripts/grep_gates.sh (T-009; V-2 regression)."""

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
BASH = shutil.which("bash")

pytestmark = pytest.mark.skipif(BASH is None, reason="bash not available")


def _run(tree: Path) -> subprocess.CompletedProcess[str]:
    assert BASH is not None
    return subprocess.run(  # noqa: S603 - fixed script path, no shell
        [BASH, str(tree / "scripts" / "grep_gates.sh")],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    shutil.copytree(ROOT / "scripts", tmp_path / "scripts")
    shutil.copytree(ROOT / "src", tmp_path / "src", ignore=shutil.ignore_patterns("__pycache__"))
    (tmp_path / "tests").mkdir()
    return tmp_path


def test_repository_passes() -> None:
    result = _run(ROOT)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    ("code", "rule"),
    [
        ('p = SafePath("/access/users", tok)\n', "SR-05"),
        ("p = SafePath.__new__(SafePath, '/x', SafePath._TOKEN)\n", "SR-05"),
        ('u = f"/nodes/{node}/status"\n', "SR-05"),
        ('u = "/nodes/" + node\n', "SR-05"),
        ("s.get_secret_value()\n", "SR-20"),
        ("import subprocess\n", "SR-03"),
        ("c = Client(verify=False)\n", "SR-26"),
        ("ctx.check_hostname = False\n", "SR-26"),
        ('print("x")\n', "SR-34"),
        ('sys.stdout.write("x")\n', "SR-34"),
        ("h = logging.StreamHandler(sys.stdout)\n", "SR-34"),
        ("import httpx\n", "D-03"),
        ("import pickle\n", "SEC-CODING"),
        ('eval("1")\n', "SEC-CODING"),
        # G-1
        ("f = s._secret_value\n", "G-1"),
        ("f = getattr(s, 'get_secret_value')\n", "G-1"),
        ("x = auth._unwrap(token)\n", "G-1"),
        ("from proxmox_mcp.auth import _unwrap\n", "G-1"),
        # G-2
        ("p = await asyncio.create_subprocess_exec('x')\n", "G-2"),
        ("p = await asyncio.create_subprocess_shell('x')\n", "G-2"),
        ("import multiprocessing\n", "G-2"),
        ("from concurrent.futures import ProcessPoolExecutor\n", "G-2"),
        ("import ctypes\n", "G-2"),
        # G-3
        ("from urllib.parse import urljoin\n", "G-3"),
        ("import posixpath\n", "G-3"),
        ("from pathlib import PurePosixPath\n", "G-3"),
        # G-4
        ("r = object.__new__(PreparedRequest)\n", "G-4"),
        ("builtins.eval('1')\n", "G-4"),
        ("import importlib.util\n", "G-4"),
        ("import runpy\n", "G-4"),
        # G-5
        ("ctx.verify_mode = ssl.CERT_OPTIONAL\n", "G-5"),
        ("ctx.check_hostname = 0\n", "G-5"),
        ("c = Client(trust_env=1)\n", "G-5"),
        ("c = Client(follow_redirects=1)\n", "G-5"),
        ("ctx.verify_mode = mode\n", "G-5"),
        ("ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN\n", "G-5"),
        ("ctx = ssl.create_default_context()\n", "G-5"),
        ("ctx.load_default_certs()\n", "G-5"),
        ("ctx.set_default_verify_paths()\n", "G-5"),
        # G-6
        ("f = open(1, 'w')\n", "G-6"),
        ("f = os.fdopen(1, 'w')\n", "G-6"),
        ("f = Path('/dev/stdout')\n", "G-6"),
        # D-03 structural
        ("import httpx2\n", "D-03"),
        ("from httpx2 import AsyncClient\n", "D-03"),
        # OB-1
        ("M.model_rebuild(force=True)\n", "OB-1"),
        ("M.model_fields['x'] = f\n", "OB-1"),
        ("M.model_config['extra'] = 'allow'\n", "OB-1"),
    ],
)
def test_planted_violation_fails(tree: Path, code: str, rule: str) -> None:
    (tree / "src" / "proxmox_mcp" / "zz_planted.py").write_text(code, encoding="utf-8")
    result = _run(tree)
    assert result.returncode == 1
    reported = [ln for ln in result.stderr.splitlines() if ln.startswith(f"{rule}:")]
    assert reported, result.stderr
    assert "zz_planted.py" in result.stderr, result.stderr


def _flagged(result: subprocess.CompletedProcess[str], name: str) -> bool:
    return name in result.stderr


@pytest.mark.parametrize(
    ("module", "code"),
    [
        ("client.py", "import httpx2\nfrom httpx2 import URL\n"),
        (
            "tls.py",
            "ctx.verify_mode = ssl.CERT_REQUIRED\n"
            "ctx.verify_flags &= ~ssl.VERIFY_X509_PARTIAL_CHAIN\n"
            "ctx = ssl.create_default_context()\n",
        ),
        ("zz_ok.py", '"""Never call ``object.__new__`` on a request."""\n'),
        ("zz_ok.py", "n = open(10, 'w')\nlog = logging.getLogger('httpx2')\n"),
    ],
)
def test_allowed_uses_are_not_flagged(tree: Path, module: str, code: str) -> None:
    (tree / "src" / "proxmox_mcp" / module).write_text(code, encoding="utf-8")
    result = _run(tree)
    assert not _flagged(result, f"proxmox_mcp/{module}:"), result.stderr


def test_get_secret_value_count_is_exact(tree: Path) -> None:
    auth = tree / "src" / "proxmox_mcp" / "auth.py"
    auth.write_text(auth.read_text(encoding="utf-8") + "\n# get_secret_value\n", encoding="utf-8")
    result = _run(tree)
    assert result.returncode == 1
    assert "G-1: expected exactly one" in result.stderr


def test_names_ending_in_token_are_not_safepath_tokens(tree: Path) -> None:
    (tree / "src" / "proxmox_mcp" / "zz_ok.py").write_text(
        "ROOT_TOKEN = 1\nx = Kind.ROOT_TOKEN\n", encoding="utf-8"
    )
    assert not _flagged(_run(tree), "zz_ok.py")


def test_comparing_against_stdout_is_allowed(tree: Path) -> None:
    (tree / "src" / "proxmox_mcp" / "zz_ok.py").write_text(
        "ok = stream is sys.stdout\n", encoding="utf-8"
    )
    assert not _flagged(_run(tree), "zz_ok.py")


@pytest.mark.parametrize(
    ("module", "code", "flagged"),
    [
        ("cli/emit.py", "sys.stdout.write(text)\n", False),
        ("cli/emit.py", "print(text)\n", True),  # the exception is for sys.stdout only
        ("cli/emit.py", "os.write(1, data)\n", True),
        ("cli/__init__.py", "sys.stdout.write(text)\n", True),  # one file, not the package
        ("emit.py", "sys.stdout.write(text)\n", True),
        # T192-1: in emit.py too, only sys.stdout.write( itself.
        ("cli/emit.py", "sys.stdout.flush()\n", False),
        ("cli/emit.py", "sys.__stdout__.write(text)\n", True),
        ("cli/emit.py", "sys.stdout.buffer.write(data)\n", True),
        ("cli/emit.py", "os.write(sys.stdout.fileno(), data)\n", True),
        ("cli/emit.py", "sys.stdout.writelines(lines)\n", True),
    ],
)
def test_emit_is_the_only_stdout_exception(
    tree: Path, module: str, code: str, flagged: bool
) -> None:
    (tree / "src" / "proxmox_mcp" / module).write_text(code, encoding="utf-8")
    result = _run(tree)
    assert _flagged(result, f"proxmox_mcp/{module}:") is flagged, result.stderr


@pytest.mark.parametrize(
    "code",
    [
        "from proxmox_mcp import cli\n",
        "from proxmox_mcp import server, cli as operator\n",
        "from proxmox_mcp import (\n    server,\n    cli,\n)\n",
        "from proxmox_mcp.cli.emit import emit\n",
        "from proxmox_mcp.cli import main\n",
        "import proxmox_mcp.cli\n",
        "from . import cli\n",
        "from .cli.emit import emit\n",
        "from ..cli import emit\n",
    ],
)
@pytest.mark.parametrize("module", ["zz_planted.py", "tools/zz_planted.py"])
def test_the_server_may_not_import_the_command_line(tree: Path, module: str, code: str) -> None:
    (tree / "src" / "proxmox_mcp" / module).write_text(code, encoding="utf-8")
    result = _run(tree)
    assert result.returncode == 1
    assert any(line.startswith("SR-43:") for line in result.stderr.splitlines()), result.stderr
    assert f"proxmox_mcp/{module}:" in result.stderr


@pytest.mark.parametrize(
    ("module", "code"),
    [
        ("cli/zz_ok.py", "from proxmox_mcp.cli.emit import emit\n"),
        ("zz_ok.py", "from proxmox_mcp import client\nfrom proxmox_mcp.client import X\n"),
    ],
)
def test_allowed_command_line_imports(tree: Path, module: str, code: str) -> None:
    (tree / "src" / "proxmox_mcp" / module).write_text(code, encoding="utf-8")
    result = _run(tree)
    assert not _flagged(result, f"proxmox_mcp/{module}:"), result.stderr
