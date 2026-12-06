"""A member's request reaches the staff login through two modules, and nothing else (Phase P).

The member login is refused who filed what, and every table that would say it
(``db.grants.MEMBER_GRANTS``). That refusal is only as good as the member
path's inability to open the other login: a staff session opened anywhere a
member's request runs reads all of it, whatever the grants say. So the names
that open a staff session -- the staff engine, its sessionmaker, the
background session scope -- are imported only where this file says, each with
the reason it is safe. ``services.member_staff_reads``,
``services.member_staff_writes`` and ``services.attribution`` are the ones a
member's request goes through, each function keyed on the caller's
organisation; ``auth.staff_auth`` is where every request is authenticated,
keyed on what it presented.

A module's private helper that opens one (``documents._staff``,
``member_staff_reads._reader``) is an entry point too: imported elsewhere, it
hands a staff session to a module this list never reviewed, and the
one-door guarantee would hold only by convention. Public functions are not:
each answers one question keyed on its caller, which is what admitting their
module meant.

Parsed, not grepped: a docstring that names ``get_sessionmaker`` is not an
import of it.
"""

from __future__ import annotations

import ast
from collections.abc import Iterator
from pathlib import Path
from typing import Final

SOURCE: Final = Path(__file__).resolve().parents[2] / "src" / "aivs_server"
ENGINE_MODULE: Final = "aivs_server.db.engine"

#: Whatever opens a session on the staff login.
STAFF_ENTRY_POINTS: Final = frozenset(
    {"get_engine", "get_sessionmaker", "get_session", "session_scope", "_engine", "_sessionmaker"}
)

#: The modules that may name one, and why each is safe.
ALLOWED: Final[dict[str, str]] = {
    "main.py": "the lifespan and the background jobs, which serve no request",
    "bootstrap_operator.py": "a command-line tool",
    "rewrap_secrets.py": "a command-line tool",
    "rekey_attribution.py": "a command-line tool",
    "auth/staff_auth.py": (
        "authentication, keyed only on what the request presented: a token, an email with"
        " its certificate's organisation, a signed identity, a certificate the caller manages,"
        " the member directory's token for the people its issuer linked"
    ),
    "auth/deps.py": (
        "binds each request to the login its caller is entitled to (policy.uses_staff_database)"
    ),
    "api/meta.py": (
        "readiness asks the staff connection its own role, and /metrics counts the "
        "work waiting; neither returns a row"
    ),
    "services/attribution.py": "submissions_filed_by: a member's own filings, keyed on its org",
    "services/member_staff_writes.py": (
        "a member's own organisation's status and settings, keyed on its org"
    ),
    "services/documents.py": (
        "a document's reads and writes, each decided by the caller's own grant on it"
    ),
    "services/member_staff_reads.py": (
        "a member's own rows in tables its login may only write, keyed on its org"
    ),
    "services/proposals.py": (
        "a proposal's filing, reads and decisions, each keyed on the caller's own filing"
        " or on its own owner token for the target"
    ),
}


def _names_from(tree: ast.AST, module: str, entry_points: frozenset[str]) -> Iterator[str]:
    """Every one of ``entry_points`` the module imports from, or reads off, ``module``."""
    package, _, leaf = module.rpartition(".")
    aliases = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == module:
            yield from (alias.name for alias in node.names if alias.name in entry_points)
        if isinstance(node, ast.ImportFrom) and node.module == package:
            aliases |= {alias.asname or alias.name for alias in node.names if alias.name == leaf}
        if isinstance(node, ast.Import):
            aliases |= {alias.asname or alias.name for alias in node.names if alias.name == module}
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Attribute)
            and node.attr in entry_points
            and isinstance(node.value, ast.Name)
            and node.value.id in aliases
        ):
            yield node.attr


def _names_from_engine(tree: ast.AST) -> Iterator[str]:
    """Every staff entry point the module imports from, or reads off, ``db.engine``."""
    return _names_from(tree, ENGINE_MODULE, STAFF_ENTRY_POINTS)


def _module_name(path: Path) -> str:
    return "aivs_server." + path.relative_to(SOURCE).with_suffix("").as_posix().replace("/", ".")


def _private_openers(sources: dict[Path, ast.AST]) -> dict[str, frozenset[str]]:
    """Each module's private functions whose own body uses a staff entry point."""
    openers: dict[str, frozenset[str]] = {}
    for path, tree in sources.items():
        local = _local_entry_names(tree)
        names = frozenset(
            node.name
            for node in ast.iter_child_nodes(tree)
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
            and node.name.startswith("_")
            and _uses(node, local)
        )
        if names:
            openers[_module_name(path)] = names
    return openers


def _local_entry_names(tree: ast.AST) -> tuple[set[str], set[str]]:
    """The names a module binds to staff entry points, and to ``db.engine`` itself."""
    bound: set[str] = set()
    engine_aliases: set[str] = set()
    for node in ast.iter_child_nodes(tree):
        if isinstance(node, ast.ImportFrom) and node.module == ENGINE_MODULE:
            bound |= {a.asname or a.name for a in node.names if a.name in STAFF_ENTRY_POINTS}
        if isinstance(node, ast.ImportFrom) and node.module == "aivs_server.db":
            engine_aliases |= {a.asname or a.name for a in node.names if a.name == "engine"}
        if isinstance(node, ast.Import):
            engine_aliases |= {a.asname or a.name for a in node.names if a.name == ENGINE_MODULE}
    return bound, engine_aliases


def _uses(function: ast.AST, local: tuple[set[str], set[str]]) -> bool:
    """Whether ``function``'s own body names one of the module's staff entry points."""
    bound, engine_aliases = local
    for node in ast.walk(function):
        if isinstance(node, ast.Name) and node.id in bound:
            return True
        if (
            isinstance(node, ast.Attribute)
            and node.attr in STAFF_ENTRY_POINTS
            and isinstance(node.value, ast.Name)
            and node.value.id in engine_aliases
        ):
            return True
    return False


def _reaching_modules() -> dict[str, set[str]]:
    sources = {
        path: ast.parse(path.read_text(encoding="utf-8")) for path in sorted(SOURCE.rglob("*.py"))
    }
    openers = _private_openers(sources)
    found: dict[str, set[str]] = {}
    for path, tree in sources.items():
        names = set(_names_from_engine(tree))
        for module, helpers in openers.items():
            if module != _module_name(path):
                names |= {f"{module}.{name}" for name in _names_from(tree, module, helpers)}
        if names:
            found[path.relative_to(SOURCE).as_posix()] = names
    return found


def test_only_the_named_modules_can_open_the_staff_login():
    unexplained = {
        module: sorted(names)
        for module, names in _reaching_modules().items()
        if module not in ALLOWED
    }
    assert unexplained == {}, (
        "a module that can open a staff session, which a member's request might reach; "
        "read it through services/member_staff_reads.py, keyed on the caller's organisation, "
        "or say here why it is safe"
    )


def test_every_allowed_module_still_opens_one():
    """An entry no longer needed is a hole left open for the next module to use."""
    assert set(_reaching_modules()) == set(ALLOWED)


def test_an_import_from_another_spelling_is_caught():
    """The scan is only as good as the spellings it knows; each is proved to be seen."""
    spellings = (
        "from aivs_server.db.engine import get_sessionmaker",
        "from aivs_server.db import engine\nengine.session_scope()",
        "import aivs_server.db.engine as e\ne._sessionmaker",
    )
    for source in spellings:
        assert set(_names_from_engine(ast.parse(source))), source


def test_a_private_helper_that_opens_the_staff_login_is_an_entry_point():
    """documents._staff hands out a staff session; a module importing it opens one."""
    sources = {
        path: ast.parse(path.read_text(encoding="utf-8")) for path in sorted(SOURCE.rglob("*.py"))
    }
    openers = _private_openers(sources)
    assert "_staff" in openers.get("aivs_server.services.documents", frozenset())
    documents = "aivs_server.services.documents"
    spellings = (
        "from aivs_server.services.documents import _staff",
        "from aivs_server.services import documents\ndocuments._staff(session, ctx)",
        "import aivs_server.services.documents as d\nd._staff",
    )
    for source in spellings:
        assert set(_names_from(ast.parse(source), documents, openers[documents])), source
    public = "from aivs_server.services.documents import read_document"
    assert not set(_names_from(ast.parse(public), documents, openers[documents]))
