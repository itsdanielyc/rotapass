"""Layering: rotapass.crypto (pure crypto) must not import rotapass.service,
and rotapass.service must not import underscore (private) names from
rotapass.crypto."""

from __future__ import annotations

import ast
from pathlib import Path

import rotapass.crypto
import rotapass.service


def test_crypto_does_not_import_service():
    crypto_dir = Path(rotapass.crypto.__file__).parent
    files = sorted(crypto_dir.rglob("*.py"))
    assert len(files) >= 4  # __init__, scheme, hashing, mrcv (at least)
    offenders = []
    for path in files:
        rel = path.relative_to(crypto_dir)
        package = "rotapass.crypto"
        if len(rel.parts) > 1:
            package += "." + ".".join(rel.parts[:-1])
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            modules = []
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    parts = package.split(".")[: len(package.split(".")) - node.level + 1]
                    if node.module:
                        parts += node.module.split(".")
                    modules = [".".join(parts)]
                elif node.module:
                    modules = [node.module]
            for module in modules:
                if module == "rotapass.service" or module.startswith("rotapass.service."):
                    offenders.append(f"{rel}: imports {module}")
    assert not offenders, "crypto imports service:\n" + "\n".join(offenders)

    # Reverse guard for privates: service modules use only the public
    # crypto API (e.g. validate_token_chain, not _token_links).  An entry
    # here needs a justification, and stale entries fail too.
    allowed_private_imports: dict[tuple[str, str], str] = {
        # (service module, imported name) -> why it must stay private
    }
    service_dir = Path(rotapass.service.__file__).parent
    offenders = []
    seen_allowed: set[tuple[str, str]] = set()
    for path in sorted(service_dir.rglob("*.py")):
        rel = path.relative_to(service_dir)
        package = "rotapass.service"
        if len(rel.parts) > 1:
            package += "." + ".".join(rel.parts[:-1])
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.ImportFrom):
                continue
            if node.level:
                parts = package.split(".")[: len(package.split(".")) - node.level + 1]
                if node.module:
                    parts += node.module.split(".")
                module = ".".join(parts)
            elif node.module:
                module = node.module
            else:
                continue
            if module != "rotapass.crypto" and not module.startswith("rotapass.crypto."):
                continue
            for alias in node.names:
                if not alias.name.startswith("_"):
                    continue
                key = (str(rel), alias.name)
                if key in allowed_private_imports:
                    seen_allowed.add(key)
                else:
                    offenders.append(f"{rel}: imports private {alias.name} from {module}")
    offenders += [
        f"{module}: stale allowlist entry for private {name}"
        for module, name in sorted(set(allowed_private_imports) - seen_allowed)
    ]
    assert not offenders, "service imports private crypto names:\n" + "\n".join(offenders)
