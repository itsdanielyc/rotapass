"""Layering: rotapass.crypto (pure crypto) must not import rotapass.service."""

from __future__ import annotations

import ast
from pathlib import Path

import rotapass.crypto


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
