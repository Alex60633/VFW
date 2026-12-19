"""Build the VFW zipapp and self-contained installer with Python 3.9+."""

import base64
import hashlib
from io import BytesIO
from pathlib import Path
import zipfile


def zipapp(root: Path) -> bytes:
    # Stored entries avoid output differences between zlib implementations.
    buf = BytesIO()
    buf.write(b"#!/usr/bin/python3 -I\n")
    modules = root / "vfwlib"
    if not (modules / "__init__.py").is_file() or modules.is_symlink():
        raise ValueError(f"missing or unsafe package directory {modules}")
    sources = [root / "__main__.py", *sorted(modules.glob("*.py"))]
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as archive:
        for src in sources:
            if src.is_symlink() or not src.is_file() or not src.stem.isidentifier():
                raise ValueError(f"missing or unsafe source {src}")
            name = src.relative_to(root).as_posix()
            text = src.read_text(encoding="utf-8")
            compile(text, name, "exec", dont_inherit=True)
            entry = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, text.encode("utf-8"))
    return buf.getvalue()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build(root: Path):
    app = zipapp(root)
    template = (root / "tools/installer.sh.in").read_text(encoding="utf-8")
    for key, value in (("@VFW_SHA256@", digest(app)),
                       ("@VFW_BASE64@", base64.encodebytes(app).decode("ascii").rstrip())):
        if template.count(key) != 1:
            raise ValueError(f"invalid template marker {key}")
        template = template.replace(key, value)
    dist = root / "dist"
    dist.mkdir(exist_ok=True)
    outputs = {"vfw": app, "install.sh": template.encode("utf-8")}
    checksums = "".join(f"{digest(data)}  {name}\n" for name, data in outputs.items())
    outputs["SHA256SUMS"] = checksums.encode("ascii")
    for name, data in outputs.items():
        path = dist / name
        if dist.is_symlink() or path.is_symlink():
            raise ValueError(f"unsafe output path {path}")
        path.write_bytes(data)
        path.chmod(0o644 if name == "SHA256SUMS" else 0o755)
    print(checksums, end="")


if __name__ == "__main__":
    build(Path(__file__).resolve().parent.parent)
