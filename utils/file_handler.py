"""Secure file management helpers for uploaded logs and generated reports."""

from __future__ import annotations

import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path

from werkzeug.datastructures import FileStorage
from werkzeug.utils import secure_filename


def ensure_directory(path: str | Path) -> Path:
    """Ensure a directory exists and return its resolved Path."""
    target = Path(path).resolve()
    target.mkdir(parents=True, exist_ok=True)
    return target


def resolve_safe_path(directory: str | Path, filename: str) -> Path:
    """Resolve a filename strictly inside the target directory, blocking traversal."""
    base_dir = Path(directory).resolve()
    candidate = (base_dir / Path(filename).name).resolve()
    if not candidate.is_relative_to(base_dir):
        raise ValueError(f"Unsafe file path detected: {filename}")
    return candidate


def build_stored_filename(original_filename: str) -> str:
    """Generate a collision-free storage filename preserving safe extension."""
    clean = secure_filename(Path(original_filename).name) or "application.log"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    token = uuid.uuid4().hex[:8]
    return f"{stamp}_{token}_{clean}"


def save_uploaded_file(
    file_storage: FileStorage,
    upload_folder: str | Path,
) -> tuple[str, str, Path, int]:
    """Save an uploaded FileStorage safely and return metadata."""
    dest_dir = ensure_directory(upload_folder)
    original_name = Path(file_storage.filename or "application.log").name
    stored_name = build_stored_filename(original_name)
    saved_path = resolve_safe_path(dest_dir, stored_name)

    file_storage.stream.seek(0)
    file_storage.save(str(saved_path))
    size_bytes = saved_path.stat().st_size
    return original_name, stored_name, saved_path, size_bytes


def copy_sample_to_uploads(
    sample_path: str | Path,
    upload_folder: str | Path,
) -> tuple[str, str, Path, int]:
    """Copy a built-in sample log into uploads for real end-to-end analysis."""
    src = Path(sample_path).resolve()
    dest_dir = ensure_directory(upload_folder)
    original_name = src.name
    stored_name = build_stored_filename(original_name)
    saved_path = resolve_safe_path(dest_dir, stored_name)
    shutil.copy2(src, saved_path)
    return original_name, stored_name, saved_path, saved_path.stat().st_size


def delete_managed_file(directory: str | Path, filename: str | None) -> bool:
    """Safely remove a managed file if it exists inside the allowed directory."""
    if not filename:
        return False
    try:
        target = resolve_safe_path(directory, filename)
    except ValueError:
        return False
    try:
        if target.is_file():
            target.unlink()
            return True
    except OSError:
        return False
    return False
