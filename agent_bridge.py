import fnmatch
import hashlib
import json
import logging
import os
import platform
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import traceback
import uuid
from collections import deque
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Callable, Dict, List, Literal, Optional

import uvicorn
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request, Response, Security, status
from fastapi.routing import APIRoute
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

def _load_dotenv(env_path: Path) -> None:
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key:
            os.environ.setdefault(key, val)


_load_dotenv(Path(__file__).resolve().parent / ".env")

# =============================================================================
# Configuration (override via environment variables)
# =============================================================================

WORKSPACE_ROOT = Path(os.environ.get("AGENT_WORKSPACE", "./workspace")).resolve()
LOG_DIR = Path(os.environ.get("AGENT_LOG_DIR", "./logs")).resolve()
API_KEY = os.environ.get("AGENT_API_KEY", "")
HOST = os.environ.get("AGENT_HOST", "127.0.0.1")
PORT = int(os.environ.get("AGENT_PORT", "8787"))
MAX_READ_BYTES = int(os.environ.get("AGENT_MAX_READ_BYTES", str(2 * 1024 * 1024)))  # 2 MB
MAX_OUTPUT_CHARS = int(os.environ.get("AGENT_MAX_OUTPUT_CHARS", "60000"))
DEFAULT_CMD_TIMEOUT = int(os.environ.get("AGENT_DEFAULT_TIMEOUT", "60"))
MAX_CMD_TIMEOUT = int(os.environ.get("AGENT_MAX_TIMEOUT", "600"))
EXPOSE_PUBLIC_DOCS = os.environ.get("AGENT_PUBLIC_DOCS", "false").lower() == "true"

DEFAULT_IGNORES = {
    ".git",
    ".agent_trash",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".pytest_cache",
    ".mypy_cache",
    "dist",
    "build",
    ".next",
    "target",
}

DANGEROUS_CMD_PATTERNS = [
    r"(?i)\bformat\s+[a-z]:",
    r"(?i)\brm\s+-rf\s+/\s*$",
    r"(?i)\brd\s+/s\s+/q\s+[a-z]:\\",
    r"(?i)\bdel\s+/[a-z]*\s+[a-z]:\\windows",
    r"(?i)\bshutdown\b",
    r"(?i)\brestart-computer\b",
    r"(?i)\bstop-computer\b",
]

WORKSPACE_ROOT.mkdir(parents=True, exist_ok=True)
LOG_DIR.mkdir(parents=True, exist_ok=True)
(LOG_DIR / "procs").mkdir(parents=True, exist_ok=True)

if not API_KEY:
    API_KEY = secrets.token_urlsafe(32)
    print(f"\n[WARN] AGENT_API_KEY not set. Generated ephemeral key for this session:\n{API_KEY}\n")


# =============================================================================
# On-Device Audit Logging
# =============================================================================

AUDIT_JSONL_PATH = LOG_DIR / "audit.jsonl"
ACTIVITY_LOG_PATH = LOG_DIR / "activity.log"

_log_lock = threading.Lock()


def _build_rotating_logger(name: str, file_path: Path) -> logging.Logger:
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    if not logger.handlers:
        handler = RotatingFileHandler(
            file_path,
            maxBytes=10 * 1024 * 1024,  # 10 MB per file
            backupCount=5,
            encoding="utf-8",
        )
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
    return logger


_jsonl_logger = _build_rotating_logger("agent_audit_jsonl", AUDIT_JSONL_PATH)
_activity_logger = _build_rotating_logger("agent_activity_text", ACTIVITY_LOG_PATH)

SENSITIVE_KEY_RE = re.compile(r"(password|secret|token|api[_-]?key|authorization|credential)", re.IGNORECASE)


def _sanitize_for_log(obj: Any, max_str: int = 400) -> Any:
    if isinstance(obj, dict):
        cleaned = {}
        for k, v in obj.items():
            if SENSITIVE_KEY_RE.search(str(k)):
                cleaned[k] = "[REDACTED]"
            else:
                cleaned[k] = _sanitize_for_log(v, max_str=max_str)
        return cleaned
    if isinstance(obj, list):
        if len(obj) > 25:
            return [_sanitize_for_log(x, max_str) for x in obj[:25]] + [f"... ({len(obj) - 25} more items)"]
        return [_sanitize_for_log(x, max_str) for x in obj]
    if isinstance(obj, str):
        if len(obj) > max_str:
            digest = hashlib.sha256(obj.encode("utf-8", errors="replace")).hexdigest()[:12]
            return f"{obj[:max_str]}... [truncated len={len(obj)} sha256={digest}]"
        return obj
    return obj


def write_audit_event(entry: Dict[str, Any]) -> None:
    line_json = json.dumps(entry, ensure_ascii=False, default=str)
    ts = entry.get("timestamp", "")
    req_id = entry.get("request_id", "")[:8]
    method = entry.get("method", "")
    path = entry.get("path", "")
    code = entry.get("status_code", 0)
    dur = entry.get("duration_ms", 0)
    err = f" ERROR={entry['error']}" if entry.get("error") else ""
    summary = f"{ts} [{req_id}] {method} {path} -> {code} ({dur}ms){err}"

    with _log_lock:
        _jsonl_logger.info(line_json)
        _activity_logger.info(summary)


class AuditLoggingRoute(APIRoute):
    """Custom APIRoute that logs every endpoint invocation atomically to disk."""

    def get_route_handler(self) -> Callable:
        original_route_handler = super().get_route_handler()

        async def custom_route_handler(request: Request) -> Response:
            request_id = uuid.uuid4().hex
            start = time.perf_counter()
            ts = datetime.now(timezone.utc).isoformat()
            client_ip = request.client.host if request.client else "unknown"

            # Capture raw request payload safely before handler executes
            raw_body = await request.body()
            parsed_body: Any = None
            if raw_body:
                try:
                    parsed_body = _sanitize_for_log(json.loads(raw_body.decode("utf-8", errors="replace")))
                except Exception:
                    parsed_body = f"<non-json body len={len(raw_body)}>"

            query_params = _sanitize_for_log(dict(request.query_params))
            status_code = 500
            error_msg: Optional[str] = None
            resp_preview: Any = None

            try:
                response = await original_route_handler(request)
                status_code = response.status_code
                if hasattr(response, "body") and response.body:
                    try:
                        resp_preview = _sanitize_for_log(
                            json.loads(response.body.decode("utf-8", errors="replace")),
                            max_str=250,
                        )
                    except Exception:
                        resp_preview = f"<binary/text response len={len(response.body)}>"
                response.headers["X-Request-ID"] = request_id
                return response
            except HTTPException as exc:
                status_code = exc.status_code
                error_msg = str(exc.detail)
                raise
            except Exception as exc:
                status_code = 500
                error_msg = f"{type(exc).__name__}: {exc}\n{traceback.format_exc(limit=5)}"
                raise
            finally:
                duration_ms = round((time.perf_counter() - start) * 1000, 2)
                write_audit_event(
                    {
                        "timestamp": ts,
                        "request_id": request_id,
                        "client_ip": client_ip,
                        "method": request.method,
                        "path": request.url.path,
                        "query": query_params,
                        "request_body": parsed_body,
                        "status_code": status_code,
                        "duration_ms": duration_ms,
                        "response_preview": resp_preview,
                        "error": error_msg,
                    }
                )

        return custom_route_handler


# =============================================================================
# Security & Path Sandbox Helpers
# =============================================================================

security_scheme = HTTPBearer(auto_error=False)


def verify_token(credentials: Optional[HTTPAuthorizationCredentials] = Security(security_scheme)) -> None:
    if credentials is None or not secrets.compare_digest(credentials.credentials, API_KEY):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing Bearer token.",
        )


def resolve_safe_path(relative_path: str = "", allow_root: bool = True) -> Path:
    """Resolve a path strictly inside WORKSPACE_ROOT and outside LOG_DIR."""
    cleaned = relative_path.strip().lstrip("/\\") if relative_path else ""
    if not cleaned:
        if not allow_root:
            raise HTTPException(status_code=400, detail="A non-empty path is required.")
        return WORKSPACE_ROOT

    candidate = (WORKSPACE_ROOT / cleaned).resolve()
    if not candidate.is_relative_to(WORKSPACE_ROOT):
        raise HTTPException(status_code=403, detail=f"Path escapes workspace root: {relative_path}")
    if candidate == LOG_DIR or candidate.is_relative_to(LOG_DIR):
        raise HTTPException(status_code=403, detail="Access to the audit log directory is forbidden.")
    return candidate


def rel_str(path: Path) -> str:
    try:
        return path.resolve().relative_to(WORKSPACE_ROOT).as_posix() or "."
    except ValueError:
        return str(path)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def truncate_output(text: str, limit: int = MAX_OUTPUT_CHARS) -> tuple[str, bool]:
    if len(text) <= limit:
        return text, False
    half = limit // 2
    omitted = len(text) - limit
    return (
        f"{text[:half]}\n\n... [TRUNCATED {omitted} CHARS] ...\n\n{text[-half:]}",
        True,
    )


def _check_dangerous_command(cmd: str) -> None:
    for pattern in DANGEROUS_CMD_PATTERNS:
        if re.search(pattern, cmd):
            raise HTTPException(
                status_code=403,
                detail=f"Command blocked by safety policy (matched pattern: {pattern}).",
            )


def _build_shell_args(command: str, shell_type: str) -> List[str]:
    is_win = platform.system().lower() == "windows"
    if shell_type == "auto":
        shell_type = "powershell" if is_win else "bash"

    if shell_type == "powershell":
        exe = shutil.which("pwsh") or shutil.which("powershell") or "powershell.exe"
        return [exe, "-NoProfile", "-NonInteractive", "-Command", command]
    if shell_type == "cmd":
        return ["cmd.exe", "/c", command]
    if shell_type == "bash":
        exe = shutil.which("bash") or "/bin/bash"
        return [exe, "-lc", command]
    raise HTTPException(status_code=400, detail=f"Unsupported shell: {shell_type}")


def _run_git(args: List[str], cwd: Path, timeout: int = 30) -> Dict[str, Any]:
    git_exe = shutil.which("git")
    if not git_exe:
        raise HTTPException(status_code=500, detail="git is not installed or not in PATH.")
    start = time.perf_counter()
    try:
        proc = subprocess.run(
            [git_exe, *args],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=408, detail=f"Git command timed out after {timeout}s.")
    stdout, out_trunc = truncate_output(proc.stdout)
    stderr, err_trunc = truncate_output(proc.stderr)
    return {
        "command": "git " + " ".join(args),
        "exit_code": proc.returncode,
        "stdout": stdout,
        "stderr": stderr,
        "truncated": out_trunc or err_trunc,
        "duration_ms": round((time.perf_counter() - start) * 1000, 2),
    }


# =============================================================================
# Background Process Manager
# =============================================================================

class ManagedProcess:
    def __init__(self, proc_id: str, command: str, cwd: str, process: subprocess.Popen, log_path: Path):
        self.proc_id = proc_id
        self.command = command
        self.cwd = cwd
        self.process = process
        self.log_path = log_path
        self.started_at = datetime.now(timezone.utc).isoformat()
        self.stopped_at: Optional[str] = None

    def status_dict(self) -> Dict[str, Any]:
        code = self.process.poll()
        if code is not None and self.stopped_at is None:
            self.stopped_at = datetime.now(timezone.utc).isoformat()
        return {
            "proc_id": self.proc_id,
            "pid": self.process.pid,
            "command": self.command,
            "cwd": self.cwd,
            "running": code is None,
            "exit_code": code,
            "started_at": self.started_at,
            "stopped_at": self.stopped_at,
            "log_file": self.log_path.name,
        }


_proc_lock = threading.Lock()
_managed_procs: Dict[str, ManagedProcess] = {}


def _terminate_process_tree(pid: int) -> None:
    if platform.system().lower() == "windows":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(pid)],
            capture_output=True,
            text=True,
        )
    else:
        import signal
        try:
            os.killpg(os.getpgid(pid), signal.SIGTERM)
        except ProcessLookupError:
            pass


# =============================================================================
# Pydantic Request Models
# =============================================================================

class GlobRequest(BaseModel):
    pattern: str = Field(..., description="Glob pattern relative to base_path, e.g. '**/*.py'")
    base_path: str = Field(default="", description="Subdirectory relative to workspace root")
    include_ignored: bool = False
    max_results: int = Field(default=500, ge=1, le=5000)


class ReadFileRequest(BaseModel):
    path: str
    start_line: int = Field(default=1, ge=1)
    end_line: Optional[int] = Field(default=None, ge=1)
    with_line_numbers: bool = True


class WriteFileRequest(BaseModel):
    path: str
    content: str
    create_dirs: bool = True
    expected_sha256: Optional[str] = Field(
        default=None,
        description="Optional optimistic lock; fails with 409 if current file hash differs.",
    )


class PatchEdit(BaseModel):
    old_text: str = Field(..., min_length=1)
    new_text: str
    replace_all: bool = False


class PatchFileRequest(BaseModel):
    path: str
    edits: List[PatchEdit] = Field(..., min_length=1)
    expected_sha256: Optional[str] = None


class MkdirRequest(BaseModel):
    path: str


class MoveCopyRequest(BaseModel):
    source: str
    destination: str
    overwrite: bool = False


class DeleteRequest(BaseModel):
    path: str
    permanent: bool = Field(
        default=False,
        description="False moves the target into .agent_trash/; True permanently deletes it.",
    )


class GrepRequest(BaseModel):
    query: str = Field(..., min_length=1)
    path: str = ""
    is_regex: bool = False
    case_sensitive: bool = False
    file_glob: Optional[str] = None
    context_lines: int = Field(default=0, ge=0, le=10)
    max_matches: int = Field(default=200, ge=1, le=2000)


class ExecRunRequest(BaseModel):
    command: str = Field(..., min_length=1)
    cwd: str = ""
    shell: Literal["auto", "powershell", "cmd", "bash"] = "auto"
    timeout: int = Field(default=DEFAULT_CMD_TIMEOUT, ge=1, le=MAX_CMD_TIMEOUT)
    env: Optional[Dict[str, str]] = None


class ProcStartRequest(BaseModel):
    command: str = Field(..., min_length=1)
    cwd: str = ""
    shell: Literal["auto", "powershell", "cmd", "bash"] = "auto"
    env: Optional[Dict[str, str]] = None


class GitBaseRequest(BaseModel):
    repo_path: str = ""


class GitDiffRequest(GitBaseRequest):
    staged: bool = False
    target: Optional[str] = Field(default=None, description="Optional commit/branch ref or file path")


class GitLogRequest(GitBaseRequest):
    limit: int = Field(default=15, ge=1, le=100)


class GitBranchRequest(GitBaseRequest):
    action: Literal["list", "create", "checkout"] = "list"
    branch_name: Optional[str] = None


class GitCommitRequest(GitBaseRequest):
    message: str = Field(..., min_length=1)
    files: Optional[List[str]] = Field(
        default=None,
        description="Specific paths to stage; omit or pass None to stage all changes (git add -A).",
    )


class GitRollbackRequest(GitBaseRequest):
    commit: Optional[str] = Field(default=None, description="Optional commit hash to reset --hard to")
    files: Optional[List[str]] = Field(default=None, description="Specific files to restore from HEAD")


# =============================================================================
# FastAPI App & Routers
# =============================================================================

app = FastAPI(
    title="Local Coding Agent Bridge API",
    version="1.0.0",
    description="Sandboxed local development API with automatic per-endpoint on-device audit logging.",
    docs_url="/docs" if EXPOSE_PUBLIC_DOCS else None,
    redoc_url="/redoc" if EXPOSE_PUBLIC_DOCS else None,
    openapi_url="/openapi.json" if EXPOSE_PUBLIC_DOCS else None,
)

# Public health route (also logged)
public_router = APIRouter(route_class=AuditLoggingRoute)

# Authenticated routes (all logged automatically)
router = APIRouter(route_class=AuditLoggingRoute, dependencies=[Depends(verify_token)])


@public_router.get("/health", tags=["System"])
def health_check() -> Dict[str, Any]:
    return {"status": "ok", "timestamp": datetime.now(timezone.utc).isoformat()}


@router.get("/manifest", tags=["System"])
def get_manifest() -> Dict[str, Any]:
    """Authenticated OpenAPI 3.1 schema for agent tool discovery."""
    return app.openapi()

if not EXPOSE_PUBLIC_DOCS:
    @router.get("/openapi.json", tags=["System"], include_in_schema=False)
    def get_openapi_schema() -> Dict[str, Any]:
        """Standard OpenAPI 3.1 schema endpoint (authenticated)."""
        return app.openapi()


@router.get("/commands", tags=["System"])
def list_commands(tag: Optional[str] = Query(default=None, description="Filter commands by tag (e.g. Filesystem, Git)")) -> Dict[str, Any]:
    """Concise catalog of available API commands, methods, and input schemas."""
    schema = app.openapi()
    components = schema.get("components", {}).get("schemas", {})
    commands: List[Dict[str, Any]] = []

    for path, methods in schema.get("paths", {}).items():
        for method, spec in methods.items():
            tags = spec.get("tags", [])
            if tag and tag.lower() not in [t.lower() for t in tags]:
                continue

            # Resolve request body schema ref if present
            body_schema = None
            req_body = spec.get("requestBody", {}).get("content", {}).get("application/json", {}).get("schema", {})
            if "$ref" in req_body:
                ref_name = req_body["$ref"].rsplit("/", 1)[-1]
                body_schema = components.get(ref_name, req_body)
            elif req_body:
                body_schema = req_body

            query_params = [
                {
                    "name": p["name"],
                    "required": p.get("required", False),
                    "schema": p.get("schema", {}),
                    "description": p.get("description"),
                }
                for p in spec.get("parameters", [])
            ]

            commands.append(
                {
                    "method": method.upper(),
                    "path": path,
                    "tags": tags,
                    "summary": spec.get("summary") or spec.get("operationId"),
                    "description": spec.get("description"),
                    "parameters": query_params or None,
                    "request_body": body_schema,
                }
            )

    return {"count": len(commands), "commands": commands}


@router.get("/system/info", tags=["System"])
def system_info() -> Dict[str, Any]:
    tools = ["python", "pip", "node", "npm", "bun", "git", "rg", "pwsh", "powershell", "docker", "cargo", "go"]
    detected: Dict[str, Optional[str]] = {}
    for tool in tools:
        path = shutil.which(tool)
        if not path:
            detected[tool] = None
            continue
        try:
            ver = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=3)
            first_line = (ver.stdout or ver.stderr).strip().splitlines()
            detected[tool] = first_line[0] if first_line else path
        except Exception:
            detected[tool] = path

    disk = shutil.disk_usage(WORKSPACE_ROOT)
    return {
        "os": platform.system(),
        "os_version": platform.version(),
        "architecture": platform.machine(),
        "python_executable": sys.executable,
        "workspace_root": str(WORKSPACE_ROOT),
        "disk_free_gb": round(disk.free / (1024**3), 2),
        "tools": detected,
    }


# -----------------------------------------------------------------------------
# Workspace & File Navigation
# -----------------------------------------------------------------------------

@router.get("/fs/tree", tags=["Filesystem"])
def fs_tree(
    path: str = "",
    max_depth: int = Query(default=4, ge=1, le=12),
    include_ignored: bool = False,
    max_entries: int = Query(default=500, ge=1, le=5000),
) -> Dict[str, Any]:
    root = resolve_safe_path(path, allow_root=True)
    if not root.exists() or not root.is_dir():
        raise HTTPException(status_code=404, detail=f"Directory not found: {path}")

    entries: List[str] = []
    truncated = False

    def walk(current: Path, depth: int) -> None:
        nonlocal truncated
        if depth > max_depth or truncated:
            return
        try:
            items = sorted(current.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
        except PermissionError:
            return
        for item in items:
            if not include_ignored and item.name in DEFAULT_IGNORES:
                continue
            if len(entries) >= max_entries:
                truncated = True
                return
            suffix = "/" if item.is_dir() else ""
            entries.append(f"{rel_str(item)}{suffix}")
            if item.is_dir():
                walk(item, depth + 1)

    walk(root, 1)
    return {"base": rel_str(root), "count": len(entries), "truncated": truncated, "entries": entries}


@router.get("/fs/list", tags=["Filesystem"])
def fs_list(path: str = "") -> Dict[str, Any]:
    target = resolve_safe_path(path, allow_root=True)
    if not target.exists() or not target.is_dir():
        raise HTTPException(status_code=404, detail=f"Directory not found: {path}")

    items = []
    for p in sorted(target.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower())):
        stat = p.stat()
        items.append(
            {
                "name": p.name,
                "path": rel_str(p),
                "type": "dir" if p.is_dir() else "file",
                "size_bytes": stat.st_size if p.is_file() else None,
                "modified_at": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
            }
        )
    return {"path": rel_str(target), "items": items}


@router.post("/fs/glob", tags=["Filesystem"])
def fs_glob(req: GlobRequest) -> Dict[str, Any]:
    base = resolve_safe_path(req.base_path, allow_root=True)
    if not base.exists() or not base.is_dir():
        raise HTTPException(status_code=404, detail=f"Base directory not found: {req.base_path}")

    matches: List[str] = []
    truncated = False
    for p in base.glob(req.pattern):
        if not p.resolve().is_relative_to(WORKSPACE_ROOT):
            continue
        if not req.include_ignored and any(part in DEFAULT_IGNORES for part in p.relative_to(WORKSPACE_ROOT).parts):
            continue
        matches.append(rel_str(p))
        if len(matches) >= req.max_results:
            truncated = True
            break
    return {"pattern": req.pattern, "count": len(matches), "truncated": truncated, "matches": sorted(matches)}


# -----------------------------------------------------------------------------
# File Read / Write / Patch / Manage
# -----------------------------------------------------------------------------

@router.post("/fs/read", tags=["Filesystem"])
def fs_read(req: ReadFileRequest) -> Dict[str, Any]:
    target = resolve_safe_path(req.path, allow_root=False)
    if not target.exists() or not target.is_file():
        raise HTTPException(status_code=404, detail=f"File not found: {req.path}")
    size = target.stat().st_size
    if size > MAX_READ_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds {MAX_READ_BYTES} bytes ({size} bytes). Use grep or shell head/tail.",
        )

    raw = target.read_bytes()
    file_hash = sha256_bytes(raw)
    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines()
    total_lines = len(lines)

    start_idx = max(0, req.start_line - 1)
    end_idx = total_lines if req.end_line is None else min(total_lines, req.end_line)
    selected = lines[start_idx:end_idx]

    if req.with_line_numbers:
        content = "\n".join(f"{i + start_idx + 1}: {line}" for i, line in enumerate(selected))
    else:
        content = "\n".join(selected)

    content, truncated = truncate_output(content)
    return {
        "path": rel_str(target),
        "size_bytes": size,
        "sha256": file_hash,
        "total_lines": total_lines,
        "start_line": start_idx + 1,
        "end_line": start_idx + len(selected),
        "truncated": truncated,
        "content": content,
    }


@router.post("/fs/write", tags=["Filesystem"])
def fs_write(req: WriteFileRequest) -> Dict[str, Any]:
    target = resolve_safe_path(req.path, allow_root=False)
    if target.exists() and target.is_dir():
        raise HTTPException(status_code=400, detail=f"Target is a directory: {req.path}")

    if req.expected_sha256 is not None:
        if not target.exists():
            raise HTTPException(status_code=409, detail="expected_sha256 supplied, but file does not exist.")
        actual = sha256_bytes(target.read_bytes())
        if actual != req.expected_sha256:
            raise HTTPException(status_code=409, detail=f"SHA-256 mismatch (actual={actual}). Re-read file first.")

    if req.create_dirs:
        target.parent.mkdir(parents=True, exist_ok=True)

    encoded = req.content.encode("utf-8")
    target.write_bytes(encoded)
    return {
        "path": rel_str(target),
        "bytes_written": len(encoded),
        "lines": len(req.content.splitlines()),
        "sha256": sha256_bytes(encoded),
    }


@router.post("/fs/patch", tags=["Filesystem"])
def fs_patch(req: PatchFileRequest) -> Dict[str, Any]:
    target = resolve_safe_path(req.path, allow_root=False)
    if not target.exists() or not target.is_file():
        raise HTTPException(status_code=404, detail=f"File not found: {req.path}")

    raw = target.read_bytes()
    actual_hash = sha256_bytes(raw)
    if req.expected_sha256 and actual_hash != req.expected_sha256:
        raise HTTPException(status_code=409, detail=f"SHA-256 mismatch (actual={actual_hash}). Re-read file first.")

    text = raw.decode("utf-8", errors="replace")
    updated = text
    applied = []

    # Validate & apply sequentially in memory first (atomic: zero disk writes on failure)
    for idx, edit in enumerate(req.edits):
        count = updated.count(edit.old_text)
        if count == 0:
            raise HTTPException(
                status_code=422,
                detail=f"Edit #{idx} failed: old_text not found in {req.path}.",
            )
        if count > 1 and not edit.replace_all:
            raise HTTPException(
                status_code=422,
                detail=f"Edit #{idx} ambiguous: found {count} matches. Provide more context or set replace_all=true.",
            )
        updated = updated.replace(edit.old_text, edit.new_text) if edit.replace_all else updated.replace(edit.old_text, edit.new_text, 1)
        applied.append({"edit_index": idx, "replacements": count if edit.replace_all else 1})

    encoded = updated.encode("utf-8")
    target.write_bytes(encoded)
    return {
        "path": rel_str(target),
        "applied_edits": applied,
        "previous_sha256": actual_hash,
        "new_sha256": sha256_bytes(encoded),
        "total_lines": len(updated.splitlines()),
    }


@router.post("/fs/mkdir", tags=["Filesystem"])
def fs_mkdir(req: MkdirRequest) -> Dict[str, Any]:
    target = resolve_safe_path(req.path, allow_root=False)
    target.mkdir(parents=True, exist_ok=True)
    return {"created": rel_str(target)}


@router.post("/fs/move", tags=["Filesystem"])
def fs_move(req: MoveCopyRequest) -> Dict[str, Any]:
    src = resolve_safe_path(req.source, allow_root=False)
    dst = resolve_safe_path(req.destination, allow_root=False)
    if not src.exists():
        raise HTTPException(status_code=404, detail=f"Source not found: {req.source}")
    if dst.exists() and not req.overwrite:
        raise HTTPException(status_code=409, detail=f"Destination already exists: {req.destination}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(src), str(dst))
    return {"moved_from": rel_str(src), "moved_to": rel_str(dst)}


@router.post("/fs/copy", tags=["Filesystem"])
def fs_copy(req: MoveCopyRequest) -> Dict[str, Any]:
    src = resolve_safe_path(req.source, allow_root=False)
    dst = resolve_safe_path(req.destination, allow_root=False)
    if not src.exists():
        raise HTTPException(status_code=404, detail=f"Source not found: {req.source}")
    if dst.exists() and not req.overwrite:
        raise HTTPException(status_code=409, detail=f"Destination already exists: {req.destination}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    if src.is_dir():
        shutil.copytree(src, dst, dirs_exist_ok=req.overwrite)
    else:
        shutil.copy2(src, dst)
    return {"copied_from": rel_str(src), "copied_to": rel_str(dst)}


@router.post("/fs/delete", tags=["Filesystem"])
def fs_delete(req: DeleteRequest) -> Dict[str, Any]:
    target = resolve_safe_path(req.path, allow_root=False)
    if not target.exists():
        raise HTTPException(status_code=404, detail=f"Path not found: {req.path}")

    if req.permanent:
        if target.is_dir():
            shutil.rmtree(target)
        else:
            target.unlink()
        return {"deleted": rel_str(target), "mode": "permanent"}

    trash_dir = WORKSPACE_ROOT / ".agent_trash"
    trash_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    trashed_path = trash_dir / f"{stamp}_{uuid.uuid4().hex[:6]}_{target.name}"
    shutil.move(str(target), str(trashed_path))
    return {"deleted": rel_str(target), "mode": "trash", "trash_location": rel_str(trashed_path)}


# -----------------------------------------------------------------------------
# Code Search (Ripgrep + Pure Python Fallback)
# -----------------------------------------------------------------------------

@router.post("/search/grep", tags=["Search"])
def search_grep(req: GrepRequest) -> Dict[str, Any]:
    search_root = resolve_safe_path(req.path, allow_root=True)
    if not search_root.exists():
        raise HTTPException(status_code=404, detail=f"Search path not found: {req.path}")

    rg_exe = shutil.which("rg")
    matches: List[Dict[str, Any]] = []
    truncated = False

    if rg_exe:
        args = [rg_exe, "--json", "--no-heading", "--max-count", "50"]
        if not req.is_regex:
            args.append("--fixed-strings")
        if not req.case_sensitive:
            args.append("--ignore-case")
        if req.file_glob:
            args.extend(["--glob", req.file_glob])
        if req.context_lines > 0:
            args.extend(["-C", str(req.context_lines)])
        for ig in DEFAULT_IGNORES:
            args.extend(["--glob", f"!{ig}/**"])
        args.extend([req.query, str(search_root)])

        proc = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
        for line in proc.stdout.splitlines():
            try:
                evt = json.loads(line)
            except json.JSONDecodeError:
                continue
            if evt.get("type") == "match":
                data = evt["data"]
                file_p = Path(data["path"]["text"]).resolve()
                matches.append(
                    {
                        "path": rel_str(file_p),
                        "line": data["line_number"],
                        "text": data["lines"]["text"].rstrip("\r\n"),
                    }
                )
                if len(matches) >= req.max_matches:
                    truncated = True
                    break
        return {"engine": "ripgrep", "count": len(matches), "truncated": truncated, "matches": matches}

    # Pure Python fallback
    flags = 0 if req.case_sensitive else re.IGNORECASE
    try:
        pattern = re.compile(req.query if req.is_regex else re.escape(req.query), flags)
    except re.error as exc:
        raise HTTPException(status_code=400, detail=f"Invalid regex: {exc}")

    files_to_scan = [search_root] if search_root.is_file() else search_root.rglob("*")
    for fpath in files_to_scan:
        if not fpath.is_file():
            continue
        if any(part in DEFAULT_IGNORES for part in fpath.relative_to(WORKSPACE_ROOT).parts):
            continue
        if req.file_glob and not fnmatch.fnmatch(fpath.name, req.file_glob):
            continue
        if fpath.stat().st_size > MAX_READ_BYTES:
            continue
        try:
            lines = fpath.read_text(encoding="utf-8", errors="ignore").splitlines()
        except Exception:
            continue
        for idx, text_line in enumerate(lines, start=1):
            if pattern.search(text_line):
                entry: Dict[str, Any] = {"path": rel_str(fpath), "line": idx, "text": text_line}
                if req.context_lines > 0:
                    lo = max(0, idx - 1 - req.context_lines)
                    hi = min(len(lines), idx + req.context_lines)
                    entry["context"] = lines[lo:hi]
                matches.append(entry)
                if len(matches) >= req.max_matches:
                    truncated = True
                    break
        if truncated:
            break

    return {"engine": "python", "count": len(matches), "truncated": truncated, "matches": matches}


# -----------------------------------------------------------------------------
# Shell Execution & Background Processes
# -----------------------------------------------------------------------------

@router.post("/exec/run", tags=["Execution"])
def exec_run(req: ExecRunRequest) -> Dict[str, Any]:
    _check_dangerous_command(req.command)
    cwd = resolve_safe_path(req.cwd, allow_root=True)
    if not cwd.exists() or not cwd.is_dir():
        raise HTTPException(status_code=404, detail=f"Working directory not found: {req.cwd}")

    cmd_args = _build_shell_args(req.command, req.shell)
    env = os.environ.copy()
    if req.env:
        env.update(req.env)

    start = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd_args,
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=req.timeout,
        )
        timed_out = False
        exit_code = proc.returncode
        raw_out, raw_err = proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        exit_code = -1
        raw_out = (exc.stdout or b"").decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        raw_err = (exc.stderr or b"").decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")

    stdout, out_trunc = truncate_output(raw_out)
    stderr, err_trunc = truncate_output(raw_err)
    return {
        "command": req.command,
        "cwd": rel_str(cwd),
        "exit_code": exit_code,
        "timed_out": timed_out,
        "duration_ms": round((time.perf_counter() - start) * 1000, 2),
        "stdout": stdout,
        "stderr": stderr,
        "truncated": out_trunc or err_trunc,
    }


@router.post("/proc/start", tags=["Processes"])
def proc_start(req: ProcStartRequest) -> Dict[str, Any]:
    _check_dangerous_command(req.command)
    cwd = resolve_safe_path(req.cwd, allow_root=True)
    if not cwd.exists() or not cwd.is_dir():
        raise HTTPException(status_code=404, detail=f"Working directory not found: {req.cwd}")

    proc_id = f"proc_{uuid.uuid4().hex[:10]}"
    log_path = LOG_DIR / "procs" / f"{proc_id}.log"
    cmd_args = _build_shell_args(req.command, req.shell)
    env = os.environ.copy()
    if req.env:
        env.update(req.env)

    log_file = open(log_path, "w", encoding="utf-8", errors="replace")
    popen_kwargs: Dict[str, Any] = {
        "cwd": str(cwd),
        "env": env,
        "stdout": log_file,
        "stderr": subprocess.STDOUT,
    }
    if platform.system().lower() == "windows":
        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        popen_kwargs["start_new_session"] = True

    process = subprocess.Popen(cmd_args, **popen_kwargs)
    managed = ManagedProcess(proc_id, req.command, rel_str(cwd), process, log_path)
    with _proc_lock:
        _managed_procs[proc_id] = managed
    return managed.status_dict()


@router.get("/proc/list", tags=["Processes"])
def proc_list() -> Dict[str, Any]:
    with _proc_lock:
        procs = [mp.status_dict() for mp in _managed_procs.values()]
    return {"count": len(procs), "processes": procs}


@router.get("/proc/{proc_id}/logs", tags=["Processes"])
def proc_logs(proc_id: str, tail_lines: int = Query(default=200, ge=1, le=2000)) -> Dict[str, Any]:
    with _proc_lock:
        mp = _managed_procs.get(proc_id)
    if not mp:
        raise HTTPException(status_code=404, detail=f"Unknown process ID: {proc_id}")

    lines: deque[str] = deque(maxlen=tail_lines)
    if mp.log_path.exists():
        with open(mp.log_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                lines.append(line.rstrip("\r\n"))

    output, truncated = truncate_output("\n".join(lines))
    return {"status": mp.status_dict(), "truncated": truncated, "logs": output}


@router.post("/proc/{proc_id}/stop", tags=["Processes"])
def proc_stop(proc_id: str) -> Dict[str, Any]:
    with _proc_lock:
        mp = _managed_procs.get(proc_id)
    if not mp:
        raise HTTPException(status_code=404, detail=f"Unknown process ID: {proc_id}")

    if mp.process.poll() is None:
        _terminate_process_tree(mp.process.pid)
        try:
            mp.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            mp.process.kill()
    return mp.status_dict()


# -----------------------------------------------------------------------------
# Git Endpoints
# -----------------------------------------------------------------------------

@router.post("/git/status", tags=["Git"])
def git_status(req: GitBaseRequest) -> Dict[str, Any]:
    cwd = resolve_safe_path(req.repo_path, allow_root=True)
    return _run_git(["status", "--short", "--branch"], cwd)


@router.post("/git/diff", tags=["Git"])
def git_diff(req: GitDiffRequest) -> Dict[str, Any]:
    cwd = resolve_safe_path(req.repo_path, allow_root=True)
    args = ["diff"]
    if req.staged:
        args.append("--staged")
    if req.target:
        args.append(req.target)
    return _run_git(args, cwd)


@router.post("/git/log", tags=["Git"])
def git_log(req: GitLogRequest) -> Dict[str, Any]:
    cwd = resolve_safe_path(req.repo_path, allow_root=True)
    return _run_git(["log", f"-n{req.limit}", "--oneline", "--decorate"], cwd)


@router.post("/git/branch", tags=["Git"])
def git_branch(req: GitBranchRequest) -> Dict[str, Any]:
    cwd = resolve_safe_path(req.repo_path, allow_root=True)
    if req.action == "list":
        return _run_git(["branch", "-a"], cwd)
    if not req.branch_name:
        raise HTTPException(status_code=400, detail="branch_name is required for create/checkout.")
    if req.action == "create":
        return _run_git(["checkout", "-b", req.branch_name], cwd)
    return _run_git(["checkout", req.branch_name], cwd)


@router.post("/git/commit", tags=["Git"])
def git_commit(req: GitCommitRequest) -> Dict[str, Any]:
    cwd = resolve_safe_path(req.repo_path, allow_root=True)
    if req.files:
        for f in req.files:
            resolve_safe_path(f, allow_root=False)
        stage_res = _run_git(["add", "--", *req.files], cwd)
    else:
        stage_res = _run_git(["add", "-A"], cwd)
    if stage_res["exit_code"] != 0:
        return {"stage": stage_res, "commit": None}
    commit_res = _run_git(["commit", "-m", req.message], cwd)
    return {"stage": stage_res, "commit": commit_res}


@router.post("/git/rollback", tags=["Git"])
def git_rollback(req: GitRollbackRequest) -> Dict[str, Any]:
    cwd = resolve_safe_path(req.repo_path, allow_root=True)
    if req.files:
        for f in req.files:
            resolve_safe_path(f, allow_root=False)
        return _run_git(["checkout", "--", *req.files], cwd)
    if req.commit:
        return _run_git(["reset", "--hard", req.commit], cwd)
    raise HTTPException(status_code=400, detail="Provide either 'files' or 'commit' to rollback.")


# -----------------------------------------------------------------------------
# Read-Only Audit Log Inspection
# -----------------------------------------------------------------------------

@router.get("/logs/recent", tags=["Audit"])
def logs_recent(limit: int = Query(default=50, ge=1, le=500)) -> Dict[str, Any]:
    entries: deque[Dict[str, Any]] = deque(maxlen=limit)
    if AUDIT_JSONL_PATH.exists():
        with open(AUDIT_JSONL_PATH, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    return {"count": len(entries), "log_file": str(AUDIT_JSONL_PATH), "entries": list(entries)}


app.include_router(public_router)
app.include_router(router)

if __name__ == "__main__":
    uvicorn.run("agent_bridge:app", host=HOST, port=PORT, reload=False)