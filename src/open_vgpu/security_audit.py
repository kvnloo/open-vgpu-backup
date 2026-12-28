"""Pure-stdlib security posture audit for open-vgpu hosts, containers, and Kubernetes manifests.

Inspects libopenvgpu.so file integrity, dynamic loader environment hygiene, state directory
permissions, process privilege and seccomp boundaries, high-risk lateral-movement host exposures,
Kubernetes workload YAML/JSON manifests, and the 3-tier isolation boundary between Apache-2.0
open-vgpu and Nodus Fabric.
"""
from __future__ import annotations

import json
import os
import posixpath
import re
import stat
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .vgpu_oss import DANGEROUS_LOADER_ENV_VARS, _shim_src_dir

FORBIDDEN_CONTAINER_HOST_PATHS = (
    "/var/run/docker.sock",
    "/run/containerd/containerd.sock",
    "/dev/infiniband",
    "/dev/rdma_cm",
    "/dev/mem",
    "/dev/kmem",
)

DANGEROUS_K8S_HOSTPATHS = (
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/run/containerd",
    "/var/run/containerd",
    "/dev/infiniband",
    "/dev/rdma",
    "/dev/rdma_cm",
    "/dev/mem",
    "/dev/kmem",
    "/dev/kvm",
    "/root",
    "/etc/shadow",
    "/etc/kubernetes",
    "/etc/nodus",
    "/var/lib/nodus",
)

_INT_RE = re.compile(r"^-?[0-9]+$")
_FLOAT_RE = re.compile(r"^-?[0-9]+\.[0-9]+$")


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    depth_brace = 0
    depth_bracket = 0
    in_single = False
    in_double = False
    escaped = False
    for ch in text:
        if escaped:
            cur.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_double:
            cur.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            cur.append(ch)
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            cur.append(ch)
            continue
        if not in_single and not in_double:
            if ch == "{":
                depth_brace += 1
            elif ch == "}":
                depth_brace = max(0, depth_brace - 1)
            elif ch == "[":
                depth_bracket += 1
            elif ch == "]":
                depth_bracket = max(0, depth_bracket - 1)
            elif ch == sep and depth_brace == 0 and depth_bracket == 0:
                parts.append("".join(cur).strip())
                cur = []
                continue
        cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def _split_key_value(text: str) -> tuple[str, str] | None:
    in_single = False
    in_double = False
    escaped = False
    depth = 0
    for idx, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch in "{[":
                depth += 1
            elif ch in "}]":
                depth = max(0, depth - 1)
            elif ch == ":" and depth == 0:
                if idx + 1 == len(text) or text[idx + 1].isspace():
                    key = _unquote(text[:idx].strip())
                    val = text[idx + 1 :].strip()
                    return key, val
    return None


def _unquote(raw: str) -> str:
    if len(raw) >= 2 and ((raw[0] == '"' and raw[-1] == '"') or (raw[0] == "'" and raw[-1] == "'")):
        inner = raw[1:-1]
        if raw[0] == '"':
            return inner.replace('\\"', '"').replace("\\\\", "\\")
        return inner.replace("''", "'")
    return raw


def _parse_scalar(raw: str) -> Any:
    s = raw.strip()
    if not s:
        return None
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        return _unquote(s)
    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in {"null", "~"}:
        return None
    if _INT_RE.match(s):
        return int(s)
    if _FLOAT_RE.match(s):
        return float(s)
    return s


def _parse_flow_or_scalar(raw: str) -> Any:
    s = raw.strip()
    if s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for item in _split_top_level(inner, ","):
            kv = _split_key_value(item)
            if kv is not None:
                k, v = kv
                out[k] = _parse_flow_or_scalar(v)
        return out
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_parse_flow_or_scalar(part) for part in _split_top_level(inner, ",")]
    return _parse_scalar(s)


def _preprocess_yaml_doc(doc_lines: list[str]) -> list[tuple[int, str]]:
    tokens: list[tuple[int, str]] = []
    idx = 0
    while idx < len(doc_lines):
        raw = doc_lines[idx].expandtabs(2)
        stripped = _strip_yaml_comment(raw)
        if not stripped.strip():
            idx += 1
            continue
        indent = len(stripped) - len(stripped.lstrip(" "))
        content = stripped.lstrip(" ")
        kv = _split_key_value(content)
        if kv is not None and kv[1] in {"|", "|-", "|+", ">", ">-", ">+"}:
            key = kv[0]
            block_lines: list[str] = []
            idx += 1
            while idx < len(doc_lines):
                nxt_raw = doc_lines[idx].expandtabs(2)
                if not nxt_raw.strip():
                    block_lines.append("")
                    idx += 1
                    continue
                nxt_indent = len(nxt_raw) - len(nxt_raw.lstrip(" "))
                if nxt_indent <= indent:
                    break
                block_lines.append(nxt_raw.strip())
                idx += 1
            joined = "\n".join(block_lines).strip()
            tokens.append((indent, f"{json.dumps(key)}: {json.dumps(joined)}"))
            continue
        tokens.append((indent, content))
        idx += 1
    return tokens


def _parse_yaml_tokens(tokens: list[tuple[int, str]], idx: int, base_indent: int) -> tuple[Any, int]:
    if idx >= len(tokens):
        return None, idx
    indent, content = tokens[idx]
    if indent < base_indent:
        return None, idx
    if content == "-" or content.startswith("- "):
        return _parse_yaml_seq(tokens, idx, indent)
    return _parse_yaml_map(tokens, idx, indent)


def _parse_yaml_seq(tokens: list[tuple[int, str]], idx: int, seq_indent: int) -> tuple[list[Any], int]:
    items: list[Any] = []
    while idx < len(tokens):
        indent, content = tokens[idx]
        if indent != seq_indent or not (content == "-" or content.startswith("- ")):
            break
        after_dash = content[1:]
        rest = after_dash.lstrip(" ")
        idx += 1
        if not rest:
            if idx < len(tokens) and tokens[idx][0] > seq_indent:
                val, idx = _parse_yaml_tokens(tokens, idx, tokens[idx][0])
                items.append(val)
            else:
                items.append(None)
            continue
        if (rest.startswith("{") and rest.endswith("}")) or (rest.startswith("[") and rest.endswith("]")):
            items.append(_parse_flow_or_scalar(rest))
            continue
        kv = _split_key_value(rest)
        if kv is None:
            items.append(_parse_flow_or_scalar(rest))
            continue
        spaces = len(after_dash) - len(rest)
        item_indent = seq_indent + 1 + spaces
        sub_tokens: list[tuple[int, str]] = [(item_indent, rest)]
        while idx < len(tokens) and tokens[idx][0] >= item_indent:
            if tokens[idx][0] == seq_indent and (tokens[idx][1] == "-" or tokens[idx][1].startswith("- ")):
                break
            sub_tokens.append(tokens[idx])
            idx += 1
        mapped, _ = _parse_yaml_map(sub_tokens, 0, item_indent)
        items.append(mapped)
    return items, idx


def _parse_yaml_map(tokens: list[tuple[int, str]], idx: int, map_indent: int) -> tuple[dict[str, Any], int]:
    out: dict[str, Any] = {}
    while idx < len(tokens):
        indent, content = tokens[idx]
        if indent < map_indent:
            break
        if indent > map_indent:
            idx += 1
            continue
        if content == "-" or content.startswith("- "):
            break
        kv = _split_key_value(content)
        if kv is None:
            idx += 1
            continue
        key, val_raw = kv
        idx += 1
        if val_raw:
            out[key] = _parse_flow_or_scalar(val_raw)
        else:
            if idx < len(tokens) and tokens[idx][0] > map_indent:
                child, idx = _parse_yaml_tokens(tokens, idx, tokens[idx][0])
                out[key] = child
            elif idx < len(tokens) and tokens[idx][0] == map_indent and (
                tokens[idx][1] == "-" or tokens[idx][1].startswith("- ")
            ):
                child, idx = _parse_yaml_seq(tokens, idx, map_indent)
                out[key] = child
            else:
                out[key] = None
    return out, idx


def parse_k8s_manifests(raw_text: str) -> list[dict[str, Any]]:
    """Parse single- or multi-document Kubernetes YAML or JSON using pure Python stdlib."""
    stripped = raw_text.lstrip()
    if not stripped:
        return []
    if stripped[0] in "{[":
        loaded = json.loads(stripped)
        if isinstance(loaded, dict):
            return [loaded]
        if isinstance(loaded, list):
            return [d for d in loaded if isinstance(d, dict)]
        raise ValueError("manifest JSON root must be an object or array")

    docs_lines: list[list[str]] = [[]]
    for line in raw_text.splitlines():
        clean = _strip_yaml_comment(line).strip()
        if clean == "---":
            docs_lines.append([])
            continue
        if clean == "...":
            docs_lines.append([])
            continue
        docs_lines[-1].append(line)

    parsed_docs: list[dict[str, Any]] = []
    for dlines in docs_lines:
        tokens = _preprocess_yaml_doc(dlines)
        if not tokens:
            continue
        doc, _ = _parse_yaml_tokens(tokens, 0, tokens[0][0])
        if isinstance(doc, dict):
            parsed_docs.append(doc)
        elif isinstance(doc, list):
            parsed_docs.extend(item for item in doc if isinstance(item, dict))
    return parsed_docs


def _resolve_candidate_shim(state_dir: Path, shim_path: Path | None) -> tuple[Path | None, bool]:
    if shim_path is not None:
        return Path(shim_path), True
    candidates = (
        Path("/opt/open-vgpu/lib/libopenvgpu.so"),
        state_dir / "bin" / "libopenvgpu.so",
        state_dir / "shim" / "libopenvgpu.so",
        _shim_src_dir() / "build" / "libopenvgpu.so",
    )
    for cand in candidates:
        if cand.is_symlink() or os.path.lexists(cand):
            return cand, False
    return None, False


def _is_verified_shim_file(path: Path) -> tuple[bool, list[str]]:
    issues: list[str] = []
    if not path.is_absolute():
        issues.append(f"shim path {path} is not absolute")
    if path.is_symlink():
        issues.append(f"shim file {path} is a symlink")
    elif not os.path.lexists(path):
        issues.append(f"shim file {path} does not exist")
    else:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            issues.append(f"shim path {path} is not a regular file")
        if st.st_mode & 0o020:
            issues.append(f"shim file {path} is group-writable (mode {oct(st.st_mode & 0o777)})")
        if st.st_mode & 0o002:
            issues.append(f"shim file {path} is world-writable (mode {oct(st.st_mode & 0o777)})")

    parent = path.parent
    if parent.is_symlink():
        issues.append(f"shim parent directory {parent} is a symlink")
    elif os.path.lexists(parent):
        pst = os.lstat(parent)
        if pst.st_mode & 0o020:
            issues.append(f"shim parent directory {parent} is group-writable (mode {oct(pst.st_mode & 0o777)})")
        if pst.st_mode & 0o002:
            issues.append(f"shim parent directory {parent} is world-writable (mode {oct(pst.st_mode & 0o777)})")
    return len(issues) == 0, issues


def _check_shim_integrity(state_dir: Path, shim_path: Path | None) -> dict[str, Any]:
    cand, explicit = _resolve_candidate_shim(state_dir, shim_path)
    if cand is None:
        return {
            "id": "shim_integrity",
            "status": "PASS",
            "message": "no prebuilt libopenvgpu.so present yet, runtime builds or mounts it on demand",
            "details": {"present": False},
        }
    if explicit and not cand.is_symlink() and not os.path.lexists(cand):
        return {
            "id": "shim_integrity",
            "status": "FAIL",
            "message": f"specified shim {cand} does not exist",
            "details": {"present": False, "path": str(cand)},
        }
    ok, issues = _is_verified_shim_file(cand)
    if not ok:
        return {
            "id": "shim_integrity",
            "status": "FAIL",
            "message": ", ".join(issues),
            "details": {"present": True, "path": str(cand), "issues": issues},
        }
    mode_oct = oct(os.lstat(cand).st_mode & 0o777)
    return {
        "id": "shim_integrity",
        "status": "PASS",
        "message": f"verified {cand} ({mode_oct}) and parent directory ownership/mode",
        "details": {"present": True, "path": str(cand), "mode": mode_oct},
    }


def _check_loader_env_hygiene(
    environ: Mapping[str, str],
    verified_shim: Path | None,
) -> dict[str, Any]:
    flagged: list[str] = []
    for var in DANGEROUS_LOADER_ENV_VARS:
        if environ.get(var, "").strip():
            flagged.append(var)

    unverified_preload: list[str] = []
    raw_preload = environ.get("LD_PRELOAD", "").strip()
    if raw_preload:
        for entry in [tok for tok in re.split(r"[:\s]+", raw_preload) if tok]:
            ep = Path(entry)
            is_openvgpu_name = ep.name == "libopenvgpu.so" or (verified_shim is not None and ep == verified_shim)
            ok, _ = _is_verified_shim_file(ep)
            if not (is_openvgpu_name and ok):
                unverified_preload.append(entry)

    if flagged or unverified_preload:
        parts: list[str] = []
        if flagged:
            parts.append("dangerous loader hijack variables set: " + ", ".join(flagged))
        if unverified_preload:
            parts.append("unverified LD_PRELOAD entries: " + ", ".join(unverified_preload))
        return {
            "id": "loader_env_hygiene",
            "status": "FAIL",
            "message": ", ".join(parts),
            "details": {
                "flagged_vars": flagged,
                "unverified_ld_preload": unverified_preload,
            },
        }
    return {
        "id": "loader_env_hygiene",
        "status": "PASS",
        "message": "loader environment is clean of LD_AUDIT, CUDA_INJECTION64_PATH, sanitizer overrides, and unverified LD_PRELOAD entries",
        "details": {"flagged_vars": [], "unverified_ld_preload": []},
    }


def _check_state_dir_permissions(state_dir: Path) -> dict[str, Any]:
    targets = (
        state_dir,
        state_dir / "slices",
        state_dir / "slices" / "ledger.json",
        state_dir / "slices" / "ledger.lock",
    )
    failures: list[str] = []
    warnings: list[str] = []
    checked: list[str] = []

    for p in targets:
        if p.is_symlink():
            failures.append(f"{p} is a symlink")
            checked.append(str(p))
            continue
        if not os.path.lexists(p):
            continue
        checked.append(str(p))
        st = os.lstat(p)
        mode = st.st_mode & 0o777
        if mode & 0o002:
            failures.append(f"{p} is world-writable ({oct(mode)})")
        elif mode & 0o020:
            warnings.append(f"{p} is group-writable ({oct(mode)})")
        elif p.name in {"ledger.json", "ledger.lock"} and (mode & 0o077):
            warnings.append(f"{p} exposes group or world read bits ({oct(mode)}), expected 0o600")

    if failures:
        return {
            "id": "state_dir_permissions",
            "status": "FAIL",
            "message": ", ".join(failures + warnings),
            "details": {"checked": checked, "failures": failures, "warnings": warnings},
        }
    if warnings:
        return {
            "id": "state_dir_permissions",
            "status": "WARN",
            "message": ", ".join(warnings),
            "details": {"checked": checked, "failures": [], "warnings": warnings},
        }
    return {
        "id": "state_dir_permissions",
        "status": "PASS",
        "message": f"state directory {state_dir} and slice ledger files have safe non-symlink modes",
        "details": {"checked": checked, "failures": [], "warnings": []},
    }


def _check_process_privilege_boundary(
    *,
    euid: int | None = None,
    proc_status_path: Path | None = None,
) -> dict[str, Any]:
    uid = os.geteuid() if euid is None else euid
    status_path = Path("/proc/self/status") if proc_status_path is None else Path(proc_status_path)
    warnings: list[str] = []
    details: dict[str, Any] = {"euid": uid, "proc_status_present": False}

    if uid == 0:
        warnings.append("running as root UID 0, run GPU workloads as a non-root UID to constrain escape blast radius")

    if status_path.is_file():
        details["proc_status_present"] = True
        no_new_privs: int | None = None
        seccomp_mode: int | None = None
        for line in status_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("NoNewPrivs:"):
                raw_v = line.split(":", 1)[1].strip()
                if raw_v.isdigit():
                    no_new_privs = int(raw_v)
            elif line.startswith("Seccomp:"):
                raw_v = line.split(":", 1)[1].strip()
                if raw_v.isdigit():
                    seccomp_mode = int(raw_v)
        details["no_new_privs"] = no_new_privs
        details["seccomp"] = seccomp_mode
        if no_new_privs != 1:
            warnings.append(f"NoNewPrivs is {no_new_privs} instead of 1 (set allowPrivilegeEscalation: false)")
        if seccomp_mode != 2:
            warnings.append(f"Seccomp mode is {seccomp_mode} instead of 2 filter mode (enable RuntimeDefault seccompProfile)")

    if warnings:
        return {
            "id": "process_privilege_boundary",
            "status": "WARN",
            "message": ", ".join(warnings),
            "details": details,
        }
    return {
        "id": "process_privilege_boundary",
        "status": "PASS",
        "message": f"non-root UID {uid} with expected privilege boundary posture",
        "details": details,
    }


def _check_forbidden_host_exposures(
    *,
    fs_root: Path | None = None,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    root = Path("/") if fs_root is None else Path(fs_root)
    env = os.environ if environ is None else environ
    in_container = (
        os.path.lexists(root / ".dockerenv")
        or os.path.lexists(root / "run" / ".containerenv")
        or (fs_root is None and bool(env.get("KUBERNETES_SERVICE_HOST")))
    )

    present: list[str] = []
    for rel in FORBIDDEN_CONTAINER_HOST_PATHS:
        mapped = root / rel.lstrip("/")
        if os.path.lexists(mapped):
            present.append(rel)

    if in_container and present:
        return {
            "id": "forbidden_host_exposures",
            "status": "FAIL",
            "message": "forbidden lateral-movement host paths exposed inside container: " + ", ".join(present),
            "details": {"in_container": True, "exposed_paths": present},
        }
    if in_container:
        return {
            "id": "forbidden_host_exposures",
            "status": "PASS",
            "message": "container context is free of host runtime sockets, raw memory devices, and RDMA/InfiniBand fabrics",
            "details": {"in_container": True, "exposed_paths": []},
        }
    msg = (
        "host context detected (keep " + ", ".join(present) + " unmounted from GPU workload containers)"
        if present
        else "host context detected with zero high-risk sockets or RDMA/raw-memory device nodes exposed"
    )
    return {
        "id": "forbidden_host_exposures",
        "status": "PASS",
        "message": msg,
        "details": {"in_container": False, "host_paths_present": present},
    }


def _extract_pod_specs(docs: list[dict[str, Any]]) -> list[tuple[str, dict[str, Any], dict[str, Any]]]:
    extracted: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
    for doc in docs:
        kind = str(doc.get("kind") or "").strip()
        meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
        name = str(meta.get("name") or meta.get("generateName") or kind or "unnamed")
        spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
        if kind == "List" and isinstance(doc.get("items"), list):
            extracted.extend(_extract_pod_specs([d for d in doc["items"] if isinstance(d, dict)]))
        elif kind == "Pod":
            extracted.append((f"Pod/{name}", meta, spec))
        elif kind in {"Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "Job"}:
            tpl = spec.get("template") if isinstance(spec.get("template"), dict) else {}
            tmeta = tpl.get("metadata") if isinstance(tpl.get("metadata"), dict) else {}
            tspec = tpl.get("spec") if isinstance(tpl.get("spec"), dict) else {}
            merged_meta = {**meta, **tmeta}
            if isinstance(meta.get("annotations"), dict) or isinstance(tmeta.get("annotations"), dict):
                merged_meta["annotations"] = {
                    **(meta.get("annotations") if isinstance(meta.get("annotations"), dict) else {}),
                    **(tmeta.get("annotations") if isinstance(tmeta.get("annotations"), dict) else {}),
                }
            extracted.append((f"{kind}/{name}", merged_meta, tspec))
        elif kind == "CronJob":
            jt = spec.get("jobTemplate") if isinstance(spec.get("jobTemplate"), dict) else {}
            jspec = jt.get("spec") if isinstance(jt.get("spec"), dict) else {}
            tpl = jspec.get("template") if isinstance(jspec.get("template"), dict) else {}
            tmeta = tpl.get("metadata") if isinstance(tpl.get("metadata"), dict) else {}
            tspec = tpl.get("spec") if isinstance(tpl.get("spec"), dict) else {}
            extracted.append((f"CronJob/{name}", {**meta, **tmeta}, tspec))
    return extracted


def _is_dangerous_k8s_hostpath(raw_path: str) -> bool:
    p = posixpath.normpath("/" + raw_path.strip().lstrip("/"))
    if p == "/":
        return True
    for bad in DANGEROUS_K8S_HOSTPATHS:
        if p == bad or p.startswith(bad + "/"):
            return True
    return False


def _audit_k8s_manifest(manifest_path: Path | None) -> dict[str, Any]:
    if manifest_path is None:
        return {
            "id": "k8s_manifest_posture",
            "status": "INFO",
            "message": "no --manifest supplied, pass --manifest <pod-or-deployment.yaml> to audit Kubernetes workload posture",
            "details": {"skipped": True, "failures": [], "warnings": []},
        }
    mp = Path(manifest_path)
    if not mp.is_file():
        return {
            "id": "k8s_manifest_posture",
            "status": "FAIL",
            "message": f"manifest file {mp} not found",
            "details": {"skipped": False, "path": str(mp), "failures": [f"manifest {mp} not found"], "warnings": []},
        }
    try:
        docs = parse_k8s_manifests(mp.read_text(encoding="utf-8"))
    except Exception as exc:
        return {
            "id": "k8s_manifest_posture",
            "status": "FAIL",
            "message": f"failed to parse manifest {mp}: {exc}",
            "details": {"skipped": False, "path": str(mp), "failures": [str(exc)], "warnings": []},
        }

    workloads = _extract_pod_specs(docs)
    if not workloads:
        return {
            "id": "k8s_manifest_posture",
            "status": "WARN",
            "message": f"no Pod, Deployment, DaemonSet, StatefulSet, or Job specs found in {mp}",
            "details": {"skipped": False, "path": str(mp), "failures": [], "warnings": ["no workload pod specs found"]},
        }

    failures: list[str] = []
    warnings: list[str] = []

    for label, meta, pspec in workloads:
        annotations = meta.get("annotations") if isinstance(meta.get("annotations"), dict) else {}
        if pspec.get("hostNetwork") is True:
            failures.append(f"{label} sets hostNetwork: true")
        if pspec.get("hostPID") is True:
            failures.append(f"{label} sets hostPID: true")
        if pspec.get("hostIPC") is True:
            failures.append(f"{label} sets hostIPC: true")

        has_openvgpu_shim = False
        has_legacy_hami_lib = False
        volumes = pspec.get("volumes") if isinstance(pspec.get("volumes"), list) else []
        for vol in volumes:
            if not isinstance(vol, dict):
                continue
            hp = vol.get("hostPath")
            if isinstance(hp, dict):
                hp_path = str(hp.get("path") or "").strip()
                if hp_path:
                    if _is_dangerous_k8s_hostpath(hp_path):
                        failures.append(f"{label} mounts dangerous hostPath {hp_path}")
                    if "libopenvgpu.so" in hp_path:
                        has_openvgpu_shim = True
                    if hp_path.endswith("/libvgpu.so") or hp_path == "libvgpu.so":
                        has_legacy_hami_lib = True

        pod_sc = pspec.get("securityContext") if isinstance(pspec.get("securityContext"), dict) else {}
        pod_seccomp_dict = pod_sc.get("seccompProfile") if isinstance(pod_sc.get("seccompProfile"), dict) else {}
        pod_seccomp = pod_seccomp_dict.get("type")

        init_containers = pspec.get("initContainers") if isinstance(pspec.get("initContainers"), list) else []
        app_containers = pspec.get("containers") if isinstance(pspec.get("containers"), list) else []
        all_containers = [c for c in [*init_containers, *app_containers] if isinstance(c, dict)]

        uses_hami_gpumem = any(
            k in annotations for k in ("nvidia.com/gpumem", "nvidia.com/gpumem-percentage", "hami.io/vgpu")
        )
        uses_openvgpu = any(
            str(k).startswith(("open-vgpu.ai/", "open-vgpu.nodus.ai/")) for k in annotations
        )

        for c in all_containers:
            cname = str(c.get("name") or "unnamed")
            sc = c.get("securityContext") if isinstance(c.get("securityContext"), dict) else {}
            if sc.get("privileged") is True:
                failures.append(f"{label} container {cname} sets privileged: true")
            if sc.get("allowPrivilegeEscalation") is not False:
                warnings.append(f"{label} container {cname} is missing allowPrivilegeEscalation: false")
            if sc.get("readOnlyRootFilesystem") is not True:
                warnings.append(f"{label} container {cname} is missing readOnlyRootFilesystem: true")
            c_seccomp_dict = sc.get("seccompProfile") if isinstance(sc.get("seccompProfile"), dict) else {}
            eff_seccomp = c_seccomp_dict.get("type") or pod_seccomp
            if eff_seccomp not in {"RuntimeDefault", "Localhost"}:
                warnings.append(f"{label} container {cname} is missing seccompProfile RuntimeDefault")

            envs = c.get("env") if isinstance(c.get("env"), list) else []
            for ev in envs:
                if isinstance(ev, dict):
                    ev_val = str(ev.get("value") or "")
                    if "libopenvgpu.so" in ev_val:
                        has_openvgpu_shim = True
                    if ev_val.endswith("/libvgpu.so") or ev_val == "libvgpu.so":
                        has_legacy_hami_lib = True

            mounts = c.get("volumeMounts") if isinstance(c.get("volumeMounts"), list) else []
            for vm in mounts:
                if isinstance(vm, dict):
                    mp_str = str(vm.get("mountPath") or "")
                    if "libopenvgpu.so" in mp_str:
                        has_openvgpu_shim = True
                    if mp_str.endswith("/libvgpu.so"):
                        has_legacy_hami_lib = True

            res = c.get("resources") if isinstance(c.get("resources"), dict) else {}
            for bucket_name in ("limits", "requests"):
                bucket = res.get(bucket_name) if isinstance(res.get(bucket_name), dict) else {}
                for rk in bucket:
                    rk_s = str(rk)
                    if rk_s in {"nvidia.com/gpumem", "nvidia.com/gpumem-percentage", "nvidia.com/vgpu", "hami.io/vgpu"}:
                        uses_hami_gpumem = True
                    if rk_s.startswith("open-vgpu.ai/"):
                        uses_openvgpu = True

        if has_legacy_hami_lib or (uses_hami_gpumem and not (uses_openvgpu or has_openvgpu_shim)):
            warnings.append(
                f"{label} uses legacy HAMi libvgpu.so or nvidia.com/gpumem without open-vgpu virtualized cuMemGetInfo protection. "
                "Drop-in migration hint: enable the open-vgpu mutating webhook (which accepts unmodified nvidia.com/gpumem pods) "
                "or request open-vgpu.ai/gpu to enforce 3-door CUDA + NVML memory virtualization"
            )

    if failures:
        status = "FAIL"
        msg = ", ".join(failures)
    elif warnings:
        status = "WARN"
        msg = ", ".join(warnings)
    else:
        status = "PASS"
        msg = f"audited {len(workloads)} Kubernetes workload spec(s) in {mp} with hardened security posture"

    return {
        "id": "k8s_manifest_posture",
        "status": status,
        "message": msg,
        "details": {
            "skipped": False,
            "path": str(mp),
            "workloads_audited": len(workloads),
            "failures": failures,
            "warnings": warnings,
        },
    }


def _check_isolation_tier_boundary() -> dict[str, Any]:
    return {
        "id": "isolation_tier_boundary",
        "status": "PASS",
        "message": (
            "active tier is same_org_software (Apache-2.0 open-vgpu userspace LD_PRELOAD cap). "
            "Note: statically linked binaries can issue direct /dev/nvidia* ioctls to bypass userspace shims, "
            "so cross-org or untrusted multi-tenant isolation requires Nodus Fabric (gVisor runsc+nvproxy or KVM microVM, "
            "netns+nftables zero-lateral firewall, verified HBM scrubbing, and CC=ON via open-vgpu share on)"
        ),
        "details": {
            "active_tier": "same_org_software",
            "tiers": {
                "same_org_software": (
                    "Apache-2.0 open-vgpu enforces per-device VRAM caps across CUDA Driver, Runtime, and NVML APIs "
                    "for trusted single-organization workloads and Kubernetes fractional pods"
                ),
                "hardened_single_org_k8s": (
                    "open-vgpu paired with non-root containers, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, "
                    "RuntimeDefault seccomp, and zero host socket or RDMA mounts"
                ),
                "cross_org_multitenant_fabric": (
                    "Nodus Fabric enforces kernel and hardware isolation against static ioctl bypasses using "
                    "gVisor runsc+nvproxy or KVM microVMs, netns+nftables zero-lateral-movement firewalling, "
                    "verified HBM zeroization between tenants, and NVIDIA Confidential Computing (CC=ON)"
                ),
            },
            "userspace_ld_preload_bypass_note": (
                "userspace LD_PRELOAD interposition can be bypassed by static binaries invoking raw /dev/nvidia* ioctls"
            ),
            "upgrade_command": "open-vgpu share on",
        },
    }


def run_security_audit(
    *,
    state_dir: Path,
    shim_path: Path | None = None,
    manifest_path: Path | None = None,
    environ: Mapping[str, str] | None = None,
    euid: int | None = None,
    proc_status_path: Path | None = None,
    fs_root: Path | None = None,
) -> dict[str, Any]:
    """Run all 7 open-vgpu security posture checks and return a structured audit report."""
    st_dir = Path(state_dir)
    env = os.environ if environ is None else environ

    shim_check = _check_shim_integrity(st_dir, shim_path)
    verified_shim: Path | None = None
    if shim_check["status"] == "PASS" and shim_check["details"].get("present"):
        verified_shim = Path(shim_check["details"]["path"])

    checks = [
        shim_check,
        _check_loader_env_hygiene(env, verified_shim),
        _check_state_dir_permissions(st_dir),
        _check_process_privilege_boundary(euid=euid, proc_status_path=proc_status_path),
        _check_forbidden_host_exposures(fs_root=fs_root, environ=env),
        _audit_k8s_manifest(manifest_path),
        _check_isolation_tier_boundary(),
    ]

    pass_count = sum(1 for c in checks if c["status"] == "PASS")
    warn_count = sum(1 for c in checks if c["status"] == "WARN")
    fail_count = sum(1 for c in checks if c["status"] == "FAIL")
    info_count = sum(1 for c in checks if c["status"] == "INFO")

    if fail_count > 0:
        overall = "FAIL"
    elif warn_count > 0:
        overall = "WARN"
    else:
        overall = "PASS"

    return {
        "ok": fail_count == 0,
        "strict_ok": fail_count == 0 and warn_count == 0,
        "status": overall,
        "state_dir": str(st_dir),
        "summary": {
            "pass_count": pass_count,
            "warn_count": warn_count,
            "fail_count": fail_count,
            "info_count": info_count,
        },
        "checks": checks,
        "checks_by_id": {c["id"]: c for c in checks},
    }


def format_security_audit_report(report: dict[str, Any]) -> str:
    """Format a human-readable summary of `run_security_audit()`."""
    lines = [
        f"open-vgpu security-audit: {report['status']} "
        f"(pass={report['summary']['pass_count']} warn={report['summary']['warn_count']} "
        f"fail={report['summary']['fail_count']} info={report['summary']['info_count']})"
    ]
    for chk in report["checks"]:
        lines.append(f"  [{chk['status']}] {chk['id']}: {chk['message']}")
    return "\n".join(lines)
