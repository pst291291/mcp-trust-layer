"""
MCP Trust Layer - Security Scanner Engine
Scans MCP servers and Python packages for security vulnerabilities.
"""

import re
import json
import tempfile
import os
import httpx
import zipfile
import io
import tarfile
from typing import Optional


# ─── Secret Patterns ──────────────────────────────────────────────
SECRET_PATTERNS = [
    (r'(?i)(?:api[_-]?key|apikey|api[_-]?secret)\s*[:=]\s*["\']?[A-Za-z0-9_\-]{16,}', "API Key/Secret"),
    (r'(?i)sk-[A-Za-z0-9]{32,}', "OpenAI API Key"),
    (r'(?i)ghp_[A-Za-z0-9]{36,}', "GitHub Personal Access Token"),
    (r'(?i)gho_[A-Za-z0-9]{36,}', "GitHub OAuth Token"),
    (r'(?i)AKIA[0-9A-Z]{16}', "AWS Access Key"),
    (r'(?i)-----BEGIN (?:RSA |EC )?PRIVATE KEY-----', "Private Key"),
    (r'(?i)-----BEGIN CERTIFICATE-----', "Certificate"),
    (r'(?i)token\s*[:=]\s*["\']?[A-Za-z0-9_\-]{20,}', "Generic Token"),
    (r'(?i)password\s*[:=]\s*["\']?[^\s"\']{8,}', "Password"),
    (r'(?i)(?:bearer|jwt)\s+[A-Za-z0-9_\-\.]{20,}', "JWT/Bearer Token"),
    (r'(?i)mongodb(?:\+srv)?://[^\s\'"]+', "MongoDB Connection String"),
    (r'(?i)postgresql?://[^\s\'"]+', "PostgreSQL Connection String"),
    (r'(?i)redis://[^\s\'"]+', "Redis Connection String"),
    (r'(?i)https?://[^\s\'"]*@[^\s\'"]+', "URL with credentials"),
]

# ─── Dangerous Patterns ────────────────────────────────────────────
DANGEROUS_IMPORTS = [
    "subprocess", "os.system", "os.popen", "shutil", "eval(", "exec(",
    "compile(", "__import__", "pickle.load", "shelve", "marshal",
    "tempfile.mkdtemp", "tempfile.mkstemp",
]

DANGEROUS_PATTERNS = [
    (r'os\.(?:system|popen|spawn|exec)', "OS Command Execution"),
    (r'subprocess\.(?:call|run|Popen|check_output|check_call)', "Subprocess Execution"),
    (r'eval\s*\(', "eval()"),
    (r'exec\s*\(', "exec()"),
    (r'__import__\s*\(', "Dynamic Import"),
    (r'pickle\.(?:load|loads)', "Pickle Deserialization"),
    (r'open\([^)]+,\s*["\']w', "File Write"),
    (r'open\([^)]+,\s*["\']a', "File Append"),
    (r'requests?\.(?:get|post|put|delete)\s*\(', "HTTP Request (outbound)"),
    (r'urllib', "URL Fetch"),
    (r'socket\.', "Socket/Network Access"),
    (r'os\.environ', "Environment Variable Read"),
    (r'inject', "Potential Injection Reference"),
    (r'(?i)prompt.*injection', "Prompt Injection Mention"),
    (r'(?i)system.*prompt', "System Prompt"),
]


def download_and_extract_pypi(package_name: str, version: Optional[str] = None) -> Optional[str]:
    """Download a PyPI package and return path to extracted contents."""
    try:
        # Get package info
        url = f"https://pypi.org/pypi/{package_name}/json"
        resp = httpx.get(url, timeout=30)
        if resp.status_code != 200:
            return None
        
        data = resp.json()
        
        # Find download URL
        if version is None:
            version = data["info"]["version"]
        
        for url_info in data["urls"]:
            if url_info["packagetype"] in ("sdist", "bdist_wheel"):
                download_url = url_info["url"]
                break
        else:
            return None
        
        # Download
        dl_resp = httpx.get(download_url, timeout=60)
        if dl_resp.status_code != 200:
            return None
        
        # Extract to temp dir
        tmp_dir = tempfile.mkdtemp(prefix=f"mcp_scan_{package_name}_")
        
        if download_url.endswith(".whl"):
            with zipfile.ZipFile(io.BytesIO(dl_resp.content)) as zf:
                zf.extractall(tmp_dir)
        elif download_url.endswith(".tar.gz"):
            with tarfile.open(fileobj=io.BytesIO(dl_resp.content), mode="r:gz") as tf:
                tf.extractall(tmp_dir)
        elif download_url.endswith(".zip"):
            with zipfile.ZipFile(io.BytesIO(dl_resp.content)) as zf:
                zf.extractall(tmp_dir)
        
        return tmp_dir
    except Exception as e:
        return None


def scan_github_api(repo_url: str) -> Optional[str]:
    """Try to scan a GitHub repo via the API."""
    try:
        # Parse owner/repo from URL
        match = re.search(r'github\.com[:/]([^/\s]+/[^/\s\.]+)', repo_url)
        if not match:
            return None
        
        repo_path = match.group(1).rstrip("/")
        
        # Try to get repo contents tree via API
        url = f"https://api.github.com/repos/{repo_path}/git/trees/main?recursive=1"
        resp = httpx.get(url, timeout=30, headers={"Accept": "application/vnd.github.v3+json"})
        if resp.status_code != 200:
            # Try master branch
            url = f"https://api.github.com/repos/{repo_path}/git/trees/master?recursive=1"
            resp = httpx.get(url, timeout=30, headers={"Accept": "application/vnd.github.v3+json"})
        
        if resp.status_code != 200:
            return None
        
        return repo_path
        
    except Exception:
        return None


def scan_code(content: str, filename: str = "unknown") -> dict:
    """Run security scans on code content."""
    findings = []
    
    lines = content.split("\n")
    
    # Check for secrets
    for pattern, name in SECRET_PATTERNS:
        for i, line in enumerate(lines, 1):
            if re.search(pattern, line):
                findings.append({
                    "type": "secret",
                    "severity": "high",
                    "check": name,
                    "file": filename,
                    "line": i,
                    "snippet": line.strip()[:120],
                })
                break  # One finding per pattern per file
    
    # Check for dangerous patterns
    for pattern, name in DANGEROUS_PATTERNS:
        for i, line in enumerate(lines, 1):
            if re.search(pattern, line):
                findings.append({
                    "type": "dangerous_pattern",
                    "severity": "medium",
                    "check": name,
                    "file": filename,
                    "line": i,
                    "snippet": line.strip()[:120],
                })
                break
    
    return {
        "issues": findings,
        "lines_analyzed": len(lines),
        "file": filename,
    }


def scan_directory(path: str) -> dict:
    """Recursively scan all Python files in a directory."""
    all_findings = []
    total_lines = 0
    files_scanned = 0
    files_skipped = []
    
    # File patterns to skip
    skip_dirs = {"__pycache__", ".git", "node_modules", ".eggs", "*.egg-info", ".tox", "venv", ".venv", "env"}
    python_files = []
    
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        for f in files:
            if f.endswith(".py"):
                python_files.append(os.path.join(root, f))
    
    for filepath in python_files:
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            
            relpath = os.path.relpath(filepath, path)
            result = scan_code(content, relpath)
            all_findings.extend(result["issues"])
            total_lines += result["lines_analyzed"]
            files_scanned += 1
        except Exception as e:
            files_skipped.append(str(filepath))
    
    return {
        "files_scanned": files_scanned,
        "total_lines": total_lines,
        "files_skipped": files_skipped,
        "issues": all_findings,
    }


def calculate_trust_score(scan_result: dict) -> dict:
    """Calculate a trust score from 0-10 based on scan results."""
    issues = scan_result.get("issues", [])
    
    # Base score
    score = 10.0
    
    high_count = sum(1 for i in issues if i["severity"] == "high")
    med_count = sum(1 for i in issues if i["severity"] == "medium")
    low_count = sum(1 for i in issues if i["severity"] == "low")
    
    # Deduct
    score -= high_count * 2.0
    score -= med_count * 0.5
    score -= low_count * 0.1
    
    # Bonus for more files scanned (more thorough = more trustworthy)
    files = scan_result.get("files_scanned", 0)
    if files > 50:
        score += 0.5
    elif files > 20:
        score += 0.3
    
    # Clamp
    score = max(0, min(10, score))
    
    return {
        "score": round(score, 1),
        "high_severity": high_count,
        "medium_severity": med_count,
        "low_severity": low_count,
        "total_issues": len(issues),
        "files_scanned": scan_result.get("files_scanned", 0),
    }


async def scan_package(package_name: str) -> dict:
    """
    Scan a PyPI package for security issues.
    """
    result = {
        "package": package_name,
        "scan_type": "pypi",
        "status": "scanning",
        "trust_score": None,
        "findings": [],
        "summary": {},
    }
    
    # Download package
    tmp_dir = download_and_extract_pypi(package_name)
    if not tmp_dir:
        # Try scanning via PyPI JSON API only (light scan)
        try:
            url = f"https://pypi.org/pypi/{package_name}/json"
            resp = httpx.get(url, timeout=30)
            if resp.status_code == 200:
                data = resp.json()
                result["status"] = "info_only"
                result["version"] = data["info"].get("version", "unknown")
                result["summary"] = {
                    "note": "Unable to download source for deep scan. Package info retrieved from PyPI.",
                    "requires": data["info"].get("requires_dist", []) or [],
                    "home_page": data["info"].get("home_page", ""),
                }
                return result
        except:
            pass
        
        result["status"] = "error"
        result["error"] = f"Could not download package '{package_name}'"
        return result
    
    try:
        scan_result = scan_directory(tmp_dir)
        
        trust = calculate_trust_score(scan_result)
        
        # Cleanup
        import shutil
        shutil.rmtree(tmp_dir, ignore_errors=True)
        
        result["status"] = "completed"
        result["findings"] = scan_result["issues"]
        result["trust_score"] = trust
        result["summary"] = {
            "files_scanned": scan_result["files_scanned"],
            "total_lines": scan_result["total_lines"],
        }
        
    except Exception as e:
        import shutil
        shutil.rmtree(tmp_dir, ignore_errors=True)
        result["status"] = "error"
        result["error"] = str(e)
    
    return result


async def scan_url(source_url: str) -> dict:
    """
    Scan a source URL (GitHub repo or package archive).
    """
    result = {
        "source": source_url,
        "scan_type": "url",
        "status": "scanning",
        "trust_score": None,
        "findings": [],
    }
    
    # Try GitHub API first
    repo_path = scan_github_api(source_url)
    if repo_path:
        # We can access the repo metadata but can't easily download all files
        # For now, report what we know
        result["status"] = "info_only"
        result["repo_path"] = repo_path
        result["summary"] = {
            "note": "GitHub repo metadata accessible. Deep code scan requires cloning.",
            "repo_url": source_url,
        }
        return result
    
    # Try downloading as direct archive
    try:
        resp = httpx.get(source_url, timeout=30)
        if resp.status_code == 200:
            tmp_dir = tempfile.mkdtemp(prefix="mcp_scan_url_")
            try:
                if source_url.endswith(".tar.gz") or source_url.endswith(".tgz"):
                    with tarfile.open(fileobj=io.BytesIO(resp.content), mode="r:gz") as tf:
                        tf.extractall(tmp_dir)
                elif source_url.endswith(".zip"):
                    with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
                        zf.extractall(tmp_dir)
                else:
                    # Assume tar.gz
                    with tarfile.open(fileobj=io.BytesIO(resp.content), mode="r:gz") as tf:
                        tf.extractall(tmp_dir)
                
                scan_result = scan_directory(tmp_dir)
                trust = calculate_trust_score(scan_result)
                
                import shutil
                shutil.rmtree(tmp_dir, ignore_errors=True)
                
                result["status"] = "completed"
                result["findings"] = scan_result["issues"]
                result["trust_score"] = trust
                result["summary"] = {
                    "files_scanned": scan_result["files_scanned"],
                    "total_lines": scan_result["total_lines"],
                }
                return result
            except:
                import shutil
                shutil.rmtree(tmp_dir, ignore_errors=True)
    except:
        pass
    
    result["status"] = "error"
    result["error"] = f"Could not access or scan '{source_url}'"
    return result
