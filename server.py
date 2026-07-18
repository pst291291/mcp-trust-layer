"""
MCP Trust Layer Server
MCP server that provides security scanning for MCP servers and Python packages.
"""

import json
from mcp.server.fastmcp import FastMCP

from scanner import scan_package, scan_url

# Create the MCP server
mcp = FastMCP(
    "MCP Trust Scanner",
    json_response=True,
)


@mcp.tool()
async def scan_pypi_package(package_name: str) -> str:
    """
    Scan a PyPI package for security vulnerabilities, secrets, and dangerous patterns.
    
    Args:
        package_name: Name of the PyPI package to scan (e.g. 'mcp', 'requests', 'flask')
    
    Returns:
        JSON string with security report including trust score (0-10), 
        high/medium/low severity findings, and detailed issue list.
    """
    result = await scan_package(package_name)
    return json.dumps(result, indent=2, default=str)


@mcp.tool()
async def scan_source_url(source_url: str) -> str:
    """
    Scan code from a URL (GitHub repo or direct archive) for security issues.
    
    Args:
        source_url: URL to scan. Supports GitHub repos (github.com/owner/repo) 
                    or direct links to .zip/.tar.gz archives.
    
    Returns:
        JSON string with security report including trust score (0-10) 
        and detailed findings.
    """
    result = await scan_url(source_url)
    return json.dumps(result, indent=2, default=str)


@mcp.tool()
async def compare_packages(package_names: str) -> str:
    """
    Compare security scores of multiple Python packages side by side.
    
    Args:
        package_names: Comma-separated list of package names (e.g. 'requests,httpx,urllib3')
    
    Returns:
        JSON string with comparative security analysis of all packages.
    """
    names = [n.strip() for n in package_names.split(",") if n.strip()]
    
    results = []
    for name in names:
        result = await scan_package(name)
        results.append({
            "package": name,
            "trust_score": result.get("trust_score"),
            "status": result.get("status"),
            "high_severity": result.get("trust_score", {}).get("high_severity", 0) if result.get("trust_score") else "N/A",
            "summary": result.get("summary", {}),
        })
    
    return json.dumps({
        "comparison": results,
        "recommendation": _get_recommendation(results),
    }, indent=2, default=str)


def _get_recommendation(results: list) -> str:
    """Generate a recommendation from comparison results."""
    scored = [r for r in results if r.get("trust_score") and r["trust_score"].get("score") is not None]
    if not scored:
        return "Insufficient data for comparison."
    
    best = max(scored, key=lambda r: r["trust_score"]["score"])
    worst = min(scored, key=lambda r: r["trust_score"]["score"])
    
    if best["trust_score"]["score"] >= 8:
        return f"Recommended: '{best['package']}' (score: {best['trust_score']['score']}/10). "
    else:
        return f"No package scored above 8/10. Best option: '{best['package']}' ({best['trust_score']['score']}/10)."


@mcp.resource("trust://schema")
def get_schema() -> str:
    """Get the security report JSON schema."""
    return json.dumps({
        "trust_score": {
            "score": "float (0-10)",
            "high_severity": "int",
            "medium_severity": "int",
            "low_severity": "int",
            "total_issues": "int",
            "files_scanned": "int",
        },
        "findings": [{
            "type": "str (secret|dangerous_pattern)",
            "severity": "str (high|medium|low)",
            "check": "str",
            "file": "str",
            "line": "int",
            "snippet": "str",
        }],
        "status": "str (completed|error|info_only|scanning)",
    }, indent=2)


if __name__ == "__main__":
    print("Starting MCP Trust Scanner Server...")
    print("Tools available:")
    print("  - scan_pypi_package(package_name) - Scan a PyPI package")
    print("  - scan_source_url(url) - Scan code from a URL")
    print("  - compare_packages(packages) - Compare multiple packages")
    print()
    print("Using Streamable HTTP transport on port 8000")
    mcp.run(transport="streamable-http")
