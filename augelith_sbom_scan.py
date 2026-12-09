#!/usr/bin/env python3
"""Augelith SBOM scan: check an SBOM for known and actively exploited vulnerabilities.

Runs where you run it (your laptop or your CI runner). Your SBOM file never leaves that machine: only the package
URL (purl, name and version) of each component goes to OSV.dev, and the list of actively exploited
vulnerabilities is downloaded from CISA (KEV). No account, no API key, Python standard library only.

    python3 augelith_sbom_scan.py sbom.cdx.json [--fail-on exploited|any|none] [--markdown summary.md]

Exit code: 1 if the --fail-on condition is met (default: an actively exploited vulnerability), 2 on a read error.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field

__version__ = "1.0.0"
OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
SITE = "https://augelith.com/en/sbom-scan?utm_source=github-action&utm_medium=summary"
MAX_DETAILS = 300          # vulnerability records fetched for aliases (CVE numbers), to stay polite to OSV
USER_AGENT = f"augelith-sbom-scan/{__version__} (+https://github.com/augelith/sbom-scan-action)"


@dataclass
class Component:
    name: str
    version: str
    purl: str = ""
    vulns: list[str] = field(default_factory=list)
    exploited: list[str] = field(default_factory=list)


# -- reading SBOMs --------------------------------------------------------------------------------------------------

def _clean_purl(purl: str) -> str:
    """OSV wants a purl with a version, without qualifiers or subpath."""
    purl = purl.strip().split("#", 1)[0].split("?", 1)[0]
    return purl if purl.startswith("pkg:") and "@" in purl else ""


def read_sbom(data: dict) -> list[Component]:
    """CycloneDX JSON (components, nested too) or SPDX 2.x JSON (packages with a purl reference)."""
    out: list[Component] = []
    if "components" in data or data.get("bomFormat") == "CycloneDX":
        stack = list(data.get("components") or [])
        while stack:
            c = stack.pop(0)
            if not isinstance(c, dict):
                continue
            out.append(Component(str(c.get("name") or "?"), str(c.get("version") or ""), _clean_purl(str(c.get("purl") or ""))))
            stack.extend(c.get("components") or [])
    elif "packages" in data or "spdxVersion" in data:
        for p in data.get("packages") or []:
            purl = ""
            for ref in p.get("externalRefs") or []:
                if str(ref.get("referenceType", "")).lower() == "purl":
                    purl = _clean_purl(str(ref.get("referenceLocator") or ""))
                    break
            out.append(Component(str(p.get("name") or "?"), str(p.get("versionInfo") or ""), purl))
    else:
        raise ValueError("not a CycloneDX or SPDX JSON document")
    seen, unique = set(), []
    for c in out:
        key = c.purl or f"{c.name}@{c.version}"
        if key not in seen:
            seen.add(key)
            unique.append(c)
    return unique


# -- sources --------------------------------------------------------------------------------------------------------

def _http(url: str, body: dict | None = None, timeout: int = 60) -> dict:
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"User-Agent": USER_AGENT, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def check(components: list[Component], http=_http) -> list[str]:
    """Fill in vulns and exploited per component. Returns warnings (sources that could not be reached)."""
    warnings: list[str] = []
    checkable = [c for c in components if c.purl]
    for start in range(0, len(checkable), 500):
        part = checkable[start:start + 500]
        try:
            res = http(OSV_BATCH, {"queries": [{"package": {"purl": c.purl}} for c in part]})
        except (urllib.error.URLError, OSError, ValueError) as e:
            warnings.append(f"OSV.dev could not be reached ({e}); results are incomplete.")
            break
        for c, r in zip(part, res.get("results") or []):
            c.vulns = sorted({v["id"] for v in (r or {}).get("vulns") or [] if v.get("id")})
    try:
        kev = {v["cveID"] for v in http(KEV_URL).get("vulnerabilities") or [] if v.get("cveID")}
    except (urllib.error.URLError, OSError, ValueError) as e:
        warnings.append(f"The CISA KEV list could not be downloaded ({e}); exploited status is unknown.")
        return warnings
    aliases: dict[str, set[str]] = {}
    for vid in sorted({v for c in components for v in c.vulns})[:MAX_DETAILS]:
        if vid.startswith("CVE-"):
            aliases[vid] = {vid}
            continue
        try:
            rec = http(OSV_VULN + vid)
            aliases[vid] = {a for a in rec.get("aliases") or [] if a.startswith("CVE-")}
        except (urllib.error.URLError, OSError, ValueError):
            aliases[vid] = set()
    for c in components:
        hits = []
        for v in c.vulns:
            cves = aliases.get(v, {v} if v.startswith("CVE-") else set())
            hits.extend(sorted(cves & kev))
        c.exploited = sorted(set(hits))
    return warnings


# -- output ---------------------------------------------------------------------------------------------------------

def markdown(components: list[Component], warnings: list[str], name: str) -> str:
    affected = [c for c in components if c.vulns]
    exploited = [c for c in components if c.exploited]
    unchecked = [c for c in components if not c.purl]
    lines = [f"## SBOM scan: {name}", "",
             f"| Components | Checked | With known vulnerabilities | Actively exploited | Not checkable (no purl) |",
             "|---:|---:|---:|---:|---:|",
             f"| {len(components)} | {len(components) - len(unchecked)} | {len(affected)} | {len(exploited)} | {len(unchecked)} |", ""]
    if exploited:
        lines += ["### :rotating_light: Actively exploited", "",
                  "Under the EU Cyber Resilience Act (CRA), a manufacturer must report an actively exploited "
                  "vulnerability in its product within 24 hours.", ""]
        lines += [f"- **{c.name} {c.version}**: {', '.join(c.exploited)}" for c in exploited] + [""]
    if affected:
        lines += ["### Known vulnerabilities", "", "| Component | Version | Vulnerabilities |", "|---|---|---|"]
        for c in sorted(affected, key=lambda c: (not c.exploited, -len(c.vulns), c.name.lower())):
            shown = ", ".join(c.vulns[:6]) + (f" and {len(c.vulns) - 6} more" if len(c.vulns) > 6 else "")
            lines.append(f"| {c.name} | {c.version} | {shown} |")
        lines.append("")
    elif not warnings:
        lines += ["No known vulnerabilities found in the checked components.", ""]
    lines += [f"> :warning: {w}" for w in warnings]
    lines += ["", "<sub>Sources: OSV.dev and CISA KEV. This is a snapshot; new vulnerabilities appear every day. "
              f"Want this checked every night, with an email when something gets exploited? [Augelith CRA monitoring]({SITE}).</sub>"]
    return "\n".join(lines) + "\n"


def text(components: list[Component], warnings: list[str]) -> str:
    rows = [f"{len(components)} components, {sum(1 for c in components if c.vulns)} with known vulnerabilities, "
            f"{sum(1 for c in components if c.exploited)} actively exploited, "
            f"{sum(1 for c in components if not c.purl)} without purl (not checked)"]
    for c in sorted((c for c in components if c.vulns), key=lambda c: (not c.exploited, c.name.lower())):
        flag = "EXPLOITED " + ",".join(c.exploited) if c.exploited else f"{len(c.vulns)} known"
        rows.append(f"  {c.name} {c.version}: {flag}")
    rows += [f"warning: {w}" for w in warnings]
    return "\n".join(rows)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Check an SBOM (CycloneDX or SPDX JSON) for known and actively exploited vulnerabilities.")
    ap.add_argument("sbom", help="path to the SBOM file")
    ap.add_argument("--fail-on", choices=("exploited", "any", "none"), default="exploited")
    ap.add_argument("--markdown", help="also write a Markdown summary to this file")
    ap.add_argument("--version", action="version", version=__version__)
    a = ap.parse_args(argv)
    try:
        with open(a.sbom, encoding="utf-8") as f:
            comps = read_sbom(json.load(f))
    except (OSError, ValueError) as e:
        print(f"error: could not read {a.sbom}: {e}", file=sys.stderr)
        return 2
    warnings = check(comps)
    print(text(comps, warnings))
    md = markdown(comps, warnings, os.path.basename(a.sbom))
    for path in filter(None, (a.markdown, os.environ.get("GITHUB_STEP_SUMMARY"))):
        with open(path, "a", encoding="utf-8") as f:
            f.write(md)
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as f:
            f.write(f"vulnerable={sum(1 for c in comps if c.vulns)}\nexploited={sum(1 for c in comps if c.exploited)}\n")
    if a.fail_on == "exploited" and any(c.exploited for c in comps):
        return 1
    if a.fail_on == "any" and any(c.vulns for c in comps):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
