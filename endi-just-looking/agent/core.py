import json

from langchain_ollama import OllamaLLM

from config import OLLAMA_MODEL
from .nvd_api import search_nvd
from .reporting import ReportWriter
from .tools import fetch_robots, inspect_http, probe_common_paths, run_ffuf, run_nmap


llm = OllamaLLM(model=OLLAMA_MODEL, temperature=0.2)


def emit_status(message: str) -> None:
    print(f"[STATUS] {message}", flush=True)


def _extract_evidence(observations: list[str]) -> list[dict]:
    evidence = []
    for line in "\n".join(observations).splitlines():
        stripped = line.strip()
        lowered = stripped.lower()

        if stripped.startswith("Title:"):
            evidence.append(
                {
                    "category": "title",
                    "value": stripped.split(":", 1)[1].strip(),
                    "confidence": 0.85,
                }
            )
        elif stripped.startswith("- x-powered-by:"):
            evidence.append(
                {
                    "category": "technology",
                    "value": stripped.split(":", 1)[1].strip(),
                    "confidence": 0.95,
                }
            )
        elif stripped.startswith("- server:"):
            evidence.append(
                {
                    "category": "server",
                    "value": stripped.split(":", 1)[1].strip(),
                    "confidence": 0.90,
                }
            )
        elif stripped.startswith("Scripts sample:"):
            evidence.append(
                {
                    "category": "scripts",
                    "value": stripped.split(":", 1)[1].strip(),
                    "confidence": 0.70,
                }
            )
        elif stripped.startswith("Links sample:"):
            evidence.append(
                {
                    "category": "links",
                    "value": stripped.split(":", 1)[1].strip(),
                    "confidence": 0.65,
                }
            )
        elif stripped.startswith("- access-control-allow-origin:"):
            evidence.append(
                {
                    "category": "header",
                    "value": stripped,
                    "confidence": 0.85,
                }
            )
        elif stripped.startswith("- x-frame-options:"):
            evidence.append(
                {
                    "category": "header",
                    "value": stripped,
                    "confidence": 0.85,
                }
            )
        elif stripped.startswith("- x-content-type-options:"):
            evidence.append(
                {
                    "category": "header",
                    "value": stripped,
                    "confidence": 0.85,
                }
            )
        elif stripped.startswith("Forms ("):
            if not stripped.startswith("Forms (0)"):
                evidence.append(
                    {"category": "forms", "value": stripped, "confidence": 0.75}
                )
        elif stripped.startswith("Inputs ("):
            if not stripped.startswith("Inputs (0)"):
                evidence.append(
                    {"category": "inputs", "value": stripped, "confidence": 0.75}
                )
        elif stripped.startswith("- set-cookie:"):
            evidence.append(
                {"category": "cookie", "value": stripped, "confidence": 0.80}
            )
        elif stripped.startswith("- admin: HTTP 200"):
            evidence.append(
                {"category": "route", "value": stripped, "confidence": 0.90}
            )
        elif stripped.startswith("- login: HTTP 200"):
            evidence.append(
                {"category": "route", "value": stripped, "confidence": 0.80}
            )
        elif stripped.startswith("- api: HTTP 500"):
            evidence.append(
                {"category": "api_error", "value": stripped, "confidence": 0.92}
            )
        elif "/tcp open" in lowered:
            evidence.append(
                {"category": "port", "value": stripped, "confidence": 0.95}
            )
        elif lowered.startswith("disallow:"):
            evidence.append(
                {"category": "robots_hint", "value": stripped, "confidence": 0.88}
            )
        elif "robots.txt" in lowered and "error" not in lowered:
            evidence.append(
                {"category": "robots", "value": stripped, "confidence": 0.60}
            )

    return evidence


def _keywords_from_observations(observations: list[str]) -> list[str]:
    keywords = set()
    blob = "\n".join(observations).lower()

    if "owasp juice shop" in blob or "juice shop" in blob:
        keywords.update({"owasp juice shop", "juice shop"})
    if "x-powered-by: express" in blob:
        keywords.update({"express", "node.js"})
    if "angular" in blob:
        keywords.add("angular")
    if "access-control-allow-origin: *" in blob:
        keywords.add("cors")
    if "content-security-policy" not in blob:
        keywords.add("xss")

    return sorted(keywords)[:6]


def _llm_summary(payload: dict) -> str | None:
    prompt = f"""
You are writing a concise defensive pentest summary for a local lab website.
User prompt: {payload['user_prompt']}
Target: {payload['target']}
Risk summary: {json.dumps(payload['risk_summary'], ensure_ascii=False)}
Candidate CVEs: {json.dumps(payload['candidate_cves'], ensure_ascii=False)}
Do not claim confirmed exploitation.
"""
    try:
        return str(llm.invoke(prompt))
    except Exception:
        return None


def build_agent():
    return {
        "name": "Endi Just Looking",
        "entrypoint": run_agent_test,
    }


def run_agent_test(url: str | None = None, user_prompt: str | None = None):
    target = url or "http://localhost:3000"
    user_prompt = (
        user_prompt
        or "Analizo target-in dhe jep risket kryesore me candidate CVEs."
    )

    print(f"\nStarting intelligent agent on {target}...\n")

    emit_status("Planning: po interpretoj promptin e userit...")
    planning = {
        "goal": user_prompt,
        "include_ffuf": "ffuf" in user_prompt.lower()
        or "directory" in user_prompt.lower(),
    }

    observations = [f"planning:\n{json.dumps(planning, ensure_ascii=False)}"]

    emit_status("Reconnaissance: po marr headers, HTML dhe robots.txt...")
    observations.append(f"inspect_http:\n{inspect_http(target)}")
    observations.append(f"fetch_robots:\n{fetch_robots(target)}")

    emit_status("Scanning: po kontrolloj portat dhe common paths...")
    observations.append(f"run_nmap:\n{run_nmap(target)}")
    observations.append(
        f"probe_common_paths:\n{probe_common_paths(target)}"
    )

    if planning["include_ffuf"]:
        observations.append(f"run_ffuf:\n{run_ffuf(target)}")

    emit_status("Vulnerability Assessment: po krahasoj evidence me NVD API...")
    evidence = _extract_evidence(observations)
    keywords = _keywords_from_observations(observations)

    candidate_cves = []
    nvd_error = None
    for keyword in keywords[:3]:
        try:
            candidate_cves.extend(search_nvd(keyword))
        except Exception as exc:
            nvd_error = str(exc)
            break

    deduped = []
    seen = set()
    for item in candidate_cves:
        cve_id = item.get("cve_id")
        if cve_id and cve_id not in seen:
            seen.add(cve_id)
            deduped.append(item)

    blob = "\n".join(observations).lower()
    risk_summary = []
    possible_vulnerabilities = []
    recommended_checks = []

    if "content-security-policy" not in blob:
        risk_summary.append("Missing Content-Security-Policy header")
        possible_vulnerabilities.append("Potential client-side injection exposure")
        recommended_checks.append(
            "Verify whether user-controlled content reaches dangerous DOM sinks without CSP mitigation."
        )

    if "x-frame-options" not in blob:
        risk_summary.append("Missing X-Frame-Options header")
        possible_vulnerabilities.append("Potential clickjacking exposure")
        recommended_checks.append(
            "Check whether sensitive pages can be framed by another origin."
        )

    if any(item["category"] in {"forms", "inputs"} for item in evidence):
        risk_summary.append("Interactive input surface discovered")
        possible_vulnerabilities.append("Validation and authorization review needed")
        recommended_checks.append(
            "Review server-side validation and authorization around user actions."
        )

    if "set-cookie" in blob:
        risk_summary.append("Application issues cookies")
        possible_vulnerabilities.append("Session policy should be reviewed")
        recommended_checks.append(
            "Inspect HttpOnly, Secure, and SameSite cookie flags in the browser."
        )

    if "access-control-allow-origin: *" in blob:
        risk_summary.append("Overly permissive CORS policy detected")
        possible_vulnerabilities.append("Cross-origin data exposure may be possible")
        recommended_checks.append(
            "Review whether wildcard CORS is intended and whether sensitive API responses are exposed cross-origin."
        )

    if "- admin: http 200" in blob:
        risk_summary.append("Admin route appears directly reachable")
        possible_vulnerabilities.append("Administrative surface may be exposed")
        recommended_checks.append(
            "Verify whether the /admin path requires authentication and authorization."
        )

    if "- api: http 500" in blob:
        risk_summary.append("API route returns server error")
        possible_vulnerabilities.append(
            "Potential unhandled exception or unstable backend route"
        )
        recommended_checks.append(
            "Inspect the /api route for error handling, stack traces, and unexpected data disclosure."
        )

    if "disallow: /ftp" in blob:
        risk_summary.append("robots.txt reveals hidden application areas")
        possible_vulnerabilities.append(
            "Sensitive paths may be discoverable through robots hints"
        )
        recommended_checks.append(
            "Review whether paths listed in robots.txt expose files, backups, or internal functionality."
        )

    if not risk_summary:
        risk_summary.append(
            "No high-confidence risk signals were inferred from the current evidence set."
        )

    emit_status("Exploitation: po kaloj ne controlled lab validation...")
    exploitation = {
        "mode": "controlled_lab_validation",
        "notes": [
            "No aggressive exploitation was executed.",
            "This phase is limited to safe validation ideas inside the isolated Docker lab.",
            "Use the findings to manually validate weaknesses on the website you control.",
        ],
    }

    payload = {
        "target": target,
        "user_prompt": user_prompt,
        "phases": [
            "Planning",
            "Reconnaissance",
            "Scanning",
            "Vulnerability Assessment",
            "Exploitation (controlled lab validation)",
            "Reporting",
        ],
        "evidence": evidence,
        "risk_summary": risk_summary,
        "possible_vulnerabilities": possible_vulnerabilities,
        "nvd_keywords": keywords,
        "candidate_cves": deduped[:10],
        "recommended_checks": recommended_checks,
        "nvd_error": nvd_error,
        "exploitation": exploitation,
        "raw_observations": observations,
    }

    emit_status("Reporting: po gjeneroj raportin final...")
    llm_summary = _llm_summary(payload)
    writer = ReportWriter(payload)
    written = writer.write_all(llm_summary=llm_summary)
    markdown_report = writer.to_markdown(llm_summary=llm_summary)

    print("\nAgent finished.\n")
    print(f"Report saved to: {', '.join(written)}\n")
    print(markdown_report)

    return payload
