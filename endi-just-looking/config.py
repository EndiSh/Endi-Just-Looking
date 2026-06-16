import os
from dotenv import load_dotenv

load_dotenv()

OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "tinyllama")
TARGET_URL = os.getenv("TARGET_URL", "")

ALLOWED_HOSTS = {"localhost", "127.0.0.1", "::1"}

MAX_TOOL_TIMEOUT = int(os.getenv("MAX_TOOL_TIMEOUT", "20"))
FFUF_WORDLIST = os.getenv("FFUF_WORDLIST", "")
MAX_HTTP_BYTES = int(os.getenv("MAX_HTTP_BYTES", "120000"))
GENERATE_PDF_REPORT = os.getenv("GENERATE_PDF_REPORT", "false").lower() == "true"
AUTO_OPEN_REPORT = os.getenv("AUTO_OPEN_REPORT", "true").lower() == "true"
NVD_API_BASE = os.getenv(
    "NVD_API_BASE", "https://services.nvd.nist.gov/rest/json/cves/2.0"
)
NVD_RESULTS_PER_QUERY = int(os.getenv("NVD_RESULTS_PER_QUERY", "5"))

OUTPUT_DIR = os.getenv("OUTPUT_DIR", "output")
REPORTS_DIR = os.getenv("REPORTS_DIR", "reports")
os.makedirs(OUTPUT_DIR, exist_ok=True)
os.makedirs(REPORTS_DIR, exist_ok=True)

REPORT_MD_PATH = os.path.join(REPORTS_DIR, "last_report.md")
REPORT_HTML_PATH = os.path.join(REPORTS_DIR, "last_report.html")
REPORT_PDF_PATH = os.path.join(REPORTS_DIR, "last_report.pdf")
REPORT_JSON_PATH = os.path.join(REPORTS_DIR, "last_report.json")