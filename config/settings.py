"""
Configuration settings for the Brazilian Government Code Analysis project.
"""

import os
from pathlib import Path
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# Project paths
PROJECT_ROOT = Path(__file__).parent.parent
DATA_DIR = PROJECT_ROOT / "data"
SCRIPTS_DIR = PROJECT_ROOT / "scripts"
REPORTS_DIR = PROJECT_ROOT / "reports"
NOTEBOOKS_DIR = PROJECT_ROOT / "notebooks"
LOGS_DIR = PROJECT_ROOT / "logs"

# GitHub API configuration
GITHUB_API_TOKEN = os.getenv("GITHUB_API_TOKEN", "")
GITHUB_RATE_LIMIT_DELAY = float(os.getenv("GITHUB_RATE_LIMIT_DELAY", "1.0"))
GITHUB_API_BASE_URL = "https://api.github.com"

# Analysis configuration
MAX_REPOSITORIES_TO_ANALYZE = int(os.getenv("MAX_REPOSITORIES_TO_ANALYZE", "50"))
SAMPLE_SIZE = int(os.getenv("SAMPLE_SIZE", "20"))
TIMEOUT_SECONDS = int(os.getenv("TIMEOUT_SECONDS", "300"))
MAX_FILE_SIZE_MB = int(os.getenv("MAX_FILE_SIZE_MB", "50"))

# Security scanning configuration
SEMGREP_CONFIG = os.getenv("SEMGREP_CONFIG", "auto")
TRUFFLEHOG_VERIFIED_ONLY = os.getenv("TRUFFLEHOG_VERIFIED_ONLY", "true").lower() == "true"
MIN_SEVERITY_LEVEL = os.getenv("MIN_SEVERITY_LEVEL", "MEDIUM")

# Output configuration
OUTPUT_FORMAT = os.getenv("OUTPUT_FORMAT", "csv")
COMPRESS_OUTPUT = os.getenv("COMPRESS_OUTPUT", "false").lower() == "true"
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")

# Government organizations to analyze
GOVERNMENT_ORGANIZATIONS = [
    "govbr",                    # Federal Government
    "dadosgovbr",              # Open Data
    "spbgov",                  # São Paulo State Government
    "prefeiturasp",            # São Paulo City Hall
    "ministeriodasaude",       # Ministry of Health
    "ministeriodaeducacao",    # Ministry of Education
    "ibge",                    # Brazilian Institute of Geography and Statistics
    "dataprev",                # Social Security Information and Technology Company
    "serpro",                  # Federal Data Processing Service
    "caixa",                   # Caixa Econômica Federal
]

# Severity mapping for vulnerability classification
SEVERITY_MAPPING = {
    "CRITICAL": 10,
    "HIGH": 7,
    "MEDIUM": 4,
    "LOW": 1,
    "INFO": 0.5
}

# Language extensions to analyze
LANGUAGE_EXTENSIONS = {
    "Python": [".py"],
    "JavaScript": [".js", ".jsx", ".ts", ".tsx"],
    "Java": [".java"],
    "PHP": [".php"],
    "Ruby": [".rb"],
    "Go": [".go"],
    "C#": [".cs"],
}

def ensure_directories():
    """Ensure all required directories exist."""
    directories = [
        DATA_DIR,
        DATA_DIR / "repositories",
        DATA_DIR / "results",
        SCRIPTS_DIR,
        REPORTS_DIR,
        NOTEBOOKS_DIR,
        LOGS_DIR,
    ]
    
    for directory in directories:
        directory.mkdir(parents=True, exist_ok=True)
    
    return True
