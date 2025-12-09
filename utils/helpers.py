"""
Utility functions for the Brazilian Government Code Analysis project.
"""

import logging
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
import json
import csv

def setup_logger(name: str, log_level: str = "INFO") -> logging.Logger:
    """
    Set up a logger with console and file handlers.
    
    Args:
        name: Logger name
        log_level: Logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL)
    
    Returns:
        Configured logger instance
    """
    logger = logging.getLogger(name)
    
    if logger.hasHandlers():
        return logger
    
    logger.setLevel(getattr(logging, log_level.upper()))
    
    # Console handler
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(getattr(logging, log_level.upper()))
    
    # File handler
    from config.settings import LOGS_DIR
    log_file = LOGS_DIR / f"{name}_{datetime.now().strftime('%Y%m%d')}.log"
    file_handler = logging.FileHandler(log_file)
    file_handler.setLevel(getattr(logging, log_level.upper()))
    
    # Formatter
    formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    
    console_handler.setFormatter(formatter)
    file_handler.setFormatter(formatter)
    
    logger.addHandler(console_handler)
    logger.addHandler(file_handler)
    
    return logger

def save_json(data: Any, filepath: Path, indent: int = 2) -> bool:
    """
    Save data to JSON file.
    
    Args:
        data: Data to save
        filepath: Path to save file
        indent: JSON indentation
    
    Returns:
        True if successful, False otherwise
    """
    try:
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=indent, default=str, ensure_ascii=False)
        return True
    except Exception as e:
        logging.error(f"Error saving JSON to {filepath}: {e}")
        return False

def load_json(filepath: Path) -> Optional[Any]:
    """
    Load data from JSON file.
    
    Args:
        filepath: Path to JSON file
    
    Returns:
        Loaded data or None if error
    """
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception as e:
        logging.error(f"Error loading JSON from {filepath}: {e}")
        return None

def save_csv(data: List[Dict], filepath: Path) -> bool:
    """
    Save data to CSV file.
    
    Args:
        data: List of dictionaries to save
        filepath: Path to save file
    
    Returns:
        True if successful, False otherwise
    """
    if not data:
        logging.warning(f"No data to save to {filepath}")
        return False
    
    try:
        with open(filepath, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=data[0].keys())
            writer.writeheader()
            writer.writerows(data)
        return True
    except Exception as e:
        logging.error(f"Error saving CSV to {filepath}: {e}")
        return False

def load_csv(filepath: Path) -> Optional[List[Dict]]:
    """
    Load data from CSV file.
    
    Args:
        filepath: Path to CSV file
    
    Returns:
        List of dictionaries or None if error
    """
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            reader = csv.DictReader(f)
            return list(reader)
    except Exception as e:
        logging.error(f"Error loading CSV from {filepath}: {e}")
        return None

def format_timestamp(timestamp: Optional[str] = None) -> str:
    """
    Format timestamp for filenames.
    
    Args:
        timestamp: Optional timestamp string
    
    Returns:
        Formatted timestamp string
    """
    if timestamp is None:
        timestamp = datetime.now().isoformat()
    
    dt = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
    return dt.strftime('%Y%m%d_%H%M%S')

def calculate_severity_score(severity: str) -> float:
    """
    Calculate severity score based on severity level.
    
    Args:
        severity: Severity level (CRITICAL, HIGH, MEDIUM, LOW, INFO)
    
    Returns:
        Severity score
    """
    from config.settings import SEVERITY_MAPPING
    return SEVERITY_MAPPING.get(severity.upper(), 0)

def validate_repository_data(repo_data: Dict) -> bool:
    """
    Validate repository data structure.
    
    Args:
        repo_data: Repository data dictionary
    
    Returns:
        True if valid, False otherwise
    """
    required_fields = ['full_name', 'clone_url', 'language']
    
    for field in required_fields:
        if field not in repo_data or not repo_data[field]:
            return False
    
    return True
