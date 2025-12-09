#!/usr/bin/env python3
"""
Security Analysis Module - Fixed version
Performs static application security testing (SAST) on cloned repositories.
"""

import sys
from pathlib import Path

# Add project root to Python path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

import subprocess
import json
import os
from typing import Dict, List, Optional
import pandas as pd

from config.settings import (
    MIN_SEVERITY_LEVEL,
    TIMEOUT_SECONDS,
    DATA_DIR
)
from utils.helpers import setup_logger, save_json, save_csv, format_timestamp

logger = setup_logger(__name__)

class SecurityAnalyzer:
    """Performs security analysis using Semgrep."""
    
    def __init__(self):
        """Initialize the security analyzer."""
        self.results = []
        self.severity_mapping = {
            "ERROR": "CRITICAL",
            "WARNING": "HIGH", 
            "INFO": "MEDIUM"
        }
    
    def get_language_config(self, language: str) -> str:
        """Get appropriate Semgrep config for a language."""
        config_map = {
            "Python": "p/python",
            "JavaScript": "p/javascript",
            "TypeScript": "p/typescript",
            "Java": "p/java",
            "C#": "p/csharp",
            "PHP": "p/php",
            "Ruby": "p/ruby",
            "Go": "p/go"
        }
        return config_map.get(language, "auto")
    
    def analyze_repository(self, repo_path: Path, repo_info: Dict) -> Optional[Dict]:
        """
        Analyze a single repository with Semgrep.
        
        Args:
            repo_path: Path to repository
            repo_info: Repository metadata
        
        Returns:
            Analysis results or None if error
        """
        if not repo_path.exists():
            logger.error(f"Repository path does not exist: {repo_path}")
            return None
        
        logger.info(f"Analyzing repository: {repo_info['full_name']} ({repo_info['language']})")
        
        # Prepare output file
        output_file = DATA_DIR / "results" / f"semgrep_{repo_info['full_name'].replace('/', '_')}_{format_timestamp()}.json"
        output_file.parent.mkdir(parents=True, exist_ok=True)
        
        # Get appropriate config for language
        language_config = self.get_language_config(repo_info['language'])
        
        # Build Semgrep command
        cmd = [
            "semgrep", "scan",
            "--config", language_config,
            "--json",
            "--quiet",
            "--metrics", "on",  # Enable metrics
            str(repo_path)
        ]
        
        try:
            # Run Semgrep
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=TIMEOUT_SECONDS
            )
            
            # Check if we got any output
            if result.stdout and result.stdout.strip():
                try:
                    findings_data = json.loads(result.stdout)
                    
                    # Extract relevant findings
                    findings = self._extract_findings(findings_data, repo_info)
                    
                    # Save raw results
                    save_json(findings_data, output_file)
                    
                    if findings:
                        logger.info(f"Found {len(findings)} vulnerabilities in {repo_info['full_name']}")
                    else:
                        logger.info(f"No vulnerabilities found in {repo_info['full_name']}")
                    
                    return {
                        "repository": repo_info['full_name'],
                        "organization": repo_info['organization'],
                        "language": repo_info['language'],
                        "total_findings": len(findings),
                        "findings": findings,
                        "raw_output_file": str(output_file)
                    }
                    
                except json.JSONDecodeError as e:
                    logger.warning(f"Could not parse JSON output for {repo_info['full_name']}: {e}")
                    # Check if there's any useful output
                    if "No files to scan" in result.stdout or "Nothing to scan" in result.stdout:
                        logger.info(f"No files to scan in {repo_info['full_name']}")
                    return None
            else:
                # No output - might be empty repo or no matching files
                logger.info(f"No output from Semgrep for {repo_info['full_name']}")
                if result.stderr:
                    logger.debug(f"Stderr: {result.stderr[:200]}")
                return None
                
        except subprocess.TimeoutExpired:
            logger.error(f"Semgrep timeout for {repo_info['full_name']} after {TIMEOUT_SECONDS} seconds")
            return None
        except Exception as e:
            logger.error(f"Unexpected error analyzing {repo_info['full_name']}: {e}")
            return None
    
    def _extract_findings(self, semgrep_data: Dict, repo_info: Dict) -> List[Dict]:
        """
        Extract and format findings from Semgrep output.
        
        Args:
            semgrep_data: Raw Semgrep JSON output
            repo_info: Repository metadata
        
        Returns:
            List of formatted findings
        """
        findings = []
        
        for result in semgrep_data.get("results", []):
            # Map Semgrep severity to our severity levels
            semgrep_severity = result.get("extra", {}).get("severity", "INFO")
            severity = self.severity_mapping.get(semgrep_severity, "LOW")
            
            # Skip findings below minimum severity
            severity_levels = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
            if severity_levels.index(severity) > severity_levels.index(MIN_SEVERITY_LEVEL):
                continue
            
            finding = {
                "check_id": result.get("check_id", ""),
                "path": result.get("path", ""),
                "start_line": result.get("start", {}).get("line", 0),
                "end_line": result.get("end", {}).get("line", 0),
                "message": result.get("extra", {}).get("message", ""),
                "severity": severity,
                "metadata": result.get("extra", {}).get("metadata", {}),
                "content": result.get("extra", {}).get("lines", ""),
                "repository": repo_info['full_name'],
                "organization": repo_info['organization'],
                "language": repo_info['language']
            }
            
            findings.append(finding)
        
        return findings
    
    def analyze_all_repositories(self, metadata_file: Path) -> List[Dict]:
        """
        Analyze all repositories from a metadata file.
        
        Args:
            metadata_file: Path to cloned repositories metadata
        
        Returns:
            List of analysis results
        """
        if not metadata_file.exists():
            logger.error(f"Metadata file not found: {metadata_file}")
            return []
        
        # Load cloned repositories metadata
        from utils.helpers import load_json
        repositories = load_json(metadata_file)
        
        if not repositories:
            logger.error("No repositories loaded from metadata file")
            return []
        
        logger.info(f"Loaded {len(repositories)} repositories for analysis")
        
        all_results = []
        
        for repo_info in repositories:
            repo_path = Path(repo_info['clone_path'])
            
            if not repo_path.exists():
                logger.warning(f"Repository not found: {repo_info['full_name']}. Skipping.")
                continue
            
            # Analyze repository
            result = self.analyze_repository(repo_path, repo_info)
            
            if result:
                all_results.append(result)
                self.results.append(result)
        
        logger.info(f"Completed analysis of {len(all_results)} repositories")
        return all_results
    
    def save_results(self, results: List[Dict]) -> Dict[str, Path]:
        """
        Save analysis results to files.
        
        Args:
            results: List of analysis results
        
        Returns:
            Dictionary with paths to saved files
        """
        timestamp = format_timestamp()
        
        # Prepare output files
        output_files = {
            'json': DATA_DIR / "results" / f"security_analysis_{timestamp}.json",
            'csv': DATA_DIR / "results" / f"security_analysis_{timestamp}.csv",
            'summary': DATA_DIR / "results" / f"security_summary_{timestamp}.json"
        }
        
        # Extract all findings for CSV
        all_findings = []
        for result in results:
            for finding in result.get("findings", []):
                all_findings.append(finding)
        
        # Save detailed findings as JSON
        if save_json(results, output_files['json']):
            logger.info(f"Saved analysis results to JSON: {output_files['json']}")
        else:
            logger.error("Failed to save JSON results")
            output_files['json'] = None
        
        # Save findings as CSV
        if all_findings:
            if save_csv(all_findings, output_files['csv']):
                logger.info(f"Saved {len(all_findings)} findings to CSV: {output_files['csv']}")
            else:
                logger.error("Failed to save CSV results")
                output_files['csv'] = None
        else:
            logger.info("No findings to save to CSV")
            output_files['csv'] = None
        
        # Generate and save summary
        summary = self.generate_summary(results)
        if save_json(summary, output_files['summary']):
            logger.info(f"Saved analysis summary to: {output_files['summary']}")
        else:
            logger.error("Failed to save summary")
            output_files['summary'] = None
        
        return output_files
    
    def generate_summary(self, results: List[Dict]) -> Dict:
        """
        Generate summary statistics from analysis results.
        
        Args:
            results: List of analysis results
        
        Returns:
            Summary statistics dictionary
        """
        if not results:
            return {
                "total_repositories_analyzed": 0,
                "repositories_with_findings": 0,
                "total_findings": 0,
                "findings_by_severity": {
                    "CRITICAL": 0,
                    "HIGH": 0,
                    "MEDIUM": 0,
                    "LOW": 0,
                    "INFO": 0
                },
                "findings_by_language": {},
                "findings_by_organization": {},
                "most_common_check_ids": {},
                "repositories_most_vulnerable": []
            }
        
        summary = {
            "total_repositories_analyzed": len(results),
            "repositories_with_findings": 0,
            "total_findings": 0,
            "findings_by_severity": {
                "CRITICAL": 0,
                "HIGH": 0,
                "MEDIUM": 0,
                "LOW": 0,
                "INFO": 0
            },
            "findings_by_language": {},
            "findings_by_organization": {},
            "most_common_check_ids": {},
            "repositories_most_vulnerable": []
        }
        
        # Count findings
        for result in results:
            findings = result.get("findings", [])
            
            if findings:
                summary["repositories_with_findings"] += 1
            
            summary["total_findings"] += len(findings)
            
            # Count by severity
            for finding in findings:
                severity = finding.get("severity", "INFO")
                summary["findings_by_severity"][severity] = (
                    summary["findings_by_severity"].get(severity, 0) + 1
                )
                
                # Count by language
                lang = finding.get("language", "Unknown")
                summary["findings_by_language"][lang] = (
                    summary["findings_by_language"].get(lang, 0) + 1
                )
                
                # Count by organization
                org = finding.get("organization", "Unknown")
                summary["findings_by_organization"][org] = (
                    summary["findings_by_organization"].get(org, 0) + 1
                )
                
                # Count check IDs
                check_id = finding.get("check_id", "Unknown")
                summary["most_common_check_ids"][check_id] = (
                    summary["most_common_check_ids"].get(check_id, 0) + 1
                )
        
        # Find most vulnerable repositories
        repo_vulnerabilities = {}
        for result in results:
            repo_name = result["repository"]
            repo_vulnerabilities[repo_name] = len(result.get("findings", []))
        
        # Sort by vulnerability count
        sorted_repos = sorted(repo_vulnerabilities.items(), key=lambda x: x[1], reverse=True)
        summary["repositories_most_vulnerable"] = [
            {"repository": repo, "vulnerabilities": count}
            for repo, count in sorted_repos[:10]
        ]
        
        return summary

def main():
    """Main execution function."""
    logger.info("Starting security analysis process")
    
    # Find latest cloned repositories metadata
    clones_dir = DATA_DIR / "repositories" / "clones"
    metadata_files = list(clones_dir.glob("cloned_repos_metadata_*.json"))
    
    if not metadata_files:
        logger.error("No cloned repositories metadata found. Run cloning script first.")
        return False
    
    latest_metadata = max(metadata_files, key=lambda x: x.stat().st_mtime)
    logger.info(f"Using metadata file: {latest_metadata.name}")
    
    analyzer = SecurityAnalyzer()
    
    try:
        # Analyze all repositories
        results = analyzer.analyze_all_repositories(latest_metadata)
        
        # Save results
        output_files = analyzer.save_results(results)
        
        # Print summary
        summary = analyzer.generate_summary(results)
        
        logger.info("=" * 60)
        logger.info("SECURITY ANALYSIS SUMMARY")
        logger.info("=" * 60)
        logger.info(f"Repositories analyzed: {summary.get('total_repositories_analyzed', 0)}")
        logger.info(f"Repositories with findings: {summary.get('repositories_with_findings', 0)}")
        logger.info(f"Total findings: {summary.get('total_findings', 0)}")
        
        if summary.get('findings_by_severity'):
            logger.info("\nFindings by severity:")
            for severity, count in summary['findings_by_severity'].items():
                if count > 0:
                    logger.info(f"  {severity}: {count}")
        
        logger.info("\nSecurity analysis completed successfully")
        return True
        
    except Exception as e:
        logger.error(f"Security analysis failed: {e}")
        import traceback
        logger.error(traceback.format_exc())
        return False

if __name__ == "__main__":
    success = main()
    exit(0 if success else 1)
