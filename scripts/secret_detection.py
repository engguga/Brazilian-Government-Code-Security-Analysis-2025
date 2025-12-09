#!/usr/bin/env python3
"""
Secret Detection Module
Detects exposed secrets and credentials in cloned repositories.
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
    TRUFFLEHOG_VERIFIED_ONLY,
    TIMEOUT_SECONDS,
    DATA_DIR
)
from utils.helpers import setup_logger, load_json, save_json, save_csv, format_timestamp

logger = setup_logger(__name__)

class SecretDetector:
    """Detects exposed secrets using TruffleHog."""
    
    def __init__(self):
        """Initialize the secret detector."""
        self.results = []
    
    def scan_repository(self, repo_path: Path, repo_info: Dict) -> Optional[Dict]:
        """
        Scan a single repository for exposed secrets.
        
        Args:
            repo_path: Path to repository
            repo_info: Repository metadata
        
        Returns:
            Scan results or None if error
        """
        if not repo_path.exists():
            logger.error(f"Repository path does not exist: {repo_path}")
            return None
        
        logger.info(f"Scanning repository for secrets: {repo_info['full_name']}")
        
        # Prepare output file
        output_file = DATA_DIR / "results" / f"trufflehog_{repo_info['full_name'].replace('/', '_')}_{format_timestamp()}.json"
        output_file.parent.mkdir(parents=True, exist_ok=True)
        
        # Build TruffleHog command
        cmd = [
            "trufflehog", "filesystem",
            "--directory", str(repo_path),
            "--json",
            "--no-update"
        ]
        
        if TRUFFLEHOG_VERIFIED_ONLY:
            cmd.append("--only-verified")
        
        try:
            # Run TruffleHog
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=TIMEOUT_SECONDS
            )
            
            findings = []
            
            # TruffleHog outputs one JSON object per line
            for line in result.stdout.strip().split('\n'):
                if line.strip():
                    try:
                        finding = json.loads(line.strip())
                        
                        # Extract relevant information
                        secret_finding = {
                            "detector": finding.get("DetectorName", "Unknown"),
                            "verified": finding.get("Verified", False),
                            "path": finding.get("Path", ""),
                            "line": finding.get("Line", 0),
                            "secret": finding.get("Raw", "")[:100],  # First 100 chars
                            "confidence": finding.get("DetectorConfidence", "medium"),
                            "repository": repo_info['full_name'],
                            "organization": repo_info['organization'],
                            "language": repo_info['language']
                        }
                        
                        findings.append(secret_finding)
                        
                    except json.JSONDecodeError:
                        continue
            
            logger.info(f"Found {len(findings)} potential secrets in {repo_info['full_name']}")
            
            return {
                "repository": repo_info['full_name'],
                "organization": repo_info['organization'],
                "language": repo_info['language'],
                "total_secrets": len(findings),
                "verified_secrets": sum(1 for f in findings if f.get("verified")),
                "findings": findings,
                "raw_output_file": str(output_file)
            }
                
        except subprocess.TimeoutExpired:
            logger.error(f"TruffleHog timeout for {repo_info['full_name']} after {TIMEOUT_SECONDS} seconds")
            return None
        except Exception as e:
            logger.error(f"Unexpected error scanning {repo_info['full_name']}: {e}")
            return None
    
    def scan_all_repositories(self, metadata_file: Path) -> List[Dict]:
        """
        Scan all repositories from a metadata file.
        
        Args:
            metadata_file: Path to cloned repositories metadata
        
        Returns:
            List of scan results
        """
        if not metadata_file.exists():
            logger.error(f"Metadata file not found: {metadata_file}")
            return []
        
        # Load cloned repositories metadata
        repositories = load_json(metadata_file)
        
        if not repositories:
            logger.error("No repositories loaded from metadata file")
            return []
        
        logger.info(f"Loaded {len(repositories)} repositories for secret scanning")
        
        all_results = []
        
        for repo_info in repositories:
            repo_path = Path(repo_info['clone_path'])
            
            if not repo_path.exists():
                logger.warning(f"Repository not found: {repo_info['full_name']}. Skipping.")
                continue
            
            # Scan repository for secrets
            result = self.scan_repository(repo_path, repo_info)
            
            if result:
                all_results.append(result)
                self.results.append(result)
        
        logger.info(f"Completed secret scanning of {len(all_results)} repositories")
        return all_results
    
    def save_results(self, results: List[Dict]) -> Dict[str, Path]:
        """
        Save scan results to files.
        
        Args:
            results: List of scan results
        
        Returns:
            Dictionary with paths to saved files
        """
        timestamp = format_timestamp()
        
        # Prepare output files
        output_files = {
            'json': DATA_DIR / "results" / f"secrets_detection_{timestamp}.json",
            'csv': DATA_DIR / "results" / f"secrets_detection_{timestamp}.csv",
            'summary': DATA_DIR / "results" / f"secrets_summary_{timestamp}.json"
        }
        
        # Extract all findings for CSV
        all_findings = []
        for result in results:
            for finding in result.get("findings", []):
                all_findings.append(finding)
        
        # Save detailed findings as JSON
        if save_json(results, output_files['json']):
            logger.info(f"Saved scan results to JSON: {output_files['json']}")
        else:
            logger.error("Failed to save JSON results")
            output_files['json'] = None
        
        # Save findings as CSV
        if all_findings:
            if save_csv(all_findings, output_files['csv']):
                logger.info(f"Saved {len(all_findings)} secret findings to CSV: {output_files['csv']}")
            else:
                logger.error("Failed to save CSV results")
                output_files['csv'] = None
        else:
            logger.info("No secret findings to save to CSV")
            output_files['csv'] = None
        
        # Generate and save summary
        summary = self.generate_summary(results)
        if save_json(summary, output_files['summary']):
            logger.info(f"Saved scan summary to: {output_files['summary']}")
        else:
            logger.error("Failed to save summary")
            output_files['summary'] = None
        
        return output_files
    
    def generate_summary(self, results: List[Dict]) -> Dict:
        """
        Generate summary statistics from scan results.
        
        Args:
            results: List of scan results
        
        Returns:
            Summary statistics dictionary
        """
        if not results:
            return {
                "total_repositories_scanned": 0,
                "repositories_with_secrets": 0,
                "total_secrets": 0,
                "verified_secrets": 0,
                "secrets_by_detector": {},
                "secrets_by_language": {},
                "secrets_by_organization": {},
                "repositories_most_exposed": []
            }
        
        summary = {
            "total_repositories_scanned": len(results),
            "repositories_with_secrets": 0,
            "total_secrets": 0,
            "verified_secrets": 0,
            "secrets_by_detector": {},
            "secrets_by_language": {},
            "secrets_by_organization": {},
            "repositories_most_exposed": []
        }
        
        # Count secrets
        for result in results:
            findings = result.get("findings", [])
            
            if findings:
                summary["repositories_with_secrets"] += 1
            
            summary["total_secrets"] += len(findings)
            summary["verified_secrets"] += result.get("verified_secrets", 0)
            
            # Count by detector
            for finding in findings:
                detector = finding.get("detector", "Unknown")
                summary["secrets_by_detector"][detector] = (
                    summary["secrets_by_detector"].get(detector, 0) + 1
                )
                
                # Count by language
                lang = finding.get("language", "Unknown")
                summary["secrets_by_language"][lang] = (
                    summary["secrets_by_language"].get(lang, 0) + 1
                )
                
                # Count by organization
                org = finding.get("organization", "Unknown")
                summary["secrets_by_organization"][org] = (
                    summary["secrets_by_organization"].get(org, 0) + 1
                )
        
        # Find most exposed repositories
        repo_secret_counts = {}
        for result in results:
            repo_name = result["repository"]
            repo_secret_counts[repo_name] = len(result.get("findings", []))
        
        # Sort by secret count
        sorted_repos = sorted(repo_secret_counts.items(), key=lambda x: x[1], reverse=True)
        summary["repositories_most_exposed"] = [
            {"repository": repo, "secrets": count}
            for repo, count in sorted_repos[:10]
        ]
        
        return summary

def main():
    """Main execution function."""
    logger.info("Starting secret detection process")
    
    # Find latest cloned repositories metadata
    clones_dir = DATA_DIR / "repositories" / "clones"
    metadata_files = list(clones_dir.glob("cloned_repos_metadata_*.json"))
    
    if not metadata_files:
        logger.error("No cloned repositories metadata found. Run cloning script first.")
        return False
    
    latest_metadata = max(metadata_files, key=lambda x: x.stat().st_mtime)
    logger.info(f"Using metadata file: {latest_metadata.name}")
    
    detector = SecretDetector()
    
    try:
        # Scan all repositories
        results = detector.scan_all_repositories(latest_metadata)
        
        # Save results
        output_files = detector.save_results(results)
        
        # Print summary
        summary = detector.generate_summary(results)
        
        logger.info("=" * 60)
        logger.info("SECRET DETECTION SUMMARY")
        logger.info("=" * 60)
        logger.info(f"Repositories scanned: {summary.get('total_repositories_scanned', 0)}")
        logger.info(f"Repositories with exposed secrets: {summary.get('repositories_with_secrets', 0)}")
        logger.info(f"Total secrets found: {summary.get('total_secrets', 0)}")
        logger.info(f"Verified secrets: {summary.get('verified_secrets', 0)}")
        
        if summary.get('secrets_by_detector'):
            logger.info("\nTop Secret Types:")
            for detector_type, count in sorted(
                summary['secrets_by_detector'].items(),
                key=lambda x: x[1],
                reverse=True
            )[:5]:
                logger.info(f"  {detector_type}: {count}")
        
        logger.info("\nSecret detection completed successfully")
        return True
        
    except Exception as e:
        logger.error(f"Secret detection failed: {e}")
        import traceback
        logger.error(traceback.format_exc())
        return False

if __name__ == "__main__":
    success = main()
    exit(0 if success else 1)
