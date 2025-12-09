#!/usr/bin/env python3
"""
Repository Collection Module
Collects Brazilian government repositories from GitHub.
"""

import sys
from pathlib import Path

# Add project root to Python path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

import time
from typing import List, Dict
import requests
from config.settings import (
    GOVERNMENT_ORGANIZATIONS,
    GITHUB_API_TOKEN,
    GITHUB_RATE_LIMIT_DELAY,
    GITHUB_API_BASE_URL,
    MAX_REPOSITORIES_TO_ANALYZE
)
from utils.helpers import setup_logger, save_json, save_csv, format_timestamp
from config.settings import DATA_DIR

logger = setup_logger(__name__)

class RepositoryCollector:
    """Collects repositories from GitHub organizations."""
    
    def __init__(self):
        """Initialize the repository collector."""
        self.headers = {
            "Accept": "application/vnd.github.v3+json",
            "User-Agent": "BrazilGovSecurityAnalysis/1.0"
        }
        
        # Only add authorization if token is provided
        if GITHUB_API_TOKEN and GITHUB_API_TOKEN != "your_token_here_optional":
            self.headers["Authorization"] = f"token {GITHUB_API_TOKEN}"
            logger.info("Using GitHub API token for authentication")
        else:
            logger.info("Using GitHub API without authentication (rate limited)")
        
        self.repositories = []
    
    def fetch_organization_repositories(self, org_name: str, max_pages: int = 3) -> List[Dict]:
        """
        Fetch repositories from a GitHub organization.
        
        Args:
            org_name: Organization name
            max_pages: Maximum number of pages to fetch
        
        Returns:
            List of repository dictionaries
        """
        repositories = []
        
        for page in range(1, max_pages + 1):
            url = f"{GITHUB_API_BASE_URL}/orgs/{org_name}/repos"
            params = {
                "per_page": 100,
                "page": page,
                "sort": "updated",
                "direction": "desc"
            }
            
            try:
                logger.info(f"Fetching page {page} for organization {org_name}")
                response = requests.get(
                    url,
                    headers=self.headers,
                    params=params,
                    timeout=30
                )
                
                if response.status_code == 403:
                    logger.warning(f"Rate limit reached for {org_name}")
                    time.sleep(60)
                    continue
                
                if response.status_code == 401:
                    logger.warning(f"Authentication issue for {org_name}. Trying without authentication...")
                    # Try without authorization header
                    headers_without_auth = self.headers.copy()
                    if "Authorization" in headers_without_auth:
                        del headers_without_auth["Authorization"]
                    
                    response = requests.get(
                        url,
                        headers=headers_without_auth,
                        params=params,
                        timeout=30
                    )
                
                if response.status_code != 200:
                    logger.error(f"Error {response.status_code} for {org_name}: {response.text[:100]}")
                    break
                
                page_repos = response.json()
                
                if not page_repos:
                    break
                
                for repo in page_repos:
                    if self._is_valid_repository(repo):
                        repository_data = self._extract_repository_data(repo, org_name)
                        repositories.append(repository_data)
                
                logger.info(f"Found {len(page_repos)} repositories on page {page}, valid: {len(repositories)}")
                
                if len(page_repos) < 100:
                    break
                
                # Longer delay without authentication
                if not GITHUB_API_TOKEN or GITHUB_API_TOKEN == "your_token_here_optional":
                    time.sleep(2)  # Longer delay for unauthenticated requests
                else:
                    time.sleep(GITHUB_RATE_LIMIT_DELAY)
                
            except requests.exceptions.RequestException as e:
                logger.error(f"Request error for {org_name}: {e}")
                break
            except Exception as e:
                logger.error(f"Unexpected error for {org_name}: {e}")
                break
        
        return repositories
    
    def _is_valid_repository(self, repo_data: Dict) -> bool:
        """
        Check if repository is valid for analysis.
        
        Args:
            repo_data: Repository data from GitHub API
        
        Returns:
            True if repository is valid
        """
        # Skip forks
        if repo_data.get('fork', True):
            return False
        
        # Skip archived repositories
        if repo_data.get('archived', False):
            return False
        
        # Skip empty repositories
        if repo_data.get('size', 0) < 10:  # Less than 10 KB
            return False
        
        # Skip repositories without primary language
        if not repo_data.get('language'):
            return False
        
        # Only include certain languages for analysis
        valid_languages = ['Python', 'JavaScript', 'Java', 'PHP', 'Ruby', 'Go', 'C#', 'TypeScript']
        if repo_data.get('language') not in valid_languages:
            return False
        
        return True
    
    def _extract_repository_data(self, repo_data: Dict, org_name: str) -> Dict:
        """
        Extract relevant repository data.
        
        Args:
            repo_data: Repository data from GitHub API
            org_name: Organization name
        
        Returns:
            Extracted repository data
        """
        return {
            'organization': org_name,
            'name': repo_data['name'],
            'full_name': repo_data['full_name'],
            'url': repo_data['html_url'],
            'clone_url': repo_data['clone_url'],
            'ssh_url': repo_data['ssh_url'],
            'language': repo_data['language'],
            'stars': repo_data['stargazers_count'],
            'forks': repo_data['forks_count'],
            'size_kb': repo_data['size'],
            'last_updated': repo_data['updated_at'],
            'created_at': repo_data['created_at'],
            'has_issues': repo_data['has_issues'],
            'has_wiki': repo_data['has_wiki'],
            'is_archived': repo_data['archived'],
            'topics': repo_data.get('topics', [])
        }
    
    def collect_all_repositories(self) -> List[Dict]:
        """
        Collect repositories from all government organizations.
        
        Returns:
            List of all collected repositories
        """
        all_repositories = []
        
        for org_name in GOVERNMENT_ORGANIZATIONS:
            logger.info(f"Collecting repositories from {org_name}")
            
            org_repositories = self.fetch_organization_repositories(org_name, max_pages=1)  # Only 1 page for now
            all_repositories.extend(org_repositories)
            
            logger.info(f"Collected {len(org_repositories)} repositories from {org_name}")
            
            # Limit total repositories if configured
            if len(all_repositories) >= MAX_REPOSITORIES_TO_ANALYZE:
                logger.info(f"Reached maximum repository limit: {MAX_REPOSITORIES_TO_ANALYZE}")
                all_repositories = all_repositories[:MAX_REPOSITORIES_TO_ANALYZE]
                break
            
            # Longer delay without authentication
            if not GITHUB_API_TOKEN or GITHUB_API_TOKEN == "your_token_here_optional":
                time.sleep(3)  # Longer delay for unauthenticated requests
            else:
                time.sleep(GITHUB_RATE_LIMIT_DELAY)
        
        return all_repositories
    
    def save_repositories(self, repositories: List[Dict]) -> Dict[str, Path]:
        """
        Save collected repositories to files.
        
        Args:
            repositories: List of repository dictionaries
        
        Returns:
            Dictionary with paths to saved files
        """
        timestamp = format_timestamp()
        
        output_files = {
            'json': DATA_DIR / "repositories" / f"repositories_{timestamp}.json",
            'csv': DATA_DIR / "repositories" / f"repositories_{timestamp}.csv"
        }
        
        # Save as JSON
        if save_json(repositories, output_files['json']):
            logger.info(f"Saved {len(repositories)} repositories to JSON: {output_files['json']}")
        else:
            logger.error(f"Failed to save repositories to JSON")
            output_files['json'] = None
        
        # Save as CSV
        if save_csv(repositories, output_files['csv']):
            logger.info(f"Saved {len(repositories)} repositories to CSV: {output_files['csv']}")
        else:
            logger.error(f"Failed to save repositories to CSV")
            output_files['csv'] = None
        
        return output_files
    
    def generate_statistics(self, repositories: List[Dict]) -> Dict:
        """
        Generate statistics about collected repositories.
        
        Args:
            repositories: List of repository dictionaries
        
        Returns:
            Statistics dictionary
        """
        if not repositories:
            return {}
        
        stats = {
            'total_repositories': len(repositories),
            'organizations_count': len(set(r['organization'] for r in repositories)),
            'languages': {},
            'repositories_per_organization': {},
            'avg_repo_size_kb': 0,
            'repositories_with_issues': 0,
            'repositories_with_wiki': 0
        }
        
        # Language distribution
        for repo in repositories:
            lang = repo['language']
            stats['languages'][lang] = stats['languages'].get(lang, 0) + 1
        
        # Organization distribution
        for repo in repositories:
            org = repo['organization']
            stats['repositories_per_organization'][org] = (
                stats['repositories_per_organization'].get(org, 0) + 1
            )
        
        # Size statistics
        total_size = sum(repo['size_kb'] for repo in repositories)
        stats['avg_repo_size_kb'] = total_size / len(repositories) if repositories else 0
        
        # Features statistics
        stats['repositories_with_issues'] = sum(1 for repo in repositories if repo['has_issues'])
        stats['repositories_with_wiki'] = sum(1 for repo in repositories if repo['has_wiki'])
        
        return stats
    
    def print_statistics(self, statistics: Dict):
        """
        Print statistics in a readable format.
        
        Args:
            statistics: Statistics dictionary
        """
        if not statistics:
            logger.warning("No statistics to display")
            return
        
        logger.info("=" * 60)
        logger.info("REPOSITORY COLLECTION STATISTICS")
        logger.info("=" * 60)
        logger.info(f"Total repositories collected: {statistics['total_repositories']}")
        logger.info(f"Organizations analyzed: {statistics['organizations_count']}")
        
        logger.info("\nLanguage Distribution:")
        for lang, count in sorted(
            statistics['languages'].items(),
            key=lambda x: x[1],
            reverse=True
        ):
            percentage = (count / statistics['total_repositories']) * 100
            logger.info(f"  {lang}: {count} ({percentage:.1f}%)")
        
        logger.info("\nTop Organizations by Repository Count:")
        for org, count in sorted(
            statistics['repositories_per_organization'].items(),
            key=lambda x: x[1],
            reverse=True
        )[:5]:
            logger.info(f"  {org}: {count}")
        
        logger.info(f"\nAverage repository size: {statistics['avg_repo_size_kb']:.1f} KB")
        logger.info(f"Repositories with issues enabled: {statistics['repositories_with_issues']}")
        logger.info(f"Repositories with wiki enabled: {statistics['repositories_with_wiki']}")
        logger.info("=" * 60)

def main():
    """Main execution function."""
    logger.info("Starting repository collection process")
    
    collector = RepositoryCollector()
    
    try:
        # Collect repositories
        repositories = collector.collect_all_repositories()
        
        if not repositories:
            logger.error("No repositories collected")
            return False
        
        # Save repositories
        output_files = collector.save_repositories(repositories)
        
        # Generate and display statistics
        statistics = collector.generate_statistics(repositories)
        collector.print_statistics(statistics)
        
        # Save statistics
        stats_file = DATA_DIR / "repositories" / f"statistics_{format_timestamp()}.json"
        if save_json(statistics, stats_file):
            logger.info(f"Statistics saved to: {stats_file}")
        
        logger.info("Repository collection completed successfully")
        return True
        
    except Exception as e:
        logger.error(f"Repository collection failed: {e}")
        return False

if __name__ == "__main__":
    success = main()
    exit(0 if success else 1)
