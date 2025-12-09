#!/usr/bin/env python3
"""
Repository Cloning Module
Clones selected repositories for local analysis.
"""

import sys
from pathlib import Path

# Add project root to Python path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

import subprocess
import os
import time
import shutil
import random
from typing import List, Dict

from config.settings import SAMPLE_SIZE, DATA_DIR
from utils.helpers import setup_logger, load_json, save_json, format_timestamp

logger = setup_logger(__name__)

class RepositoryCloner:
    """Clones repositories for local analysis."""
    
    def __init__(self):
        """Initialize the repository cloner."""
        self.cloned_repositories = []
    
    def select_repositories_for_analysis(self, repositories: List[Dict], sample_size: int = SAMPLE_SIZE) -> List[Dict]:
        """
        Select a diverse sample of repositories for analysis.
        
        Args:
            repositories: List of repository dictionaries
            sample_size: Number of repositories to select
        
        Returns:
            Selected repository list
        """
        if not repositories:
            logger.error("No repositories available for selection")
            return []
        
        # Filter repositories: exclude too large (> 50MB) or archived
        filtered = []
        for repo in repositories:
            size_mb = int(repo.get('size_kb', 0)) / 1024
            
            # Check if archived - handle both string and boolean
            is_archived = repo.get('is_archived', False)
            if isinstance(is_archived, str):
                is_archived = is_archived.lower() == 'true'
            
            if size_mb < 50 and not is_archived:
                filtered.append(repo)
        
        logger.info(f"Repositories after filtering: {len(filtered)}/{len(repositories)}")
        
        if not filtered:
            logger.error("No repositories passed the filter criteria")
            return []
        
        # Limit sample size to available repositories
        sample_size = min(sample_size, len(filtered))
        
        # Stratify by language for diverse sample
        repos_by_lang = {}
        for repo in filtered:
            lang = repo.get('language', 'Unknown')
            if lang not in repos_by_lang:
                repos_by_lang[lang] = []
            repos_by_lang[lang].append(repo)
        
        # Select proportional sample (but at least 1 per language if possible)
        selected = []
        remaining = sample_size
        
        # First, ensure we have at least 1 from each language
        for lang, lang_repos in repos_by_lang.items():
            if remaining > 0 and lang_repos:
                selected.append(random.choice(lang_repos))
                remaining -= 1
        
        # If we still have slots, fill proportionally
        if remaining > 0:
            # Recalculate proportions with remaining repositories
            remaining_repos = [r for r in filtered if r not in selected]
            
            if remaining_repos:
                # Select remaining randomly
                to_select = min(remaining, len(remaining_repos))
                selected.extend(random.sample(remaining_repos, to_select))
        
        logger.info(f"Selected {len(selected)} repositories for analysis")
        
        return selected
    
    def clone_repository(self, repo: Dict, target_dir: Path) -> Dict:
        """
        Clone a single repository.
        
        Args:
            repo: Repository dictionary
            target_dir: Target directory for cloning
        
        Returns:
            Cloning result dictionary
        """
        repo_name = repo['full_name'].replace('/', '_')
        clone_path = target_dir / repo_name
        
        # Remove if already exists
        if clone_path.exists():
            shutil.rmtree(clone_path)
        
        # Create directory
        clone_path.mkdir(parents=True, exist_ok=True)
        
        logger.info(f"Cloning {repo['full_name']}...")
        
        try:
            # Clone via HTTPS with depth 1 (shallow clone)
            result = subprocess.run(
                ['git', 'clone', '--depth', '1', repo['clone_url'], str(clone_path)],
                capture_output=True,
                text=True,
                timeout=300  # 5 minutes
            )
            
            if result.returncode == 0:
                logger.info(f"Successfully cloned {repo['full_name']} ({repo['language']})")
                
                # Calculate repository size
                size_mb = self._get_repository_size(clone_path)
                
                return {
                    'success': True,
                    'path': str(clone_path),
                    'repo': repo,
                    'size_mb': size_mb,
                    'error': None
                }
            else:
                error_msg = result.stderr[:200] if result.stderr else "Unknown error"
                logger.error(f"Failed to clone {repo['full_name']}: {error_msg}")
                return {
                    'success': False,
                    'path': str(clone_path),
                    'repo': repo,
                    'size_mb': 0,
                    'error': error_msg
                }
                
        except subprocess.TimeoutExpired:
            logger.error(f"Timeout while cloning {repo['full_name']}")
            return {
                'success': False,
                'path': str(clone_path),
                'repo': repo,
                'size_mb': 0,
                'error': 'timeout'
            }
        except Exception as e:
            logger.error(f"Error cloning {repo['full_name']}: {str(e)[:200]}")
            return {
                'success': False,
                'path': str(clone_path),
                'repo': repo,
                'size_mb': 0,
                'error': str(e)
            }
    
    def _get_repository_size(self, path: Path) -> float:
        """
        Calculate repository size in MB.
        
        Args:
            path: Repository path
        
        Returns:
            Size in MB
        """
        total_size = 0
        for dirpath, dirnames, filenames in os.walk(path):
            for f in filenames:
                fp = os.path.join(dirpath, f)
                if os.path.exists(fp):
                    total_size += os.path.getsize(fp)
        return total_size / (1024 * 1024)  # MB
    
    def clone_selected_repositories(self, selected_repos: List[Dict]) -> List[Dict]:
        """
        Clone all selected repositories.
        
        Args:
            selected_repos: List of selected repositories
        
        Returns:
            List of cloning results
        """
        clone_dir = DATA_DIR / "repositories" / "clones"
        clone_dir.mkdir(parents=True, exist_ok=True)
        
        results = []
        
        for i, repo in enumerate(selected_repos, 1):
            logger.info(f"[{i}/{len(selected_repos)}] Starting clone...")
            
            result = self.clone_repository(repo, clone_dir)
            results.append(result)
            
            # Small pause to avoid overloading
            if i < len(selected_repos):
                time.sleep(1)  # 1 second delay between clones
        
        return results
    
    def save_cloning_metadata(self, results: List[Dict]) -> Path:
        """
        Save cloning metadata to file.
        
        Args:
            results: List of cloning results
        
        Returns:
            Path to metadata file
        """
        metadata = []
        
        for result in results:
            if result.get('success'):
                metadata.append({
                    'full_name': result['repo']['full_name'],
                    'clone_path': result['path'],
                    'language': result['repo']['language'],
                    'size_mb': result['size_mb'],
                    'url': result['repo']['url'],
                    'organization': result['repo']['organization'],
                    'stars': result['repo']['stars'],
                    'forks': result['repo']['forks']
                })
        
        metadata_file = DATA_DIR / "repositories" / "clones" / f"cloned_repos_metadata_{format_timestamp()}.json"
        
        if save_json(metadata, metadata_file):
            logger.info(f"Metadata saved to: {metadata_file}")
            return metadata_file
        else:
            logger.error("Failed to save metadata")
            return None
    
    def print_cloning_statistics(self, results: List[Dict]):
        """
        Print cloning statistics.
        
        Args:
            results: List of cloning results
        """
        successful = [r for r in results if r.get('success')]
        failed = [r for r in results if not r.get('success')]
        
        logger.info("=" * 60)
        logger.info("REPOSITORY CLONING STATISTICS")
        logger.info("=" * 60)
        logger.info(f"Total attempted: {len(results)}")
        logger.info(f"Successfully cloned: {len(successful)}")
        logger.info(f"Failed: {len(failed)}")
        
        if successful:
            logger.info("\nSuccessfully cloned repositories:")
            for result in successful[:10]:  # Show first 10
                repo_name = result['repo']['full_name']
                size_mb = result['size_mb']
                lang = result['repo']['language']
                logger.info(f"  ✓ {repo_name} ({lang}, {size_mb:.1f} MB)")
            
            if len(successful) > 10:
                logger.info(f"  ... and {len(successful) - 10} more")
        
        if failed:
            logger.info("\nFailed to clone:")
            for result in failed[:5]:  # Show first 5 failures
                repo_name = result['repo']['full_name']
                error = result.get('error', 'Unknown error')
                logger.info(f"  ✗ {repo_name}: {error[:100]}")
            
            if len(failed) > 5:
                logger.info(f"  ... and {len(failed) - 5} more")
        
        logger.info("=" * 60)

def main():
    """Main execution function."""
    logger.info("Starting repository cloning process")
    
    # Find latest repositories file
    repo_dir = DATA_DIR / "repositories"
    json_files = list(repo_dir.glob("repositories_*.json"))
    
    if not json_files:
        logger.error("No repository files found. Run collection script first.")
        return False
    
    latest_file = max(json_files, key=lambda x: x.stat().st_mtime)
    logger.info(f"Using repository file: {latest_file.name}")
    
    # Load repositories
    repositories = load_json(latest_file)
    if not repositories:
        logger.error("Failed to load repositories")
        return False
    
    logger.info(f"Loaded {len(repositories)} repositories")
    
    cloner = RepositoryCloner()
    
    try:
        # Select repositories for analysis
        selected_repos = cloner.select_repositories_for_analysis(repositories, SAMPLE_SIZE)
        
        if not selected_repos:
            logger.error("No repositories selected for cloning")
            return False
        
        logger.info("\nSelected repositories for cloning:")
        for repo in selected_repos:
            size_mb = int(repo['size_kb']) / 1024
            logger.info(f"  - {repo['full_name']} ({repo['language']}, {size_mb:.1f} MB)")
        
        # Clone repositories
        results = cloner.clone_selected_repositories(selected_repos)
        
        # Save metadata
        metadata_file = cloner.save_cloning_metadata(results)
        
        # Print statistics
        cloner.print_cloning_statistics(results)
        
        logger.info("Repository cloning completed successfully")
        return True
        
    except Exception as e:
        logger.error(f"Repository cloning failed: {e}")
        import traceback
        logger.error(traceback.format_exc())
        return False

if __name__ == "__main__":
    success = main()
    exit(0 if success else 1)
