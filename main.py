#!/usr/bin/env python3
"""
Main entry point for Brazilian Government Code Security Analysis.
"""

import argparse
import sys
from pathlib import Path

# Add project root to Python path
project_root = Path(__file__).parent
sys.path.insert(0, str(project_root))

from config.settings import ensure_directories
from utils.helpers import setup_logger

logger = setup_logger(__name__)

def run_repository_collection():
    """Run repository collection script."""
    try:
        from scripts.repository_collection import main as collect_main
        logger.info("Starting repository collection")
        return collect_main()
    except ImportError as e:
        logger.error(f"Cannot import repository collection module: {e}")
        return False
    except Exception as e:
        logger.error(f"Repository collection failed: {e}")
        return False

def run_repository_cloning():
    """Run repository cloning script."""
    try:
        from scripts.repository_cloning import main as clone_main
        logger.info("Starting repository cloning")
        return clone_main()
    except ImportError as e:
        logger.error(f"Cannot import repository cloning module: {e}")
        return False
    except Exception as e:
        logger.error(f"Repository cloning failed: {e}")
        return False

def run_security_analysis():
    """Run security analysis script."""
    try:
        from scripts.security_analysis import main as security_main
        logger.info("Starting security analysis")
        return security_main()
    except ImportError as e:
        logger.error(f"Cannot import security analysis module: {e}")
        return False
    except Exception as e:
        logger.error(f"Security analysis failed: {e}")
        return False

def run_secret_detection():
    """Run secret detection script."""
    try:
        # Import will be implemented later
        logger.info("Secret detection module not yet implemented")
        return False
    except Exception as e:
        logger.error(f"Secret detection failed: {e}")
        return False

def run_all():
    """Run all analysis steps."""
    logger.info("Starting complete analysis pipeline")
    
    steps = [
        ("Repository Collection", run_repository_collection),
        ("Repository Cloning", run_repository_cloning),
        ("Security Analysis", run_security_analysis),
        ("Secret Detection", run_secret_detection),
    ]
    
    results = {}
    
    for step_name, step_function in steps:
        logger.info(f"\n{'='*60}")
        logger.info(f"STEP: {step_name}")
        logger.info(f"{'='*60}")
        
        try:
            success = step_function()
            results[step_name] = success
            
            if success:
                logger.info(f"{step_name} completed successfully")
            else:
                logger.warning(f"{step_name} failed or was skipped")
        
        except Exception as e:
            logger.error(f"{step_name} failed with error: {e}")
            results[step_name] = False
    
    # Summary
    logger.info(f"\n{'='*60}")
    logger.info("ANALYSIS PIPELINE COMPLETED")
    logger.info(f"{'='*60}")
    
    for step_name, success in results.items():
        status = "SUCCESS" if success else "FAILED/SKIPPED"
        logger.info(f"{step_name}: {status}")
    
    successful_steps = sum(1 for success in results.values() if success)
    total_steps = len(results)
    
    logger.info(f"\nSuccessful steps: {successful_steps}/{total_steps}")
    
    return all(results.values())

def main():
    """Parse arguments and execute appropriate command."""
    parser = argparse.ArgumentParser(
        description="Brazilian Government Code Security Analysis",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    parser.add_argument(
        '--collect',
        action='store_true',
        help='Collect repositories from GitHub'
    )
    
    parser.add_argument(
        '--clone',
        action='store_true',
        help='Clone selected repositories locally'
    )
    
    parser.add_argument(
        '--analyze',
        action='store_true',
        help='Perform security analysis'
    )
    
    parser.add_argument(
        '--secrets',
        action='store_true',
        help='Detect exposed secrets'
    )
    
    parser.add_argument(
        '--all',
        action='store_true',
        help='Run complete analysis pipeline'
    )
    
    parser.add_argument(
        '--init',
        action='store_true',
        help='Initialize project directories'
    )
    
    args = parser.parse_args()
    
    # Ensure directories exist
    ensure_directories()
    
    if args.init:
        logger.info("Project initialization completed")
        return True
    
    if args.collect:
        return run_repository_collection()
    
    elif args.clone:
        return run_repository_cloning()
    
    elif args.analyze:
        return run_security_analysis()
    
    elif args.secrets:
        return run_secret_detection()
    
    elif args.all:
        return run_all()
    
    else:
        parser.print_help()
        return False

if __name__ == "__main__":
    success = main()
    sys.exit(0 if success else 1)

def run_secret_detection():
    """Run secret detection script."""
    try:
        from scripts.secret_detection import main as secrets_main
        logger.info("Starting secret detection")
        return secrets_main()
    except ImportError as e:
        logger.error(f"Cannot import secret detection module: {e}")
        return False
    except Exception as e:
        logger.error(f"Secret detection failed: {e}")
        return False

# Update the run_all() function to include secret detection
# (The function already includes it, just verifying)

def run_visualization():
    """Run visualization script."""
    try:
        from scripts.visualization import main as viz_main
        logger.info("Starting visualization")
        return viz_main()
    except ImportError as e:
        logger.error(f"Cannot import visualization module: {e}")
        return False
    except Exception as e:
        logger.error(f"Visualization failed: {e}")
        return False

# Update run_all function
