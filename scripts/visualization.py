#!/usr/bin/env python3
"""
Visualization Module for Security Analysis Results.
"""

import sys
from pathlib import Path

# Add project root to Python path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from utils.helpers import load_json, setup_logger
from config.settings import DATA_DIR

logger = setup_logger(__name__)

def load_latest_results():
    """Load latest security analysis results."""
    results_dir = DATA_DIR / "results"
    
    # Find latest security analysis CSV
    csv_files = list(results_dir.glob("security_analysis_*.csv"))
    if not csv_files:
        logger.error("No security analysis CSV files found")
        return None
    
    latest_csv = max(csv_files, key=lambda x: x.stat().st_mtime)
    logger.info(f"Loading results from: {latest_csv.name}")
    
    return pd.read_csv(latest_csv)

def create_visualizations(df):
    """Create visualizations from analysis DataFrame."""
    if df.empty:
        logger.warning("No data to visualize")
        return False
    
    # Create output directory for visualizations
    viz_dir = DATA_DIR / "results" / "visualizations"
    viz_dir.mkdir(parents=True, exist_ok=True)
    
    # Set style
    plt.style.use('seaborn-v0_8-darkgrid')
    sns.set_palette("husl")
    
    # 1. Vulnerabilities by Severity
    plt.figure(figsize=(10, 6))
    severity_counts = df['severity'].value_counts()
    colors = ['#ff6b6b', '#ffa726', '#ffee58', '#4ecdc4', '#45b7d1']
    ax1 = severity_counts.plot(kind='bar', color=colors[:len(severity_counts)])
    plt.title('Vulnerabilities by Severity Level', fontsize=16, fontweight='bold')
    plt.xlabel('Severity', fontsize=12)
    plt.ylabel('Number of Vulnerabilities', fontsize=12)
    plt.xticks(rotation=45)
    
    # Add value labels on bars
    for i, v in enumerate(severity_counts.values):
        ax1.text(i, v + 0.5, str(v), ha='center', fontweight='bold')
    
    plt.tight_layout()
    plt.savefig(viz_dir / 'vulnerabilities_by_severity.png', dpi=300, bbox_inches='tight')
    plt.close()
    
    # 2. Vulnerabilities by Programming Language
    plt.figure(figsize=(12, 6))
    language_counts = df['language'].value_counts()
    ax2 = language_counts.plot(kind='bar', color='#3498db')
    plt.title('Vulnerabilities by Programming Language', fontsize=16, fontweight='bold')
    plt.xlabel('Language', fontsize=12)
    plt.ylabel('Number of Vulnerabilities', fontsize=12)
    plt.xticks(rotation=45)
    
    # Add value labels
    for i, v in enumerate(language_counts.values):
        ax2.text(i, v + 0.5, str(v), ha='center', fontweight='bold')
    
    plt.tight_layout()
    plt.savefig(viz_dir / 'vulnerabilities_by_language.png', dpi=300, bbox_inches='tight')
    plt.close()
    
    # 3. Vulnerabilities by Organization
    plt.figure(figsize=(10, 6))
    org_counts = df['organization'].value_counts()
    ax3 = org_counts.plot(kind='bar', color='#9b59b6')
    plt.title('Vulnerabilities by Organization', fontsize=16, fontweight='bold')
    plt.xlabel('Organization', fontsize=12)
    plt.ylabel('Number of Vulnerabilities', fontsize=12)
    plt.xticks(rotation=45)
    
    # Add value labels
    for i, v in enumerate(org_counts.values):
        ax3.text(i, v + 0.5, str(v), ha='center', fontweight='bold')
    
    plt.tight_layout()
    plt.savefig(viz_dir / 'vulnerabilities_by_organization.png', dpi=300, bbox_inches='tight')
    plt.close()
    
    # 4. Top 10 Most Common Vulnerability Types
    plt.figure(figsize=(14, 8))
    check_id_counts = df['check_id'].value_counts().head(10)
    
    # Truncate long check IDs for display
    truncated_labels = [label[:50] + '...' if len(label) > 50 else label 
                       for label in check_id_counts.index]
    
    ax4 = check_id_counts.plot(kind='barh', color='#e74c3c')
    plt.title('Top 10 Most Common Vulnerability Types', fontsize=16, fontweight='bold')
    plt.xlabel('Number of Occurrences', fontsize=12)
    plt.yticks(range(len(truncated_labels)), truncated_labels)
    
    # Add value labels
    for i, v in enumerate(check_id_counts.values):
        ax4.text(v + 0.1, i, str(v), va='center', fontweight='bold')
    
    plt.tight_layout()
    plt.savefig(viz_dir / 'top_10_vulnerability_types.png', dpi=300, bbox_inches='tight')
    plt.close()
    
    # 5. Repository Risk Score (Heatmap concept)
    # Calculate repositories with most vulnerabilities
    repo_vuln_counts = df['repository'].value_counts().head(15)
    
    plt.figure(figsize=(12, 8))
    colors_risk = ['#27ae60', '#f1c40f', '#e67e22', '#e74c3c', '#c0392b']
    ax5 = repo_vuln_counts.plot(kind='barh', color=colors_risk[0])
    plt.title('Most Vulnerable Repositories (Top 15)', fontsize=16, fontweight='bold')
    plt.xlabel('Number of Vulnerabilities', fontsize=12)
    
    # Add value labels
    for i, v in enumerate(repo_vuln_counts.values):
        ax5.text(v + 0.1, i, str(v), va='center', fontweight='bold')
    
    plt.tight_layout()
    plt.savefig(viz_dir / 'most_vulnerable_repositories.png', dpi=300, bbox_inches='tight')
    plt.close()
    
    logger.info(f"Visualizations saved to: {viz_dir}")
    
    # Create a summary statistics file
    create_summary_statistics(df, viz_dir)
    
    return True

def create_summary_statistics(df, output_dir):
    """Create summary statistics file."""
    summary_file = output_dir / "analysis_summary.txt"
    
    with open(summary_file, 'w', encoding='utf-8') as f:
        f.write("=" * 60 + "\n")
        f.write("SECURITY ANALYSIS SUMMARY\n")
        f.write("=" * 60 + "\n\n")
        
        f.write(f"Total Vulnerabilities Found: {len(df)}\n")
        f.write(f"Unique Repositories with Vulnerabilities: {df['repository'].nunique()}\n")
        f.write(f"Unique Vulnerability Types: {df['check_id'].nunique()}\n")
        f.write(f"Organizations Affected: {df['organization'].nunique()}\n")
        f.write(f"Programming Languages Affected: {df['language'].nunique()}\n\n")
        
        f.write("Vulnerabilities by Severity:\n")
        for severity, count in df['severity'].value_counts().items():
            percentage = (count / len(df)) * 100
            f.write(f"  {severity}: {count} ({percentage:.1f}%)\n")
        
        f.write("\nTop 5 Organizations by Vulnerability Count:\n")
        for org, count in df['organization'].value_counts().head(5).items():
            percentage = (count / len(df)) * 100
            f.write(f"  {org}: {count} ({percentage:.1f}%)\n")
        
        f.write("\nTop 5 Vulnerability Types:\n")
        for check_id, count in df['check_id'].value_counts().head(5).items():
            truncated_id = check_id[:60] + "..." if len(check_id) > 60 else check_id
            percentage = (count / len(df)) * 100
            f.write(f"  {truncated_id}: {count} ({percentage:.1f}%)\n")
        
        f.write("\nMost Vulnerable Repositories:\n")
        for repo, count in df['repository'].value_counts().head(10).items():
            f.write(f"  {repo}: {count} vulnerabilities\n")
    
    logger.info(f"Summary statistics saved to: {summary_file}")

def main():
    """Main execution function."""
    logger.info("Starting visualization generation")
    
    try:
        # Load results
        df = load_latest_results()
        
        if df is None or df.empty:
            logger.error("No data to visualize")
            return False
        
        logger.info(f"Loaded {len(df)} vulnerability records")
        
        # Create visualizations
        success = create_visualizations(df)
        
        if success:
            logger.info("Visualization generation completed successfully")
            
            # Print quick summary
            print("\n" + "="*60)
            print("QUICK SUMMARY")
            print("="*60)
            print(f"Total vulnerabilities: {len(df)}")
            print(f"Repositories affected: {df['repository'].nunique()}")
            print(f"Most common severity: {df['severity'].mode()[0]}")
            print(f"Organization with most issues: {df['organization'].mode()[0]}")
            print("="*60)
            
        return success
        
    except Exception as e:
        logger.error(f"Visualization failed: {e}")
        import traceback
        logger.error(traceback.format_exc())
        return False

if __name__ == "__main__":
    success = main()
    exit(0 if success else 1)
