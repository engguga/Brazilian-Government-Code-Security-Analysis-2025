#!/usr/bin/env python3
"""
Test Semgrep on a single repository.
"""

import subprocess
import json
import sys
from pathlib import Path

def test_semgrep(repo_path):
    """Test Semgrep on a repository."""
    
    print(f"Testing Semgrep on: {repo_path}")
    
    # Test different commands
    commands = [
        ["semgrep", "scan", "--config", "auto", "--json", str(repo_path)],
        ["semgrep", "scan", "--config", "auto", "--metrics", "on", "--json", str(repo_path)],
        ["semgrep", "scan", "--config", "p/python", "--json", str(repo_path)],
    ]
    
    for i, cmd in enumerate(commands, 1):
        print(f"\nTest {i}: {' '.join(cmd)}")
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            print(f"  Return code: {result.returncode}")
            print(f"  Stdout length: {len(result.stdout)}")
            print(f"  Stderr: {result.stderr[:200] if result.stderr else 'None'}")
            
            if result.returncode in [0, 1, 2] and result.stdout.strip():
                try:
                    data = json.loads(result.stdout)
                    findings = len(data.get("results", []))
                    print(f"  Findings: {findings}")
                    if findings > 0:
                        print(f"  First finding: {data['results'][0].get('check_id', 'N/A')}")
                except json.JSONDecodeError:
                    print(f"  Could not parse JSON")
            
        except subprocess.TimeoutExpired:
            print(f"  Timeout!")
        except Exception as e:
            print(f"  Error: {e}")

if __name__ == "__main__":
    # Test on the smallest Python repo
    repo_path = Path("data/repositories/clones/prefeiturasp_SME-GIPE-MS-Anexo-da-Intercorrencia")
    if repo_path.exists():
        test_semgrep(repo_path)
    else:
        print(f"Repository not found: {repo_path}")
