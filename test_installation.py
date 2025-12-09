#!/usr/bin/env python3
"""
Test script to verify project installation.
"""

import sys
from pathlib import Path

# Add project root to path
project_root = Path(__file__).parent
sys.path.insert(0, str(project_root))

try:
    from config.settings import PROJECT_ROOT, ensure_directories
    from utils.helpers import setup_logger
    
    print("✓ Configuration module loaded")
    
    ensure_directories()
    print("✓ Directories created")
    
    logger = setup_logger("test")
    logger.info("Test logging successful")
    print("✓ Logging configured")
    
    print("\n" + "="*50)
    print("PROJECT SETUP VERIFICATION SUCCESSFUL")
    print("="*50)
    print(f"Project root: {PROJECT_ROOT}")
    print("All modules loaded successfully")
    
except ImportError as e:
    print(f"✗ Import error: {e}")
    print(f"Python path: {sys.path}")
    sys.exit(1)
except Exception as e:
    print(f"✗ Error: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)
