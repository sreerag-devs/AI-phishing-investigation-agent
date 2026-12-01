"""
Quick Installation and Testing Script
Run this to verify the project setup
"""

print("="*60)
print("AI PHISHING INVESTIGATION AGENT - SETUP VERIFICATION")
print("="*60)
print()

# Step 1: Check Python version
import sys
print("✓ Step 1: Checking Python version...")
print(f"  Python {sys.version}")
if sys.version_info < (3, 11):
    print("  ⚠️  Warning: Python 3.11+ recommended")
else:
    print("  ✓ Python version OK")
print()

# Step 2: Check imports
print("✓ Step 2: Checking core imports...")
try:
    import re
    print("  ✓ re (standard library)")

    import pandas as pd
    print("  ✓ pandas")

    import numpy as np
    print("  ✓ numpy")

    from dataclasses import dataclass
    print("  ✓ dataclasses")

    print("\n  ✓ All core dependencies available")
except ImportError as e:
    print(f"\n  ✗ Missing dependency: {e}")
    print("\n  Run: pip install -r requirements.txt")
print()

# Step 3: Check module imports
print("✓ Step 3: Checking project modules...")
sys.path.insert(0, '.')

modules_ok = True

try:
    from src import utils
    print("  ✓ src.utils")
except Exception as e:
    print(f"  ✗ src.utils: {e}")
    modules_ok = False

try:
    from src import email_analyzer
    print("  ✓ src.email_analyzer")
except Exception as e:
    print(f"  ✗ src.email_analyzer: {e}")
    modules_ok = False

try:
    from src import risk_engine
    print("  ✓ src.risk_engine")
except Exception as e:
    print(f"  ✗ src.risk_engine: {e}")
    modules_ok = False

if modules_ok:
    print("\n  ✓ Core modules load successfully")
else:
    print("\n  ⚠️  Some modules failed (may need dependencies)")
print()

# Step 4: Test basic functionality
print("✓ Step 4: Testing basic functionality...")
try:
    from src.email_analyzer import EmailAnalyzer

    analyzer = EmailAnalyzer()
    test_email = "URGENT: Verify your password now!"
    result = analyzer.analyze(test_email)

    print(f"  ✓ Email analysis works")
    print(f"    Risk indicators found: {len(result.indicators)}")
    print(f"    Urgency score: {result.urgency_score:.2f}")

except Exception as e:
    print(f"  ✗ Basic test failed: {e}")
print()

# Step 5: Check data files
print("✓ Step 5: Checking data files...")
import os

files_to_check = [
    ('data/sample_emails.csv', 'Sample emails'),
    ('app.py', 'Main application'),
    ('requirements.txt', 'Dependencies'),
    ('README.md', 'Documentation'),
]

all_files_ok = True
for filepath, description in files_to_check:
    if os.path.exists(filepath):
        print(f"  ✓ {description}: {filepath}")
    else:
        print(f"  ✗ Missing: {filepath}")
        all_files_ok = False

if all_files_ok:
    print("\n  ✓ All required files present")
print()

# Summary
print("="*60)
print("SETUP VERIFICATION SUMMARY")
print("="*60)

if modules_ok and all_files_ok:
    print("\n✓ PROJECT SETUP COMPLETE!")
    print("\nNext steps:")
    print("  1. Install all dependencies: pip install -r requirements.txt")
    print("  2. Run the application: streamlit run app.py")
    print("  3. Run tests: pytest tests/ -v")
    print("  4. Run evaluation: python scripts/evaluate.py")
else:
    print("\n⚠️  Some issues detected. Please:")
    print("  1. Ensure Python 3.11+ is installed")
    print("  2. Install dependencies: pip install -r requirements.txt")
    print("  3. Run this script again to verify")

print("\n" + "="*60)
print("For help, see README.md or docs/DEMO_GUIDE.md")
print("="*60)
