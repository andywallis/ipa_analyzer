# ipa_analyzer

# Usage:
bashpython3 ipa_analyzer.py your_app.ipa
Requirements:

Python 3.6+
macOS with Xcode command line tools (for otool and strings commands)
The script works best on macOS but can run on other platforms with limited functionality

# Output:
The script provides:

Real-time findings with color-coded severity levels
Summary report with finding counts
Detailed JSON report saved to disk

# Security Levels:

HIGH: Critical security issues (hardcoded secrets, unencrypted binaries)
MEDIUM: Important security concerns (ATS disabled, HTTP connections)
LOW: Minor security improvements (file permissions)
INFO: Informational findings (detected libraries, configurations)
