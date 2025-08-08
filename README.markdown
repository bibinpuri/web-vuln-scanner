# Author: Bibin Puri

# Web Vulnerability Scanner Project

Welcome to the **Web Vulnerability Scanner Project**! This is an advanced Python-based tool designed to identify and analyze web security vulnerabilities, including Cross-Site Scripting (XSS), SQL Injection (SQLi), Directory Traversal, Open Redirects, Insecure File Uploads, missing security headers, and server misconfigurations. It integrates with OWASP ZAP for deeper analysis and advanced vulnerability detection. This tool is perfect for cybersecurity enthusiasts, developers, and security professionals looking to test and secure their web applications. This README provides a comprehensive guide to installation, usage, and best practices to maximize your experience.

## Table of Contents

- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
  - [Step 1: Clone the Repository](#step-1-clone-the-repository)
  - [Step 2: Install Python and Dependencies](#step-2-install-python-and-dependencies)
  - [Step 3: Install Java (If You Don’t Have It)](#step-3-install-java-if-you-dont-have-it)
  - [Step 4: Install OWASP ZAP](#step-4-install-owasp-zap)
  - [Step 5: Get Your ZAP API Key](#step-5-get-your-zap-api-key)
  - [Step 6: Run ZAP Before Scanning](#step-6-run-zap-before-scanning)
- [Project Structure](#project-structure)
- [Usage](#usage)
  - [Arguments](#arguments)
  - [Example](#example)
  - [Interactive Mode](#interactive-mode)
- [Output](#output)
- [Custom Payloads](#custom-payloads)
- [Disclaimer](#disclaimer)
- [Security Considerations](#security-considerations)
- [Troubleshooting](#troubleshooting)
- [Contributing](#contributing)
- [License](#license)

## Features

- **Vulnerability Scanning**:
  - **Cross-Site Scripting (XSS) Testing**: Conducts thorough XSS testing with customizable payloads to detect reflected and stored vulnerabilities.
  - **SQL Injection Testing**: Identifies both error-based and blind SQLi vulnerabilities with dynamic response time thresholds for improved detection.
  - **Directory Traversal Testing**: Detects vulnerabilities allowing access to sensitive files.
  - **Open Redirect Testing**: Identifies unvalidated redirects that could lead to phishing attacks.
  - **Insecure File Upload Testing**: Detects forms allowing unrestricted file uploads.
  - **Security Header Analysis and Server Misconfiguration Detection**: Evaluates critical security headers and detects outdated software or insecure configurations.
- **OWASP ZAP Integration**: Performs automated spidering and active scanning for comprehensive vulnerability detection (e.g., CSRF, additional vulnerabilities).
- **Detailed Logging**: Generates `vuln_scanner.log` for debugging and audit purposes.
- **Produces Detailed, Styled HTML Reports**: Creates richly formatted HTML reports in `vuln_reports/` with vulnerability details and remediation steps, saved with unique filenames (e.g., `vuln_reports/example_com_vuln_report_20250808_135400.html`).
- **Payload Management**: Automatically loads payloads from JSON files in `custom_payloads/`, reporting the total number loaded and filenames used before the ZAP scan.
- **Multi-Threaded Crawling**: Supports adjustable crawl depth with customizable rate limiting to avoid server overload.
- **User-Friendly Output**: Displays real-time progress, used payloads, and triggered vulnerabilities.

## Requirements

Before starting, ensure you have:

- **Python 3.8 or higher** (verify with `python --version` or `python3 --version`).
- **Java Runtime Environment (JRE) 17 or higher** (required for OWASP ZAP).
- **OWASP ZAP** (latest version, e.g., 2.16.0 as of August 2025).
- Python packages: `requests`, `beautifulsoup4`, `colorama`, `zaproxy`, `argparse`, `html`.

## Installation

### Step 1: Clone the Repository

```bash
git clone https://github.com/bibinpuri/web-vuln-scanner.git
cd web-vuln-scanner
```


## If not already installed, do the following:

### Step 2: Install Python and Dependencies

1. **Install Python**:

   - Download from [python.org](https://www.python.org/downloads/).
   - Run the installer, ensuring "Add Python to PATH" is checked.
   - Verify installation:

     ```bash
     python --version
     ```

     Expected output: e.g., `Python 3.11.0`.

2. **Install Python Packages**:

   - Run in your terminal:

     ```bash
     pip install requests beautifulsoup4 colorama zaproxy
     ```
   - If `pip` is unavailable, update it:

     ```bash
     python -m ensurepip --upgrade
     python -m pip install --upgrade pip
     ```

### Step 3: Install Java (If You Don’t Have It)

OWASP ZAP requires a 64-bit JRE (version 17 or higher). If not installed, follow these steps:

1. **Check Java Installation**:

   - Run:

     ```bash
     java -version
     ```
   - Look for `openjdk 17.0.11` (64-bit). If missing, proceed.

2. **Download Java**:

   - Visit [Adoptium.net](https://adoptium.net/) and download **Eclipse Temurin** (Java 17 or 21, 64-bit) for your OS (Windows `.msi`, macOS `.tar.gz`, Linux package).

3. **Install Java**:

   - **Windows**: Run the `.msi` installer (default path: e.g., `C:\Program Files\Eclipse Adoptium\jdk-17.0.11+9`).
   - **macOS**: Extract `.tar.gz` to `/Library/Java/JavaVirtualMachines/` or install via Homebrew:

     ```bash
     brew install openjdk@17
     ```
   - **Linux (e.g., Ubuntu)**:

     ```bash
     sudo apt update
     sudo apt install openjdk-17-jre
     ```

4. **Verify Java**:

   - Run `java -version`. Expect a 64-bit version like `openjdk 17.0.11`.
   - If it fails, set `JAVA_HOME`:
     - **Windows**: Add `JAVA_HOME` (e.g., `C:\Program Files\Eclipse Adoptium\jdk-17.0.11+9`) and `%JAVA_HOME%\bin` to `Path` via Environment Variables.
     - **macOS/Linux**: Edit `~/.bashrc` or `~/.zshrc`:

       ```bash
       export JAVA_HOME=/path/to/jdk
       export PATH=$JAVA_HOME/bin:$PATH
       ```

       Then run `source ~/.bashrc`.

5. **Troubleshooting Java**:

   - If ZAP installer shows "Could not find JRE," use the "Locate" button to point to your Java `bin` folder (e.g., `C:\Program Files\Eclipse Adoptium\jdk-17.0.11+9\bin`).
   - Confirm 64-bit installation.

### Step 4: Install OWASP ZAP

1. **Download ZAP**:

   - Visit [zaproxy.org/download/](https://www.zaproxy.org/download/) and download the latest version (e.g., 2.16.0) for your OS (Windows `.exe`, macOS `.dmg`, Linux `.sh`).

2. **Install ZAP**:

   - **Windows**: Run the `.exe` and follow the wizard. Revisit Java if it fails.
   - **macOS**: Open the `.dmg`, drag ZAP to Applications, and launch.
   - **Linux**: Make executable (`chmod +x ZAP_2.16.0.sh`) and run `./ZAP_2.16.0.sh`.

3. **Verify Installation**:

   - Launch ZAP and check for the "Quick Start" tab. Reinstall Java if issues persist.

### Step 5: Get Your ZAP API Key

1. **Enable the API**:

   - Open ZAP, go to **Tools** > **Options** (or **Edit** > **Options**).
   - Select **API**, check **Enable API**, and optionally **Require API key**.
   - Generate a key (e.g., `your_unique_key_here`) or set your own, then save it.

2. **Test the API (Optional)**:

   - Visit `http://localhost:8080/` in a browser to confirm API accessibility.

### Step 6: Run ZAP Before Scanning

- **Important**: Start ZAP before running the script.
  - Launch manually (e.g., `.exe` or `.sh`).
  - For background mode (optional):
    - **Windows**: `zap.bat -daemon -port 8080 -config api.key=your_api_key`
    - **Linux/macOS**: `./zap.sh -daemon -port 8080 -config api.key=your_api_key`
  - Ensure port 8080 is open and not blocked.

## Project Structure

```
web-vuln-scanner/
│
├── web_vuln_scanner.py         # Main Python script
├── README.md                   # Project documentation
├── custom_payloads/            # Directory for custom payload JSON files
│   ├── default_payloads.json   # Example: Default payloads
│   ├── xss_payloads.json       # Example: XSS payloads
│   └── sqli_payloads.json      # Example: SQLi payloads
├── vuln_reports/               # Directory for generated HTML reports
│   ├── example_com_vuln_report_YYYYMMDD_HHMMSS.html  # Example report
└── vuln_scanner.log            # Log file for debugging and audits
```

- `custom_payloads/`: Contains JSON files with XSS, SQLi, and other payloads.(e.g., `default_payloads.json`, `xss_payloads.json`, `sqli_payloads.json`).
- `vuln_reports/`: Stores generated HTML reports (created automaticall).
- `vuln_scanner.log`: Logs all scan activities for debugging and audits (created/added automatically).

## Usage

Run the scanner with:

```bash
python web_vuln_scanner.py --url <target_url> --zap-api-key <your_zap_api_key> [options]
```

### Arguments

- `--url`: Target URL (e.g., `http://localhost/dvwa`). If not provided, the script prompts for input.
- `--zap-api-key`: OWASP ZAP API key (required).
- `--max-depth`: Maximum crawl depth (default: 5).
- `--rate-limit`: Seconds between requests (default: 1.0).
- `--zap-host`: ZAP host (default: `localhost`).
- `--zap-port`: ZAP port (default: 8080).
- `--sqli-threshold`: Time threshold for SQLi detection (default: 4.0 seconds).

### Example

```bash
python web_vuln_scanner.py --url http://localhost/dvwa --zap-api-key your_api_key --max-depth 3 --rate-limit 0.5 --sqli-threshold 5.0
```

### Interactive Mode

If `--url` is not provided, the script prompts for a valid URL:

```
[*] Enter the target URL (e.g., http://localhost/dvwa): 
```

Enter a URL (e.g., `http://localhost/dvwa`) and press Enter to proceed.

## Output

- **Console Output**: Real-time progress with colored indicators for crawling, testing, and vulnerabilities.
- **Log File**: Detailed logs in `vuln_scanner.log`.
- **HTML Report**: Generated in `vuln_reports/`  with a unique filename (e.g., `localhost_vuln_report_YYYYMMDD_TTMMSS.html`).
- **Payload Summary**: Lists used XSS and SQLi payloads, indicating which triggered vulnerabilities.
- **Custom Payload Files**: Displays loaded payload files (e.g., "Successfully used custom payload files: default_payloads.json, xss_payloads.json").

## Custom Payloads

The scanner includes all payloads inside the `custom_payloads/` directory, regardless of the file name.

Create JSON files in `custom_payloads/` to add more payloads. Example `more_payloads.json`:

```json
{
  "xss": [
    "<script>alert('Custom XSS')</script>",
    "javascript:alert('XSS')"
  ],
  "sqli": [
    "' OR '1'='1' --",
    "' UNION SELECT NULL, NULL --"
  ]
}
```

The scanner loads all JSON files in `custom_payloads/`, reports the total number of payloads, and lists filenames used.

## Disclaimer

This tool is intended for educational purposes and legal security testing only. Unauthorized scanning of websites you do not own or have explicit permission to test is illegal and unethical. The auther (Bibin Puri) and any associated contributors are not liable for misuse or damages resulting from improper use.

## Security Considerations

- **Ethical Usage**: Obtain explicit permission before scanning. OR Test on local environments (e.g., DVWA at `http://localhost/dvwa`) to avoid legal issues.
- **Rate Limiting**: Adjust `--rate-limit` to avoid server overload.
- **Payload Safety**: Test custom payloads in controlled environments to avoid unintended consequences.
- **Data Privacy**: Ensure scan results (logs, reports) are stored securely and deleted when no longer needed.

## Troubleshooting

| Issue                          | Solution                                                                 |
|--------------------------------|--------------------------------------------------------------------------|
| **ZAP Fails to Install**       | Verify Java 17 (64-bit) with `java -version`. Reinstall Java if needed.   |
| **ModuleNotFoundError**        | Install missing packages: `pip install <package_name>`.                   |
| **Connection Refused**         | Ensure ZAP is running and port 8080 is open.                             |
| **No Vulnerabilities Found**   | Set DVWA to "Low" security, increase `--max-depth`, check `vuln_scanner.log`. |
| **Slow Scans**                 | Reduce `--rate-limit` (e.g., 0.5) for local testing.                     |

## Contributing

Fork this repository, submit issues, or pull requests to enhance the tool! Follow the existing code style, add tests, and document changes. Your contributions are welcome to make this project even better.

## License

This project is licensed under the MIT License.

### Final Tips

- Experiment with local setups like DVWA to hone your skills.
- Leverage `vuln_reports/` and `vuln_scanner.log` for in-depth analysis.
- Stay curious and explore the world of web security!

Happy scanning!  
*Bibin Puri* 