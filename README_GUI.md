# VulnHawk GUI - User Guide

## Overview
VulnHawk GUI provides a user-friendly graphical interface for the automated penetration testing system.

## Features
- **Easy Target Input**: Simply enter an IP address or domain name
- **Real-time Progress**: Watch scan progress with a progress bar and status updates
- **Live Log Output**: See detailed scan logs in real-time
- **Results Display**: View open ports and vulnerabilities in organized tables
- **Vulnerability Details**: Double-click any vulnerability to see full details
- **Report Generation**: Generate professional penetration test reports with one click
- **Quick Access**: Open the report folder directly from the GUI

## How to Run

### Windows
```bash
python gui.py
```

### Linux/Mac
```bash
python3 gui.py
```

## Usage Instructions

### 1. Enter Target
- Type the target IP address or domain name in the "Target" field
- Example: `scanme.nmap.org` or `192.168.1.1`

### 2. Start Scan
- Click the "Start Scan" button
- The scan will proceed through two phases:
  - **Reconnaissance**: Discovers open ports and services
  - **Vulnerability Scan**: Tests for common vulnerabilities

### 3. View Results
- **Open Ports Tab**: Shows all discovered open ports with protocol and service information
- **Vulnerabilities Tab**: Lists all found vulnerabilities sorted by severity
  - Double-click any vulnerability to view full details

### 4. Generate Report
- After the scan completes, click "Generate Report"
- The report will be saved in the current directory
- Click "Open Report Folder" to view all generated reports

### 5. Clear Results
- Click "Clear Results" to reset all displayed information and start fresh

## Requirements
- Python 3.6+
- tkinter (usually included with Python)
- All requirements from `auto_pentest.py`:
  - nmap (installed and in PATH)
  - requests library

## Notes
- Scans may take several minutes depending on the target
- The GUI runs scans in a separate thread, so the interface remains responsive
- Original command-line functionality remains available via `auto_pentest.py`

