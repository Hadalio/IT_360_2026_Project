# CookieScope

**IT-360 SIEM & Digital Forensics**
**Instructor: Sean Sanders**

**Authors:** Jake Cirks, Ryan Kotrba, Xander Beachy

## Overview
Cookiescope is a Python-based digital forensics tool designed to acquire, analyze, and correlate browser cookie artifscts from Chromium-based web browsers. The tool automates the collection of cookie evidence, identifies potential suspicious activity, evaluates cookie security configurations, and generates investigative findings through an interactive graphical interface. 

CookieScope also supports AI-assisted forensic reporting through an Ollama compatible LLM, provifing investigtors with structured summaries and investigative leads based on collected evidence. 


## Features

**Automated Cookie Acquisition**
  - Extracts cookies from Google Chrome
  - Extracts cookies from Microsoft Edge
  - Decrypts Chromium cookie databases using Windows DPAPI

**Cookie Security Analysis**
  - Identifies insecure authentication and session cookies
  - Detects missing Secure, HttpOnly, and SameSite protections
  - Flags suspicious authentication tokens
  - Identifies long lived session artifacts

**Threat Detection**
  - Detects known tracking domains
  - Identifies known fingerprinting services
  - Flags suspicious top level domains
  - Identifies suspicious domain keywords

**Browser Correlation**
  - Correlates domain observed across multiple browsers
  - Identifies shared authentication activity
  - Provides browser specific statistics

**Timeline Generation**
  - Builds a chronological timeline from cookie creation timestamps
  - Assists in reconstruction of browsing activity

**AI Assisted Reporting**
  - Generates forensic reports using Ollama hosted LLMs
  - Produces executive summaries, findings, timeline, and investigative leads

## Repository Structure

```
CookieScope/
│
├── src
│   ├── gui.py
│   ├── forensic_tool.py
│   ├── cookie_extractor.py
│   └── ollama_client.py
│
├── docs
│   ├── CookieScope_presentation.pdf
│   └── final_report.pdf
│
├── requirements.txt
├── README.md
└── LICENSE
```



## Install Requirements

**Clone Repository**

git clone <repository-url>

cd IT_360_2026_Project

**Install Dependencies**

pip install -r requirments.txt

**Required Packages**
- customtkinter
- requests
- pywin32
- pycryptodome

## Running CookieScope

Launch the graphical interface:

python src/gui.py

## GUI Workflow

Note: Ensure browsers are closed prior to launcing CookieScope
1. Launch CookieScope.
2. Click **Acquire and Analyze Cookies**.
3. Review findings in the Dashboard, Timeline, Sessions, and Browser Correlation tabs.
4. Click **Generate Forensic Report** to create an Ai-assisted forensic summary.
5. Click **Export Report** to save the generated report.

## Analysis Modules

**Dashboard**

Provides a high level overview of:
- Total cookies analyzed
- Browser statistics
- Session activity
- Correlation counts
- Overall risk assessment

**Cookie Timeline**

Displays chronological cookie creation events. 

**Sessions**

Identifies:
- Active sessions
- Insecure sessions
- Long lived authentication tokens

**Browser Correlations**

Highlights domains appearing across multiple browsers.

**Forensic Report**

Generates an Ai assisted forensic assessment based on analysis findings. 

## Sources

- https://thepythoncode.com/article/extract-chrome-cookies-python

## Disclaimer

CookieScope was built for educational purposes as part of IT-360 SIEM & Digital Forensics. The tool's findings are heuristic and should not replace professional forensic tooling or analyst judgment.
