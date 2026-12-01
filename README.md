# Cookiescope

**IT-360 SIEM & Digital Forensics, Instructor: Sean Sanders**

**Authors:** Jake Cirks, Ryan Kotrba, Xander Beachy

Cookiescope is a Python-based digital forensics toolkit that analyzes browser cookies,  then combines the results into a structured report. It can also send findings to an Ollama-hosted LLM for an AI-generated forensic write-up.

## Features

- **Cookie analysis:** parses exported browser cookie JSON (Chrome, Edge, Firefox formats are normalized) and flags:
  - Known tracking, malicious, and fingerprinting domains
  - Suspicious TLDs (`.ru`, `.cn`, `.biz`, `.info`, `.top`, `.xyz`)
  - Session/auth cookies missing `Secure`, `HttpOnly`, or `SameSite` protections
  - Unusually long-lived authentication tokens
  - Third-party cookies and suspicious keywords in domains
  - Cross browser correlation 
- **Report builder:** aggregates findings and flags from all modules into a single report.
- **AI analysis:** sends a forensic prompt to an Ollama server (default model `llama3.3:latest`) to produce a timeline, session analysis, suspicious-domain reasoning, cross-browser correlation, and a final report.
- **GUI:** a standalone interactive page for loading cookie exports, viewing the report, and generating the AI prompt (see [GUI](#gui)).

## Project Structure

| File | Purpose |
|---|---|
| `gui.py` | Entry point. Runs all modules, prints the report, and queries the LLM. |
| `forensic_tool.py` | `Forensic_tool` class with cookie, log, and memory analysis. |
| `cookie_extractor.py` | `Extractor` class built to extract cookie data from Chromeium based Browsers. |
| `report_builder.py` | `ReportBuilder` class that builds the summary and collects flags. |
| `ollama_client.py` | `OllamaClient` class: API wrapper to hanlde LLM queries.  |


## Requirements

The GUI is dependent on the customtkinter python package.

- Python 3.9+
- Python packages:

```bash
pip install requests python-evtx
```
- Access to an Ollama-compatible API endpoint and an API key

## Setup

1. Clone the repository and install dependencies.
2. Place your evidence files in the project directory:
   - `cookies.json`: exported browser cookies
   - `logs.evtx`: Windows event log
   - `MemoryDump_Lab1.raw`: memory image
3. Set your API key as an environment variable:

```bash
# Linux / macOS
export API_KEY="your-api-key"

# Windows (PowerShell)
$env:API_KEY="your-api-key"
```

4. (Optional) Edit the server URL and model in `main.py`:

```python
client = Ollamaclient(
    url='http://sushi.it.ilstu.edu:8080',
    api_key=os.environ.get('API_KEY'),
    model="llama3.3:latest"
)
```

## Usage

```bash
python demo.py
```

The program will:

1. Analyze cookies.
2. Print a forensic report with a summary, flags, and detailed findings per section.
3. Send a forensic analysis prompt to the LLM and print its response.


## GUI

`gui.py` is a python file which creates a window pane with custom objects. customtkinter package is required. 

## Sources

- https://thepythoncode.com/article/extract-chrome-cookies-python

## Disclaimer

Built for educational use in IT-360. The tool's detections are heuristic and should not replace professional forensic tooling or analyst judgment.
