# AI-Powered Nuclei Scanner

Production-oriented Python backend for authorized vulnerability assessments using ProjectDiscovery Nuclei, with a modular AI enrichment layer.

## ⚠ Authorized Use Only
Use this tool only on systems you own or are explicitly authorized to test. Unauthorized scanning is illegal.

## Features
- Async Nuclei orchestration with sanitized input and safe subprocess usage.
- Scan modes: `quick`, `full`, `stealth`, and `custom` templates.
- Dynamic template selection based on:
  - mode defaults
  - historical findings (SQLite memory)
  - detected technologies (HTTP fingerprinting)
  - AI prioritization
- AI layer for:
  - CVSS-like scoring
  - confidence and false-positive reduction hints
  - safe exploitation insight
  - remediation suggestions
  - clustering and deduplication
  - business-risk prioritization
- Output reports:
  - JSON
  - Markdown
  - HTML dashboard summary

## Project Structure
```
/core       # config, models, exceptions
/ai         # provider abstraction and AI engine
/scanner    # nuclei runner, fingerprinting, template strategy
/reporting  # normalization + renderers
/utils      # security, logging, storage
/plugins    # scanner plugin interface for future extensibility
```

## Setup
1. Install Python 3.11+.
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Install Nuclei and ensure templates are available.
4. Update `config.yaml`.
5. For OpenAI provider, set:
   ```bash
   export OPENAI_API_KEY="..."
   ```

## Example Usage
```bash
python main.py --target https://example.com --mode full --ai on
python main.py --target https://a.com --target https://b.com --mode stealth --ai off
python main.py --target https://example.com --mode custom --templates http/exposures cves --ai on
```

## Security Design Notes
- No shell string execution is used for Nuclei invocation (`create_subprocess_exec` with argument list).
- URL validation blocks obvious injection tokens and unsupported schemes.
- API keys are environment-variable based.
- Structured exceptions simplify safe error handling.

## Optional Extensions
- Implement additional plugins under `/plugins` for `ffuf`, `sqlmap`, etc.
- Replace HTTP fingerprinting with Wappalyzer integration.
- Add queue/worker scaling (Celery/RQ/Kafka) for distributed scans.
