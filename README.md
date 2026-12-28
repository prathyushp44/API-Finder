# api-clicker

Crawls a web application, clicks buttons, fills dummy data and reports the API calls seen.
**Use only on systems you have written permission to test. Run on staging first.**

## Install (Kali Linux, desktop session)
    sudo apt update && sudo apt install -y python3-venv chromium git
    git clone <your-repository-url> api-clicker
    cd api-clicker
    python3 -m venv .venv
    source .venv/bin/activate
    pip install -r requirements.txt

## Run
    python3 api_clicker.py -u https://staging.company.com -d company.com --max-pages 5

Log in in the browser, then press Enter in the terminal.
Reports are saved as `api_report_<date>.html` and `.csv`.

## Safety and limits
- After login, POST, PUT, PATCH and DELETE are blocked and get a fake failure reply.
- GET requests and WebSockets are NOT blocked, so data or payments can still be affected.
- Only the first call of a blocked flow is seen. Server-to-server calls are not visible.
- Reports can contain sensitive URLs. Do not commit or share them.
