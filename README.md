# ITC 4247 — API & Security Fuzzer

## Requirements
* **Docker Desktop** (open and running)
* **Python 3.9+**

## 1. Start the API and Database
Open a terminal inside the project folder ("ITC4247-Final-Project") and run:
```
docker compose up -d --build
```
Check that the containers are running:
```
docker ps
```
* **API Docs (Swagger):** `http://127.0.0.1:8080/docs`
* **Database Admin (phpMyAdmin):** `http://127.0.0.1:8081`

## 2. Install Python Requirements
Run these commands to install what the fuzzer needs:
```
python -m pip install -r fuzzer/requirements.txt
python -m pip install "greenlet<3.2"
python -m pip install -r api/requirements.txt
```
(Windows tip: If python is not recognized, replace python with py in the commands above and below.)

## 3. Install Python Requirements
UI Links
```
Main UI: http://127.0.0.1:8080

Swagger UI (Interactive API Testing): http://127.0.0.1:8080/docs

ReDoc (Alternative API Reference): http://127.0.0.1:8080/redoc

Raw OpenAPI JSON Schema: http://127.0.0.1:8080/openapi.json

phpMyAdmin (Live MariaDB Database): http://127.0.0.1:8081
```
## 4. Run the Fuzzer
Run the security tests against the local API:
```
python fuzzer/tool.py -w 127.0.0.1 -p 8080
```
* `-w`: Target IP address (default: `127.0.0.1`)
* `-p`: Target port (default: `8080`)

## 5. Stop Everything
To shut down the containers when you are done:
```
docker compose down
```
*(Note: To turn off the extra `/api/vuln/*`, comment out `app.include_router(vuln_router)` in `api/main.py` and run `docker compose up -d --build api`.)*
