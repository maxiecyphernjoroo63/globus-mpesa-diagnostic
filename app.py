import os
import json
import sqlite3
import logging
import time
import uuid
import hmac
from functools import wraps
from datetime import datetime, timezone

import requests
from requests.auth import HTTPBasicAuth
from werkzeug.exceptions import HTTPException
from flask import Flask, request, jsonify, g
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)

SHORTCODE = os.getenv("DARAJA_SHORTCODE", "174379").strip()
DARAJA_ENV = os.getenv("DARAJA_ENV", "sandbox").strip().lower()
DARAJA_CONSUMER_KEY = os.getenv("DARAJA_CONSUMER_KEY", "").strip()
DARAJA_CONSUMER_SECRET = os.getenv("DARAJA_CONSUMER_SECRET", "").strip()
DARAJA_ADMIN_TOKEN = os.getenv("DARAJA_ADMIN_TOKEN", "").strip()
PUBLIC_BASE_URL = os.getenv(
    "PUBLIC_BASE_URL",
    "https://globus-payment-diagnostic.onrender.com"
).strip().rstrip("/")

DATABASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mpesa_test.db")

DARAJA_HOSTS = {
    "sandbox": "https://sandbox.safaricom.co.ke",
    "production": "https://api.safaricom.co.ke",
}

FORBIDDEN_CALLBACK_KEYWORDS = ("mpesa", "safaricom", "exec", "cmd", "sql", "query")


class DarajaConfigurationError(Exception):
    """Raised when Daraja configuration is missing or invalid."""


class DarajaRequestError(Exception):
    """Raised when a request to Daraja fails."""


def daraja_base_url():
    base_url = DARAJA_HOSTS.get(DARAJA_ENV)
    if not base_url:
        raise DarajaConfigurationError(
            "DARAJA_ENV must be either 'sandbox' or 'production'."
        )
    return base_url


def get_daraja_access_token():
    """Generate an OAuth token using the configured Daraja app credentials."""
    if not DARAJA_CONSUMER_KEY or not DARAJA_CONSUMER_SECRET:
        raise DarajaConfigurationError(
            "DARAJA_CONSUMER_KEY and DARAJA_CONSUMER_SECRET must be configured."
        )

    url = f"{daraja_base_url()}/oauth/v1/generate?grant_type=client_credentials"

    try:
        response = requests.get(
            url,
            auth=HTTPBasicAuth(DARAJA_CONSUMER_KEY, DARAJA_CONSUMER_SECRET),
            headers={"Accept": "application/json"},
            timeout=25,
        )
    except requests.RequestException as exc:
        raise DarajaRequestError(f"Could not reach Daraja OAuth: {exc.__class__.__name__}") from exc

    try:
        data = response.json()
    except ValueError as exc:
        raise DarajaRequestError(
            f"Daraja OAuth returned non-JSON data (HTTP {response.status_code})."
        ) from exc

    if not response.ok:
        # Do not log or return credentials. Safaricom's error body is safe to surface.
        raise DarajaRequestError(
            f"Daraja OAuth failed (HTTP {response.status_code}): {json.dumps(data)}"
        )

    access_token = data.get("access_token")
    if not access_token:
        raise DarajaRequestError("Daraja OAuth response did not contain an access_token.")

    return access_token


def daraja_admin_required(view_func):
    """Protect routes that can initiate outbound Daraja operations."""
    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if not DARAJA_ADMIN_TOKEN:
            return jsonify({
                "error": "DARAJA_ADMIN_TOKEN is not configured on the server."
            }), 503

        supplied_token = request.headers.get("X-Admin-Token", "")
        if not supplied_token or not hmac.compare_digest(supplied_token, DARAJA_ADMIN_TOKEN):
            return jsonify({"error": "Unauthorized"}), 401

        return view_func(*args, **kwargs)

    return wrapped


def daraja_json_response(response):
    """Convert a Daraja HTTP response into a safe JSON Flask response."""
    try:
        result = response.json()
    except ValueError:
        result = {"raw_response": response.text[:2000]}

    return jsonify({
        "daraja_http_status": response.status_code,
        "daraja_response": result,
    }), response.status_code if response.status_code in range(100, 600) else 502


# -------------------------------
# LOGGING CONFIGURATION
# -------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s]: %(message)s",
    handlers=[
        logging.StreamHandler()
    ],
    force=True
)

logger = logging.getLogger("globussky.mpesa")


def utc_now():
    return datetime.now(timezone.utc).isoformat()


# -------------------------------
# REQUEST DIAGNOSTICS
# -------------------------------

@app.before_request
def log_incoming_request():
    g.request_id = str(uuid.uuid4())
    g.request_started = time.time()

    logger.info(
        "INCOMING REQUEST | id=%s | method=%s | path=%s | "
        "remote=%s | content_type=%s | content_length=%s",
        g.request_id,
        request.method,
        request.path,
        request.remote_addr,
        request.content_type,
        request.content_length
    )


@app.after_request
def log_outgoing_response(response):
    request_id = getattr(g, "request_id", "unknown")
    started = getattr(g, "request_started", time.time())

    duration_ms = round((time.time() - started) * 1000, 2)

    logger.info(
        "OUTGOING RESPONSE | id=%s | status=%s | duration_ms=%s",
        request_id,
        response.status_code,
        duration_ms
    )

    response.headers["X-Request-ID"] = request_id
    return response


@app.errorhandler(404)
def not_found(error):
    logger.warning(
        "UNKNOWN ROUTE | method=%s | path=%s",
        request.method,
        request.path
    )

    return jsonify({
        "error": "Route not found",
        "path": request.path
    }), 404


@app.errorhandler(Exception)
def unexpected_error(error):

    if isinstance(error, HTTPException):
        return error

    logger.exception(
        "UNHANDLED APPLICATION ERROR | id=%s",
        getattr(g, "request_id", "unknown")
    )

    return jsonify({
        "error": "Internal server error",
        "request_id": getattr(g, "request_id", None)
    }), 500


# -------------------------------
# DATABASE
# -------------------------------

def get_db():
    connection = sqlite3.connect(DATABASE, timeout=15)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    with get_db() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS mpesa_payments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                transaction_id TEXT UNIQUE,
                transaction_type TEXT,
                amount REAL,
                phone_number TEXT,
                account_reference TEXT,
                business_shortcode TEXT,
                transaction_time TEXT,
                raw_payload TEXT NOT NULL,
                received_at TEXT NOT NULL
            )
        """)

        db.commit()

    logger.info("DATABASE INITIALIZED | path=%s", DATABASE)


# Create the table when Flask imports this module under Gunicorn.
initialize_database()


# -------------------------------
# BASIC ROUTES
# -------------------------------

@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "application": "GlobusSky M-Pesa C2B Testing",
        "status": "running",
        "environment": os.getenv("DARAJA_ENV", "sandbox")
    })


@app.route("/health", methods=["GET"])
def health():
    try:
        with get_db() as db:
            db.execute("SELECT 1").fetchone()

        return jsonify({
            "status": "healthy",
            "database": "connected",
            "time": utc_now()
        }), 200

    except Exception:
        logger.exception("HEALTH CHECK FAILED")

        return jsonify({
            "status": "unhealthy",
            "database": "error"
        }), 503


@app.route("/diagnostics", methods=["GET"])
def diagnostics():
    try:
        with get_db() as db:
            total = db.execute(
                "SELECT COUNT(*) FROM mpesa_payments"
            ).fetchone()[0]

            latest = db.execute("""
                SELECT transaction_id, account_reference, received_at
                FROM mpesa_payments
                ORDER BY id DESC
                LIMIT 5
            """).fetchall()

        return jsonify({
            "application": "running",
            "database": "connected",
            "payment_count": total,
            "latest_payments": [dict(row) for row in latest],
            "time": utc_now()
        }), 200

    except Exception:
        logger.exception("DIAGNOSTICS FAILED")
        return jsonify({"error": "Diagnostics failed"}), 500


# -------------------------------
# OUTBOUND DARAJA API CONTROLS
# -------------------------------

@app.route("/internal/daraja/status", methods=["GET"])
@daraja_admin_required
def daraja_status():
    """Report configuration state without exposing credentials or tokens."""
    return jsonify({
        "environment": DARAJA_ENV,
        "shortcode_configured": bool(SHORTCODE),
        "consumer_key_configured": bool(DARAJA_CONSUMER_KEY),
        "consumer_secret_configured": bool(DARAJA_CONSUMER_SECRET),
        "admin_token_configured": bool(DARAJA_ADMIN_TOKEN),
        "confirmation_url": f"{PUBLIC_BASE_URL}/confirmation",
        "validation_url": f"{PUBLIC_BASE_URL}/validation",
    }), 200


@app.route("/internal/daraja/register-c2b", methods=["POST"])
@daraja_admin_required
def daraja_register_c2b():
    """Register the Render confirmation and validation callback URLs."""
    if not SHORTCODE or not SHORTCODE.isdigit():
        return jsonify({"error": "DARAJA_SHORTCODE must contain digits only."}), 400

    callback_urls = [
        f"{PUBLIC_BASE_URL}/confirmation",
        f"{PUBLIC_BASE_URL}/validation",
    ]

    invalid_url = next(
        (url for url in callback_urls
         if not url.startswith("https://")
         or any(word in url.lower() for word in FORBIDDEN_CALLBACK_KEYWORDS)),
        None,
    )
    if invalid_url:
        return jsonify({
            "error": "A callback URL is not acceptable. It must use HTTPS and must not contain blocked keywords.",
            "invalid_url": invalid_url,
        }), 400

    try:
        token = get_daraja_access_token()
        response = requests.post(
            f"{daraja_base_url()}/mpesa/c2b/v2/registerurl",
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            json={
                "ShortCode": SHORTCODE,
                "ResponseType": "Completed",
                "ConfirmationURL": callback_urls[0],
                "ValidationURL": callback_urls[1],
            },
            timeout=30,
        )
    except (DarajaConfigurationError, DarajaRequestError) as exc:
        logger.error("DARAJA C2B REGISTRATION ERROR | %s", str(exc))
        return jsonify({"error": str(exc)}), 502
    except requests.RequestException as exc:
        logger.exception("DARAJA C2B REGISTRATION CONNECTION ERROR")
        return jsonify({
            "error": "Could not reach the Daraja C2B registration endpoint.",
            "detail": exc.__class__.__name__,
        }), 502

    logger.info("DARAJA C2B URL REGISTRATION RESPONSE | status=%s", response.status_code)
    return daraja_json_response(response)


@app.route("/internal/daraja/simulate", methods=["POST"])
@daraja_admin_required
def daraja_simulate_c2b():
    """Submit a sandbox C2B simulation through Daraja."""
    if DARAJA_ENV != "sandbox":
        return jsonify({"error": "C2B simulation is available only when DARAJA_ENV=sandbox."}), 400

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Send a JSON body."}), 400

    amount = payload.get("Amount")
    msisdn = str(payload.get("Msisdn", "")).strip()
    bill_ref = str(payload.get("BillRefNumber", "")).strip()

    try:
        amount_value = int(amount)
        if amount_value <= 0:
            raise ValueError
    except (TypeError, ValueError):
        return jsonify({"error": "Amount must be a positive whole number."}), 400

    if not (msisdn.isdigit() and 10 <= len(msisdn) <= 15):
        return jsonify({"error": "Msisdn must contain 10 to 15 digits, including the country code."}), 400

    if not bill_ref:
        return jsonify({"error": "BillRefNumber is required."}), 400

    try:
        token = get_daraja_access_token()
        response = requests.post(
            f"{daraja_base_url()}/mpesa/c2b/v2/simulate",
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            json={
                "ShortCode": SHORTCODE,
                "CommandID": "CustomerPayBillOnline",
                "Amount": amount_value,
                "Msisdn": msisdn,
                "BillRefNumber": bill_ref,
            },
            timeout=30,
        )
    except (DarajaConfigurationError, DarajaRequestError) as exc:
        logger.error("DARAJA C2B SIMULATION ERROR | %s", str(exc))
        return jsonify({"error": str(exc)}), 502
    except requests.RequestException as exc:
        logger.exception("DARAJA C2B SIMULATION CONNECTION ERROR")
        return jsonify({
            "error": "Could not reach the Daraja C2B simulation endpoint.",
            "detail": exc.__class__.__name__,
        }), 502

    logger.info(
        "DARAJA C2B SIMULATION RESPONSE | status=%s | reference=%s",
        response.status_code,
        bill_ref,
    )
    return daraja_json_response(response)


# -------------------------------
# C2B CONFIRMATION
# -------------------------------

@app.route("/confirmation", methods=["POST"])
def confirmation():

    request_id = g.request_id

    try:
        payload = request.get_json(silent=True)

        if not isinstance(payload, dict):
            logger.warning(
                "INVALID CONFIRMATION JSON | id=%s",
                request_id
            )

            return jsonify({
                "ResultCode": 1,
                "ResultDesc": "Invalid JSON payload"
            }), 400

        logger.info(
            "C2B CONFIRMATION RECEIVED | id=%s | fields=%s",
            request_id,
            list(payload.keys())
        )

        transaction_id = payload.get("TransID")

        if not transaction_id:
            logger.warning(
                "MISSING TRANSACTION ID | id=%s",
                request_id
            )

            return jsonify({
                "ResultCode": 1,
                "ResultDesc": "Missing transaction ID"
            }), 400

        amount = payload.get("TransAmount")

        try:
            parsed_amount = float(amount) if amount is not None else None

            if parsed_amount is not None and parsed_amount <= 0:
                raise ValueError("Amount must be positive")

        except (ValueError, TypeError):
            logger.exception(
                "INVALID PAYMENT AMOUNT | id=%s",
                request_id
            )

            return jsonify({
                "ResultCode": 1,
                "ResultDesc": "Invalid payment amount"
            }), 400

        with get_db() as db:
            cursor = db.execute("""
                INSERT OR IGNORE INTO mpesa_payments (
                    transaction_id,
                    transaction_type,
                    amount,
                    phone_number,
                    account_reference,
                    business_shortcode,
                    transaction_time,
                    raw_payload,
                    received_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                transaction_id,
                payload.get("TransactionType"),
                parsed_amount,
                payload.get("MSISDN"),
                payload.get("BillRefNumber"),
                payload.get("BusinessShortCode"),
                payload.get("TransTime"),
                json.dumps(payload),
                utc_now()
            ))

            inserted = cursor.rowcount == 1
            db.commit()

        if inserted:
            logger.info(
                "PAYMENT STORED | id=%s | transaction=%s | amount=%s | reference=%s",
                request_id,
                transaction_id,
                parsed_amount,
                payload.get("BillRefNumber")
            )
        else:
            logger.warning(
                "DUPLICATE TRANSACTION | id=%s | transaction=%s",
                request_id,
                transaction_id
            )

        return jsonify({
            "ResultCode": 0,
            "ResultDesc": "Confirmation received successfully"
        }), 200

    except sqlite3.Error:
        logger.exception(
            "DATABASE ERROR | id=%s",
            request_id
        )

        return jsonify({
            "ResultCode": 1,
            "ResultDesc": "Database processing error"
        }), 500

    except Exception:
        logger.exception(
            "CONFIRMATION PROCESSING FAILED | id=%s",
            request_id
        )

        return jsonify({
            "ResultCode": 1,
            "ResultDesc": "Internal processing error"
        }), 500


# -------------------------------
# C2B VALIDATION
# -------------------------------

@app.route("/validation", methods=["POST"])
def validation():

    payload = request.get_json(silent=True)

    if not isinstance(payload, dict):
        logger.warning("INVALID VALIDATION JSON")

        return jsonify({
            "ResultCode": 1,
            "ResultDesc": "Invalid JSON payload"
        }), 400

    logger.info(
        "C2B VALIDATION RECEIVED | fields=%s",
        list(payload.keys())
    )

    return jsonify({
        "ResultCode": 0,
        "ResultDesc": "Accepted"
    }), 200


# -------------------------------
# START SERVER
# -------------------------------

if __name__ == "__main__":

    print("------------------------------------")
    print("GlobusSky M-Pesa C2B Diagnostic Server")
    print("Local URL: http://127.0.0.1:5000")
    print("Health: http://127.0.0.1:5000/health")
    print("Diagnostics: http://127.0.0.1:5000/diagnostics")
    print("Daraja admin API: /internal/daraja/status, /register-c2b, /simulate")
    print("------------------------------------")

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
