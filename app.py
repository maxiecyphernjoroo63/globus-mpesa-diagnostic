
import os
import json
import sqlite3
import logging
import time
import uuid

from datetime import datetime, timezone
from werkzeug.exceptions import HTTPException
from flask import Flask, request, jsonify, g
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)

SHORTCODE = os.getenv("DARAJA_SHORTCODE", "600584")
DATABASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mpesa_test.db")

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
@app.route("/MPESA/validation", methods=["POST"])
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
    print("------------------------------------")

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
