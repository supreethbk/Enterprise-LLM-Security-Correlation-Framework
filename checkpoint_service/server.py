import os
import hmac
import sqlite3

from pathlib import Path
from contextlib import contextmanager, asynccontextmanager

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field


# ============================================================
# CONFIGURATION
# ============================================================

BASE_DIR = Path(__file__).resolve().parent

DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)

# Use an explicitly configured database path when supplied.
# Otherwise preserve the existing default database location.
DB_PATH = Path(
    os.getenv(
        "CHECKPOINT_DB_PATH",
        str(DATA_DIR / "checkpoint.sqlite3"),
    )
).expanduser().resolve()

DB_PATH.parent.mkdir(
    parents=True,
    exist_ok=True,
)

# IMPORTANT: Define SECRET before using it.
SECRET = os.getenv("CHECKPOINT_API_SECRET", "")

if not SECRET or len(SECRET) < 32:
    raise RuntimeError(
        "CHECKPOINT_API_SECRET must contain at least 32 characters."
    )

GENESIS_HMAC = "0" * 64


# ============================================================
# DATABASE CONNECTION
# ============================================================

@contextmanager
def connect():
    db = sqlite3.connect(
        DB_PATH,
        timeout=30,
        isolation_level="DEFERRED",
    )

    db.row_factory = sqlite3.Row

    try:
        yield db
        db.commit()

    except Exception:
        db.rollback()
        raise

    finally:
        db.close()


# ============================================================
# DATABASE INITIALIZATION
# ============================================================

def initialize_database():

    with connect() as db:

        db.execute("""
            CREATE TABLE IF NOT EXISTS checkpoint_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),

                committed_sequence INTEGER NOT NULL,
                committed_hmac TEXT NOT NULL,

                pending_sequence INTEGER,
                pending_hmac TEXT,
                pending_previous_hmac TEXT
            )
        """)

        db.execute("""
            INSERT OR IGNORE INTO checkpoint_state (
                id,
                committed_sequence,
                committed_hmac
            )
            VALUES (1, 0, ?)
        """, (GENESIS_HMAC,))


# ============================================================
# FASTAPI LIFECYCLE
# ============================================================

@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Initialize checkpoint storage before the application starts.

    FastAPI's lifespan context replaces the deprecated
    on_event("startup") mechanism.

    No checkpoint shutdown operation is required by the
    existing implementation.
    """

    initialize_database()

    print("Checkpoint database initialized.")

    yield


# ============================================================
# FASTAPI APPLICATION
# ============================================================

app = FastAPI(
    title="Independent IAM Checkpoint Service",
    version="1.0.0",
    description="Independent checkpoint storage for IAM event integrity.",
    lifespan=lifespan,
)


# ============================================================
# AUTHENTICATION
# ============================================================

def authorize(provided_secret: str):

    if not provided_secret:
        raise HTTPException(
            status_code=401,
            detail="Missing checkpoint authentication secret",
        )

    if not hmac.compare_digest(provided_secret, SECRET):
        raise HTTPException(
            status_code=401,
            detail="Invalid secret",
        )


# ============================================================
# REQUEST MODELS
# ============================================================

class PrepareRequest(BaseModel):

    # Strict integer validation.
    expected_sequence: int = Field(ge=0, strict=True)

    expected_hmac: str = Field(
        min_length=64,
        max_length=64,
        pattern=r"^[0-9a-f]{64}$",
    )

    # Strict integer validation.
    new_sequence: int = Field(ge=1, strict=True)

    new_hmac: str = Field(
        min_length=64,
        max_length=64,
        pattern=r"^[0-9a-f]{64}$",
    )


class CommitRequest(BaseModel):

    # Strict integer validation.
    sequence: int = Field(ge=1, strict=True)

    event_hmac: str = Field(
        min_length=64,
        max_length=64,
        pattern=r"^[0-9a-f]{64}$",
    )


class AbortRequest(BaseModel):

    # Strict integer validation.
    sequence: int = Field(ge=1, strict=True)

    event_hmac: str = Field(
        min_length=64,
        max_length=64,
        pattern=r"^[0-9a-f]{64}$",
    )


# ============================================================
# HEALTH CHECK
# ============================================================

@app.get("/health")
def health():

    return {
        "status": "healthy",
        "service": "IAM Checkpoint Service",
    }


# ============================================================
# GET CURRENT CHECKPOINT
# ============================================================

@app.get("/checkpoint")
def get_checkpoint(
    x_checkpoint_secret: str = Header(default=""),
):

    authorize(x_checkpoint_secret)

    with connect() as db:

        row = db.execute("""
            SELECT *
            FROM checkpoint_state
            WHERE id = 1
        """).fetchone()

    if row is None:
        raise HTTPException(
            status_code=500,
            detail="Checkpoint state missing",
        )

    return dict(row)


# ============================================================
# PREPARE CHECKPOINT TRANSITION
# ============================================================

@app.post("/checkpoint/prepare")
def prepare(
    request: PrepareRequest,
    x_checkpoint_secret: str = Header(default=""),
):

    authorize(x_checkpoint_secret)

    # Validate sequence continuity.
    if request.new_sequence != request.expected_sequence + 1:

        raise HTTPException(
            status_code=400,
            detail="Invalid checkpoint sequence",
        )

    with connect() as db:

        db.execute("BEGIN IMMEDIATE")

        row = db.execute("""
            SELECT *
            FROM checkpoint_state
            WHERE id = 1
        """).fetchone()

        if row is None:
            raise HTTPException(
                status_code=500,
                detail="Checkpoint state missing",
            )

        # Verify expected committed checkpoint.
        if (
            row["committed_sequence"] != request.expected_sequence
            or row["committed_hmac"] != request.expected_hmac
        ):

            raise HTTPException(
                status_code=409,
                detail="Committed checkpoint conflict",
            )

        # Handle repeated prepare requests safely.
        if row["pending_sequence"] is not None:

            if (
                row["pending_sequence"] == request.new_sequence
                and row["pending_hmac"] == request.new_hmac
            ):

                # Validate the predecessor before declaring
                # this transition idempotently prepared.
                if (
                    row["pending_previous_hmac"]
                    != request.expected_hmac
                ):

                    raise HTTPException(
                        status_code=409,
                        detail="Pending checkpoint predecessor mismatch",
                    )

                return {
                    "status": "prepared",
                    "idempotent": True,
                }

            raise HTTPException(
                status_code=409,
                detail="Another checkpoint transition is pending",
            )

        # Create a new pending transition.
        db.execute("""
            UPDATE checkpoint_state

            SET
                pending_sequence = ?,
                pending_hmac = ?,
                pending_previous_hmac = ?

            WHERE id = 1
        """, (
            request.new_sequence,
            request.new_hmac,
            request.expected_hmac,
        ))

    return {
        "status": "prepared",
        "sequence": request.new_sequence,
    }


# ============================================================
# COMMIT CHECKPOINT TRANSITION
# ============================================================

@app.post("/checkpoint/commit")
def commit(
    request: CommitRequest,
    x_checkpoint_secret: str = Header(default=""),
):

    authorize(x_checkpoint_secret)

    with connect() as db:

        db.execute("BEGIN IMMEDIATE")

        row = db.execute("""
            SELECT *
            FROM checkpoint_state
            WHERE id = 1
        """).fetchone()

        if row is None:
            raise HTTPException(
                status_code=500,
                detail="Checkpoint state missing",
            )

        # ----------------------------------------------------
        # 1. Preserve idempotent commit retry behavior.
        # ----------------------------------------------------

        if (
            row["committed_sequence"] == request.sequence
            and row["committed_hmac"] == request.event_hmac
            and row["pending_sequence"] is None
        ):

            return {
                "status": "committed",
                "idempotent": True,
            }

        # ----------------------------------------------------
        # 2. Verify the requested pending transition.
        # ----------------------------------------------------

        if (
            row["pending_sequence"] != request.sequence
            or row["pending_hmac"] != request.event_hmac
        ):

            raise HTTPException(
                status_code=409,
                detail="Pending checkpoint mismatch",
            )

        # ----------------------------------------------------
        # 3. Verify sequence continuity.
        #
        # The pending transition must advance the committed
        # sequence by exactly one.
        # ----------------------------------------------------

        if (
            row["pending_sequence"]
            != row["committed_sequence"] + 1
        ):

            raise HTTPException(
                status_code=409,
                detail="Pending checkpoint sequence is not contiguous",
            )

        # ----------------------------------------------------
        # 4. Verify predecessor integrity.
        #
        # The pending transition must reference the currently
        # committed HMAC as its predecessor.
        # ----------------------------------------------------

        if (
            row["pending_previous_hmac"]
            != row["committed_hmac"]
        ):

            raise HTTPException(
                status_code=409,
                detail="Pending checkpoint predecessor mismatch",
            )

        # ----------------------------------------------------
        # 5. Promote the validated pending transition.
        # ----------------------------------------------------

        db.execute("""
            UPDATE checkpoint_state

            SET
                committed_sequence = pending_sequence,
                committed_hmac = pending_hmac,

                pending_sequence = NULL,
                pending_hmac = NULL,
                pending_previous_hmac = NULL

            WHERE id = 1
        """)

    return {
        "status": "committed",
        "sequence": request.sequence,
    }


# ============================================================
# ABORT CHECKPOINT TRANSITION
# ============================================================

@app.post("/checkpoint/abort")
def abort(
    request: AbortRequest,
    x_checkpoint_secret: str = Header(default=""),
):

    authorize(x_checkpoint_secret)

    with connect() as db:

        db.execute("BEGIN IMMEDIATE")

        row = db.execute("""
            SELECT *
            FROM checkpoint_state
            WHERE id = 1
        """).fetchone()

        if row is None:
            raise HTTPException(
                status_code=500,
                detail="Checkpoint state missing",
            )

        if row["pending_sequence"] is None:

            return {
                "status": "no_pending_transition",
            }

        if (
            row["pending_sequence"] != request.sequence
            or row["pending_hmac"] != request.event_hmac
        ):

            raise HTTPException(
                status_code=409,
                detail="Pending checkpoint mismatch",
            )

        db.execute("""
            UPDATE checkpoint_state

            SET
                pending_sequence = NULL,
                pending_hmac = NULL,
                pending_previous_hmac = NULL

            WHERE id = 1
        """)

    return {
        "status": "aborted",
        "sequence": request.sequence,
    }