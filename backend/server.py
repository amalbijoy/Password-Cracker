from contextlib import asynccontextmanager
from datetime import datetime, timezone
import logging
import os
from pathlib import Path
from typing import List, Optional
import uuid

from dotenv import load_dotenv
from fastapi import APIRouter, FastAPI, HTTPException
from motor.motor_asyncio import AsyncIOMotorClient
from pydantic import BaseModel, ConfigDict, Field, field_validator
from starlette.middleware.cors import CORSMiddleware


ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# MongoDB connection (initialized during app lifespan)
client: Optional[AsyncIOMotorClient] = None
db = None


def _parse_cors_settings() -> tuple[List[str], bool]:
    raw_origins = os.environ.get('CORS_ORIGINS', '')
    origins = [origin.strip() for origin in raw_origins.split(',') if origin.strip()]
    if not origins:
        return [], False
    allow_credentials = '*' not in origins
    return origins, allow_credentials


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global client, db
    mongo_url = os.environ.get('MONGO_URL')
    db_name = os.environ.get('DB_NAME')
    if not mongo_url or not db_name:
        raise RuntimeError("MONGO_URL and DB_NAME environment variables must be set")
    client = AsyncIOMotorClient(mongo_url)
    db = client[db_name]
    try:
        yield
    finally:
        client.close()
        client = None
        db = None


# Create the main app without a prefix
app = FastAPI(lifespan=lifespan)

# Create a router with the /api prefix
api_router = APIRouter(prefix="/api")


# Define Models
class StatusCheck(BaseModel):
    model_config = ConfigDict(extra="ignore")  # Ignore MongoDB's _id field

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    client_name: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class StatusCheckCreate(BaseModel):
    client_name: str = Field(min_length=1, max_length=200)

    @field_validator("client_name")
    @classmethod
    def _strip_and_require_non_empty(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("client_name must not be blank")
        return stripped


def _get_db():
    if db is None:
        raise HTTPException(status_code=503, detail="Database is not initialized")
    return db


# Add your routes to the router instead of directly to app
@api_router.get("/")
async def root():
    return {"message": "Hello World"}


@api_router.post("/status", response_model=StatusCheck)
async def create_status_check(payload: StatusCheckCreate):
    database = _get_db()
    status_obj = StatusCheck(**payload.model_dump())

    # Convert to dict and serialize datetime to ISO string for MongoDB
    doc = status_obj.model_dump()
    doc['timestamp'] = doc['timestamp'].isoformat()

    await database.status_checks.insert_one(doc)
    return status_obj


@api_router.get("/status", response_model=List[StatusCheck])
async def get_status_checks():
    database = _get_db()
    # Exclude MongoDB's _id field from the query results
    status_checks = await database.status_checks.find({}, {"_id": 0}).to_list(1000)

    parsed_checks: List[StatusCheck] = []
    for check in status_checks:
        timestamp = check.get('timestamp')
        if isinstance(timestamp, str):
            try:
                check['timestamp'] = datetime.fromisoformat(timestamp)
            except ValueError:
                logger.warning("Skipping status check with invalid timestamp")
                continue
        elif timestamp is None:
            logger.warning("Skipping status check missing timestamp")
            continue
        parsed_checks.append(StatusCheck(**check))

    return parsed_checks


# Include the router in the main app
app.include_router(api_router)

cors_origins, cors_allow_credentials = _parse_cors_settings()
app.add_middleware(
    CORSMiddleware,
    allow_credentials=cors_allow_credentials,
    allow_origins=cors_origins,
    allow_methods=["*"],
    allow_headers=["*"],
)