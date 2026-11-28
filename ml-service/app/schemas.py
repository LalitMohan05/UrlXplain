from pydantic import BaseModel, Field, field_validator
from urllib.parse import urlsplit
from .features import normalize_url

class PredictRequest(BaseModel):
    url: str = Field(min_length=3, max_length=4096)
    @field_validator("url")
    @classmethod
    def valid_url(cls, value: str) -> str:
        normalized = normalize_url(value)
        try:
            parts = urlsplit(normalized)
            if parts.scheme not in {"http", "https"} or not parts.hostname or any(char.isspace() for char in parts.hostname):
                raise ValueError
            parts.port
        except ValueError as exc:
            raise ValueError("A valid HTTP(S) URL with a hostname is required") from exc
        return value.strip()

class Indicator(BaseModel):
    feature: str
    value: float | int | str
    impact: float
    direction: str
    reason: str

class PredictionResponse(BaseModel):
    url: str
    normalized_url: str
    prediction: str
    label: int
    phishing_probability: float
    risk_score: int
    risk_level: str
    model_used: str
    extracted_features: dict[str, float]
    top_indicators: list[Indicator]
    decision_confidence: str | None = None
    reputation_status: str | None = None
    reputation_source: str | None = None
