import os

import httpx
from nemoguardrails.actions import action

ANALYZER = os.getenv("PRESIDIO_ANALYZER_URL", "http://presidio-analyzer:3000")
ANONYMIZER = os.getenv("PRESIDIO_ANONYMIZER_URL", "http://presidio-anonymizer:3000")
FAIL_CLOSED = os.getenv("PRESIDIO_FAIL_CLOSED", "true").lower() == "true"


@action(name="presidio_mask")
async def presidio_mask(text: str) -> str:
    """Replace PII in `text` with <ENTITY_TYPE> placeholders using Presidio."""
    if not text:
        return text
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            found = await client.post(f"{ANALYZER}/analyze", json={"text": text, "language": "en"})
            found.raise_for_status()
            results = found.json()
            if not results:
                return text
            masked = await client.post(
                f"{ANONYMIZER}/anonymize", json={"text": text, "analyzer_results": results}
            )
            masked.raise_for_status()
            return masked.json()["text"]
    except httpx.HTTPError:
        if FAIL_CLOSED:
            raise
        return text
