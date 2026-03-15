from __future__ import annotations

from typing import TypeVar

from openai import OpenAI
from pydantic import BaseModel

from .config import settings


ModelType = TypeVar("ModelType", bound=BaseModel)


class OpenAIThreatClient:
    def __init__(self) -> None:
        if not settings.openai_api_key:
            raise ValueError("OPENAI_API_KEY is required to run the threat analyzer.")
        self.client = OpenAI(api_key=settings.openai_api_key)

    def parse_structured_output(
        self,
        *,
        prompt: str,
        user_input: str,
        schema: type[ModelType],
        model: str | None = None,
    ) -> ModelType:
        response = self.client.responses.parse(
            model=model or settings.openai_model,
            reasoning={"effort": settings.reasoning_effort},
            input=[
                {"role": "system", "content": prompt},
                {"role": "user", "content": user_input},
            ],
            text_format=schema,
        )
        return response.output_parsed
