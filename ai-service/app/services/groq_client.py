import asyncio
import json
import logging
from typing import TypeVar

from groq import (
    APIConnectionError,
    APIError,
    APITimeoutError,
    AsyncGroq,
    AuthenticationError,
    BadRequestError,
    InternalServerError,
    RateLimitError,
)
from pydantic import BaseModel, ValidationError

from app.config import Settings

logger = logging.getLogger(__name__)

T = TypeVar("T", bound=BaseModel)


class GroqServiceError(Exception):
    """Base error for Groq integration failures (never contains secrets)."""

    def __init__(self, message: str, status_code: int = 502) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class GroqConfigError(GroqServiceError):
    def __init__(self, message: str = "Groq API key is not configured.") -> None:
        super().__init__(message, status_code=503)


class GroqTimeoutError(GroqServiceError):
    def __init__(self, message: str = "LLM provider request timed out.") -> None:
        super().__init__(message, status_code=504)


class GroqRateLimitError(GroqServiceError):
    def __init__(self, message: str = "LLM provider rate limit exceeded. Please retry shortly.") -> None:
        super().__init__(message, status_code=429)


class GroqProviderError(GroqServiceError):
    def __init__(self, message: str = "LLM provider request failed.") -> None:
        super().__init__(message, status_code=502)


class GroqStructuredOutputError(GroqServiceError):
    def __init__(self, message: str = "LLM returned invalid or unvalidated structured output.") -> None:
        super().__init__(message, status_code=502)


def _build_strict_json_schema(model_cls: type[BaseModel]) -> dict:
    """Build a JSON schema compatible with strict structured output."""
    schema = model_cls.model_json_schema()
    schema["additionalProperties"] = False
    if "properties" in schema:
        schema["required"] = list(schema["properties"].keys())
    return schema


class GroqClient:
    """Async wrapper around the official Groq Python SDK with retries and Pydantic validation."""

    def __init__(self, settings: Settings, client: AsyncGroq | None = None) -> None:
        self.settings = settings
        self._client = client

    def _get_client(self) -> AsyncGroq:
        if self._client is not None:
            return self._client
        if not self.settings.groq_api_key.strip():
            raise GroqConfigError("GROQ_API_KEY is not configured in the Python AI service.")
        self._client = AsyncGroq(
            api_key=self.settings.groq_api_key,
            timeout=self.settings.groq_timeout_seconds,
            max_retries=0,  # We manage bounded retries explicitly below
        )
        return self._client

    async def generate_structured(
        self,
        system_prompt: str,
        user_prompt: str,
        response_model: type[T],
        max_transient_retries: int = 2,
    ) -> T:
        """Call Groq Chat Completions and validate the JSON response against `response_model`.

        1. Tries strict JSON Schema mode first.
        2. Falls back to JSON Object Mode if the model rejects `json_schema`.
        3. Retries only transient network/rate-limit/5xx errors.
        4. Validates parsed JSON with Pydantic before returning.
        """
        client = self._get_client()
        strict_schema = _build_strict_json_schema(response_model)
        use_strict_schema = True
        last_error: Exception | None = None

        for attempt in range(max_transient_retries + 1):
            response_format: dict = (
                {
                    "type": "json_schema",
                    "json_schema": {
                        "name": response_model.__name__,
                        "strict": True,
                        "schema": strict_schema,
                    },
                }
                if use_strict_schema
                else {"type": "json_object"}
            )

            try:
                completion = await client.chat.completions.create(
                    model=self.settings.groq_model,
                    messages=[
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                    temperature=0.1,
                    response_format=response_format,  # type: ignore[arg-type]
                )

                raw_content = completion.choices[0].message.content if completion.choices else None
                if not raw_content:
                    raise GroqStructuredOutputError("LLM returned an empty response.")

                try:
                    parsed = json.loads(raw_content)
                except json.JSONDecodeError as exc:
                    raise GroqStructuredOutputError("LLM returned malformed JSON.") from exc

                try:
                    return response_model.model_validate(parsed)
                except ValidationError as exc:
                    raise GroqStructuredOutputError(
                        "LLM JSON output failed schema validation."
                    ) from exc

            except BadRequestError as exc:
                # If the selected model does not support strict json_schema, fall back once to json_object.
                if use_strict_schema:
                    logger.info("Falling back from strict json_schema to json_object mode.")
                    use_strict_schema = False
                    continue
                logger.warning("Groq rejected the request (status 400): %s", type(exc).__name__)
                raise GroqProviderError("LLM provider rejected the analysis request.") from exc

            except AuthenticationError as exc:
                logger.error("Groq authentication failed.")
                raise GroqProviderError("LLM provider authentication failed.") from exc

            except APITimeoutError as exc:
                last_error = exc
                if attempt < max_transient_retries:
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                raise GroqTimeoutError() from exc

            except RateLimitError as exc:
                last_error = exc
                if attempt < max_transient_retries:
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                raise GroqRateLimitError() from exc

            except (APIConnectionError, InternalServerError) as exc:
                last_error = exc
                if attempt < max_transient_retries:
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                raise GroqProviderError("LLM provider is temporarily unavailable.") from exc

            except GroqServiceError:
                raise

            except APIError as exc:
                logger.warning("Groq API error: %s", type(exc).__name__)
                raise GroqProviderError("LLM provider returned an unexpected error.") from exc

        # Defensive fallback if loop exits unexpectedly
        raise GroqProviderError("LLM provider request failed.") from last_error

