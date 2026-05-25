"""
MiMo V2.5 API Client — OpenAI-compatible async client.
"""

from __future__ import annotations
import asyncio, json, os, time
from dataclasses import dataclass
from typing import AsyncIterator, Optional
import httpx


@dataclass
class MiMoConfig:
    api_key: str
    base_url: str = "https://api.xiaomimimo.com/v1"
    model: str = "mimo-v2.5-pro"
    max_tokens: int = 4096
    temperature: float = 0.1
    timeout: int = 120

    @classmethod
    def from_env(cls) -> "MiMoConfig":
        return cls(
            api_key=os.environ["MIMO_API_KEY"],
            base_url=os.environ.get("MIMO_BASE_URL", cls.base_url),
            model=os.environ.get("MIMO_MODEL", cls.model),
        )


@dataclass
class TokenUsage:
    prompt_tokens: int = 0
    completion_tokens: int = 0
    reasoning_tokens: int = 0
    calls: int = 0

    def add(self, prompt: int, completion: int, reasoning: int = 0):
        self.prompt_tokens += prompt
        self.completion_tokens += completion
        self.reasoning_tokens += reasoning
        self.calls += 1

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens + self.reasoning_tokens


class MiMoClient:
    def __init__(self, config: Optional[MiMoConfig] = None):
        self.config = config or MiMoConfig.from_env()
        self._client: Optional[httpx.AsyncClient] = None
        self.usage = TokenUsage()

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                base_url=self.config.base_url,
                headers={
                    "Authorization": f"Bearer {self.config.api_key}",
                    "Content-Type": "application/json",
                },
                timeout=self.config.timeout,
            )
        return self._client

    async def chat(self, messages: list[dict], system: Optional[str] = None,
                   temperature: Optional[float] = None, max_tokens: Optional[int] = None,
                   response_format: Optional[dict] = None) -> str:
        client = await self._get_client()
        payload = {
            "model": self.config.model,
            "messages": messages,
            "temperature": temperature or self.config.temperature,
            "max_tokens": max_tokens or self.config.max_tokens,
        }
        if system:
            payload["messages"] = [{"role": "system", "content": system}] + messages
        if response_format:
            payload["response_format"] = response_format
        r = await client.post("/chat/completions", json=payload)
        r.raise_for_status()
        data = r.json()
        usage = data.get("usage", {})
        self.usage.add(
            prompt=usage.get("prompt_tokens", 0),
            completion=usage.get("completion_tokens", 0),
            reasoning=usage.get("reasoning_tokens", 0),
        )
        return data["choices"][0]["message"]["content"]

    async def reason(self, prompt: str, system: Optional[str] = None, max_tokens: int = 8192) -> str:
        return await self.chat(
            messages=[{"role": "user", "content": prompt}],
            system=system, max_tokens=max_tokens, temperature=0.0,
        )

    async def structured(self, prompt: str, schema: dict, system: Optional[str] = None) -> dict:
        result = await self.chat(
            messages=[{"role": "user", "content": prompt}],
            system=system, response_format={"type": "json_object"},
        )
        return json.loads(result)

    async def close(self):
        if self._client:
            await self._client.aclose()

    async def __aenter__(self): return self
    async def __aexit__(self, *args): await self.close()
