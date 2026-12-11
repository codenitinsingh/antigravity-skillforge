"""Clean application module with zero dangerous sinks."""

from __future__ import annotations

from pydantic import BaseModel


class Item(BaseModel):
    name: str
    count: int


def summarize_item(item: Item) -> str:
    return f"{item.name}:{item.count}"
