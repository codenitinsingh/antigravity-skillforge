"""Unit tests for clean sample repo."""

from src.app.main import Item, summarize_item


def test_summarize_item() -> None:
    assert summarize_item(Item(name="widget", count=3)) == "widget:3"
