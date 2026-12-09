from typing import Generic, TypeVar

from pydantic import BaseModel

T = TypeVar("T")


class Page(BaseModel, Generic[T]):
    """Standard shape of every paginated list in the API."""

    items: list[T]
    total: int
    limit: int
    offset: int