"""Tests for the @expose_as_mcp_tool decorator."""
import pytest
from hiveguard_mcp_wrapper.decorator import (
    expose_as_mcp_tool, is_mcp_exposed, get_mcp_metadata,
)


def test_decorator_marks_function():
    @expose_as_mcp_tool()
    def some_method(self, x: int):
        """Adds one to x."""
        return x + 1

    assert is_mcp_exposed(some_method)


def test_decorator_default_name_is_function_name():
    @expose_as_mcp_tool()
    def my_tool(self):
        """Doc."""
        pass

    meta = get_mcp_metadata(my_tool)
    assert meta["name"] == "my_tool"


def test_decorator_custom_name_overrides():
    @expose_as_mcp_tool(name="renamed")
    def my_tool(self):
        pass

    meta = get_mcp_metadata(my_tool)
    assert meta["name"] == "renamed"


def test_decorator_default_description_is_first_docstring_line():
    @expose_as_mcp_tool()
    def my_tool(self):
        """First line.

        Long description below.
        """
        pass

    meta = get_mcp_metadata(my_tool)
    assert meta["description"] == "First line."


def test_decorator_custom_description_overrides():
    @expose_as_mcp_tool(description="Override desc")
    def my_tool(self):
        """Original."""
        pass

    meta = get_mcp_metadata(my_tool)
    assert meta["description"] == "Override desc"


def test_decorator_schema_override_carried_through():
    custom_schema = {"type": "object", "properties": {"x": {"type": "string"}}}

    @expose_as_mcp_tool(schema_override=custom_schema)
    def my_tool(self, x: str):
        pass

    meta = get_mcp_metadata(my_tool)
    assert meta["schema_override"] == custom_schema


def test_undecorated_function_is_not_exposed():
    def plain(self):
        pass

    assert not is_mcp_exposed(plain)


def test_decorator_does_not_change_call_behaviour():
    """Calling the decorated function returns the same value as undecorated."""
    @expose_as_mcp_tool()
    def double(x: int) -> int:
        return x * 2

    assert double(5) == 10
