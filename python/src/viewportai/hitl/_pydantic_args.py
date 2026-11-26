"""Pydantic-validated tool args in the JSON form the gate digests (review H6-3), shared by the Pydantic AI and LangChain
adapters: what executes, with ``SecretStr`` values restored so the digest binds the real value and every view masks
it."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, cast

from pydantic import BaseModel, SecretStr
from pydantic_core import to_jsonable_python

if TYPE_CHECKING:
    from collections.abc import Callable


def with_secrets(form: Any, validated: Any) -> Any:  # noqa: ANN401 - args are any JSON
    """``form`` (validated args in JSON form, as Pydantic AI renders them) with every ``SecretStr`` value restored
    from the validated objects, wrapped in ``SecretStr``: the gate reveals it for the digest and always masks it when
    shown (review H6-3: the JSON form alone would digest every card as ``**********``)."""
    if isinstance(validated, SecretStr):
        return SecretStr(validated.get_secret_value())
    if isinstance(validated, BaseModel) and isinstance(form, dict):
        out = dict(cast("dict[str, Any]", form))
        for name, info in type(validated).model_fields.items():
            key = info.serialization_alias or info.alias or name
            if key in out:
                out[key] = with_secrets(out[key], getattr(validated, name, None))
        return out
    if isinstance(validated, dict) and isinstance(form, dict):
        v = cast("dict[Any, Any]", validated)  # type: ignore[redundant-cast]
        return {k: with_secrets(x, v.get(k)) for k, x in cast("dict[str, Any]", form).items()}
    if isinstance(validated, list | tuple) and isinstance(form, list):
        v_list = list(cast("list[Any]", validated))
        f_list = cast("list[Any]", form)  # type: ignore[redundant-cast]
        return [with_secrets(x, v_list[i] if i < len(v_list) else None) for i, x in enumerate(f_list)]
    return form


def pydantic_parser(schema: object) -> Callable[[Any], Any] | None:
    """For a Pydantic model class (a LangChain ``args_schema``), a function from raw args to the validated args in
    JSON form (``SecretStr`` restored); None for anything else (a JSON Schema dict, no schema)."""
    if not (isinstance(schema, type) and issubclass(schema, BaseModel)):
        return None
    model = schema

    def parse(args: Any) -> Any:  # noqa: ANN401 - args are any JSON
        validated = model.model_validate(args)
        return with_secrets(to_jsonable_python(validated, bytes_mode="base64"), validated)

    return parse


__all__ = ["pydantic_parser", "with_secrets"]
