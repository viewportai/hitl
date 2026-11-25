"""``hitl.sqlite(path)`` and ``from viewportai.hitl.sqlite import SqliteStore`` both work: the factory submodules
(``sqlite``, ``postgres``, ``cli``, ``slack``, ``webhook``, ``web``) are modules you can call. Whichever is touched
first, the package attribute and the module stay one object."""

from __future__ import annotations

import sys
import types
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable


class _CallableModule(types.ModuleType):
    __factory__: Callable[..., Any]

    def __call__(self, *args: Any, **kwargs: Any) -> Any:  # noqa: ANN401 - delegates to the factory
        return self.__factory__(*args, **kwargs)


def callable_module(name: str, factory: Callable[..., Any]) -> None:
    """Make module ``name`` callable as ``factory``."""
    module = sys.modules[name]
    module.__class__ = _CallableModule
    module.__factory__ = factory  # type: ignore[attr-defined]


__all__ = ["callable_module"]
