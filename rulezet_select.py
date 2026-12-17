"""Interactive terminal selection for rulezet-scripts, loaded only by --select."""

from __future__ import annotations

import unicodedata
from contextlib import suppress
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from rulezet import RuleEntry

try:
    import curses
except ImportError:
    curses = None


def _wrap(line: str, width: int):
    """Yield display fragments fitting the given cell width, including blank lines."""
    start = used = 0
    for index, char in enumerate(line):
        size = 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1
        if used + size > width:
            yield line[start:index]
            start, used = index, 0
        used += size
    yield line[start:]


def _move(key: int, position: int, step: int, end: int) -> int:
    """Apply navigation keys within the current list or preview bounds."""
    offsets = {
        curses.KEY_UP: -1,
        curses.KEY_DOWN: 1,
        curses.KEY_PPAGE: -step,
        curses.KEY_NPAGE: step,
        curses.KEY_HOME: -end,
        curses.KEY_END: end,
    }
    return min(end, max(0, position + offsets.get(key, 0)))


@dataclass
class _Browser:
    """Preserve the cursor and checked rows while a source preview is open."""

    rules: list[RuleEntry]
    checked: set[int] = field(default_factory=set)
    cursor: int = 0
    top: int = 0
    scroll: int | None = None

    def _row(self, index: int) -> str:
        """Prefix a shared result label with its current check mark."""
        mark = "x" if index in self.checked else " "
        return f"[{mark}] {index + 1}. {self.rules[index].label}"

    def _draw(self, window, height: int, width: int, preview: list[str]) -> None:
        """Render visible rows, leaving the last terminal column free of wrapping."""
        window.erase()
        if height < 3 or width < 3:
            window.refresh()
            return
        visible = height - 2
        status = f"{self.cursor + 1}/{len(self.rules)}  |  {len(self.checked)} selected"
        if self.scroll is None:
            header = f"Rulezet  |  {status}"
            footer = "Up/Down Move   Enter View   Space Toggle   Esc Save & exit"
            if width < len(footer):
                footer = "Esc Save   Space Toggle   Enter View"
            self.top = max(0, min(self.top, self.cursor, len(self.rules) - visible))
            self.top = max(self.top, self.cursor - visible + 1)
            for index in range(self.top, min(self.top + visible, len(self.rules))):
                active = index == self.cursor
                label = ("> " if active else "  ") + self._row(index)
                style = curses.A_REVERSE if active else curses.A_NORMAL
                window.addstr(index - self.top + 1, 0, next(_wrap(label, width)), style)
        else:
            mark = "x" if self.cursor in self.checked else " "
            header = f"[{mark}] Preview  |  {status}  |  Line {self.scroll + 1}/{len(preview)}"
            footer = "Up/Down Scroll   Space Toggle   Esc Back"
            if width < len(footer):
                footer = "Esc Back   Space Toggle"
            for index, line in enumerate(preview[self.scroll : self.scroll + visible], 1):
                window.addstr(index, 0, line)
        window.addstr(0, 0, header[:width], curses.A_BOLD)
        window.addstr(height - 1, 0, footer[:width], curses.A_REVERSE)
        window.refresh()

    def _preview(self, width: int) -> list[str]:
        """Wrap the complete label and source when entering a preview or resizing."""
        rule = self.rules[self.cursor]
        lines = [f"{self.cursor + 1}. {rule.label}", "", *rule.content.splitlines()]
        return [
            part
            for line in lines
            for part in _wrap(
                "".join(c if c.isprintable() else " " for c in line.expandtabs(4)), max(2, width)
            )
        ]

    def run(self, window) -> list[RuleEntry]:
        """Handle keys until Esc in the list returns checked rules in search order."""
        preview = []
        prior_width = 0
        while True:
            height, columns = window.getmaxyx()
            visible, width = max(1, height - 2), columns - 1
            if self.scroll is not None:
                if width != prior_width:
                    preview = self._preview(width)
                    prior_width = width
                self.scroll = min(self.scroll, max(0, len(preview) - visible))
            self._draw(window, height, width, preview)
            key = window.getch()
            if key == -1:
                raise ValueError("Terminal input closed before selection was finished")
            if key == 27:
                if self.scroll is None:
                    return [self.rules[index] for index in sorted(self.checked)]
                self.scroll = None
            elif key == ord(" "):
                self.checked.symmetric_difference_update({self.cursor})
            elif self.scroll is not None:
                self.scroll = _move(key, self.scroll, visible, max(0, len(preview) - visible))
            elif key in (10, 13, curses.KEY_ENTER):
                self.scroll, prior_width = 0, None
            else:
                self.cursor = _move(key, self.cursor, visible, len(self.rules) - 1)


def select_rules(rules: list[RuleEntry]) -> list[RuleEntry]:
    """Open the terminal selector and restore the terminal even on interruption."""
    if not rules:
        return []
    if curses is None:
        raise ValueError("--select requires Python curses support")

    def browse(window):
        """Use terminal defaults for colors and a short delay for standalone Esc."""
        with suppress(curses.error):
            curses.curs_set(0)
        curses.set_escdelay(100)
        return _Browser(rules).run(window)

    try:
        return curses.wrapper(browse)
    except curses.error as error:
        raise ValueError(f"Unable to use this terminal for --select: {error}") from error
