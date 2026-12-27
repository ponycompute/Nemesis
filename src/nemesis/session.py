"""The operator's side of a running engagement.

The engine tells a :class:`Session` what happens and asks it for the operator's
decisions. The base class is silent and is what the plain CLI, the MCP server and
library callers use. :class:`JsonSession` speaks JSON lines over stdin and stdout, so a
user interface can show a run live and let the operator take part in it.

What an operator says during a run can steer it only within the approved scope: it is
shown to the models that pick from the permitted checks, and it never becomes a command.

Every event is an object with a ``type``. The program reading them must ignore types and
fields it does not know:

==================  ==================================================================
``scope``           The approved RoE and the settings. Always first.
``confirm``         A question the run waits on. ``kind`` is ``authorization``,
                    ``exploitation``, or ``checks`` for checks the operator asked for.
``agent_started``   ``agent`` begins its phase. ``reason`` is the planner's, if any.
``thinking``        ``agent`` waits for its model.
``command_started`` A command that passed the intensity gate goes to the scope gate.
``command_finished`` Its ``outcome``, or why it was refused.
``finding``         Evidence that a command produced, rated by that evidence.
``message``         Text from ``agent``, written by a model unless it is a dry run.
``agent_finished``  ``agent`` is done.
``done``            The paths of the saved report and record.
==================  ==================================================================

It accepts ``{"type": "answer", "yes": true}``, ``{"type": "message", "text": "..."}``
and ``{"type": "finish"}``, which skips the remaining checks and writes the report.
"""

from __future__ import annotations

import json
import queue
import threading
from collections.abc import Iterator
from typing import IO, Any

PROTOCOL = 1


class Session:
    """No operator interface: nothing is shown and nobody can step in."""

    def emit(self, type: str, **fields: Any) -> None:
        """Report something that happened."""

    def confirm(self, kind: str, text: str) -> bool:
        """Ask for a decision. The RoE has already authorized what is asked about."""
        return True

    @property
    def finishing(self) -> bool:
        """The operator wants the report now, without the remaining checks."""
        return False

    def take_messages(self) -> list[str]:
        """What the operator has said since the last call."""
        return []


class JsonSession(Session):
    """Events out and operator input in, as one JSON object per line."""

    def __init__(self, source: IO[str], sink: IO[str], assume_yes: bool = False):
        self._sink = sink
        self._assume_yes = assume_yes
        self._answers: queue.Queue[bool] = queue.Queue()
        self._messages: queue.Queue[str | None] = queue.Queue()
        self._finish = threading.Event()
        self._closed = threading.Event()
        threading.Thread(target=self._read, args=(source,), daemon=True).start()

    def emit(self, type: str, **fields: Any) -> None:
        # ASCII only, so the reader's encoding does not matter.
        self._sink.write(json.dumps({"type": type, **fields}) + "\n")
        self._sink.flush()

    def confirm(self, kind: str, text: str) -> bool:
        if self._assume_yes:
            return True
        while not self._answers.empty():  # given before the question was asked
            self._answers.get()
        if self._closed.is_set():
            return False
        self.emit("confirm", kind=kind, text=text)
        return self._answers.get()

    @property
    def finishing(self) -> bool:
        return self._finish.is_set()

    def take_messages(self) -> list[str]:
        taken = []
        while not self._messages.empty():
            text = self._messages.get()
            if text is None:
                self._messages.put(None)
                break
            taken.append(text)
        return taken

    def messages(self) -> Iterator[str]:
        """Every further message, until the operator's side closes."""
        while (text := self._messages.get()) is not None:
            yield text

    def _read(self, source: IO[str]) -> None:
        for line in source:
            try:
                data = json.loads(line)
            except ValueError:
                continue
            if not isinstance(data, dict):
                continue
            match data.get("type"):
                case "answer":
                    self._answers.put(data.get("yes") is True)
                case "message" if isinstance(data.get("text"), str) and data["text"].strip():
                    self._messages.put(data["text"].strip())
                case "finish":
                    self._finish.set()
        # Nobody is watching any more, so nothing further may be approved or started.
        self._closed.set()
        self._answers.put(False)
        self._messages.put(None)
        if not self._assume_yes:
            self._finish.set()
