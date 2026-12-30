"""Splits a shell line into the simple commands it would run.

It reads Bash and PowerShell well enough to find the program and its arguments behind pipes, `&&`,
`$(...)`, `bash -c`, `sudo`, variables and here-documents. It is not a full shell. When a line hides
what it runs, the result is marked `unclear`, and the policy asks a person.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish"}
POWERSHELLS = {"powershell", "pwsh"}
RUNNERS = {"python", "python3", "py", "node", "ruby", "perl", "php", "deno", "bun"}
#: Programs that run the rest of their line, and their options that take a value.
WRAPPERS: dict[str, set[str]] = {
    "sudo": {"-u", "-g", "-h", "-p", "-C", "-r", "-t"}, "doas": {"-u"}, "env": {"-u", "-C", "-S"}, "time": set(),
    "nohup": set(), "exec": set(), "command": set(), "builtin": set(), "stdbuf": {"-i", "-o", "-e"}, "nice": {"-n"},
    "ionice": {"-c", "-n"}, "setsid": set(), "watch": {"-n", "-d"}, "xargs": {"-n", "-I", "-P", "-L", "-d", "-a", "-s"},
    "timeout": {"-k", "-s"}, "start-process": set(), "caffeinate": set(), "winpty": set(), "call": set(), "&": set(), ".": set(),
    "if": set(), "then": set(), "else": set(), "elif": set(), "do": set(), "while": set(), "until": set(), "!": set(), "{": set(),
    "aws-vault": set(), "op": set(), "doppler": set(), "chamber": set(), "sshpass": {"-p", "-f", "-d", "-P"},
}  # fmt: skip


@dataclass
class Command:
    """One program and its arguments."""

    argv: list[str]
    piped_from: str = ""  # the program on the left of a pipe
    piped_words: list[str] = field(default_factory=list)  # and its arguments
    piped_text: str = ""  # the text that comes through the pipe, when the line itself holds it
    typed: str = ""  # text the program is given to read: a here-document, or known text from a pipe
    unclear: bool = False
    code: str = ""  # program text handed to an interpreter, such as python -c "..."

    @property
    def program(self) -> str:
        name = re.split(r"[\\/]", self.argv[0])[-1].lower() if self.argv else ""
        return re.sub(r"\.(exe|cmd|bat|ps1|com)$", "", name) if not name.startswith(".") else name


@dataclass
class _Word:
    text: str = ""
    seen: bool = False


@dataclass
class _Parse:
    commands: list[Command] = field(default_factory=list)
    inner: list[str] = field(default_factory=list)  # text of $(...) and `...`


#: A longer line is not read. A person is asked instead, because reading it could take so long that the agent goes on without an answer.
LONGEST = 60_000
#: Letters that mean nothing special to a shell. Reading them in one piece keeps long lines fast.
_PLAIN = re.compile(r"[^\s'\"`$\\<>@#;|&(){}]+")
_HEREDOC = re.compile(r"<<(-?)\s*(['\"]?)([A-Za-z_][\w.]*)\2")


def _take_heredocs(text: str, bodies: dict[int, str]) -> str:
    """Move here-document bodies to `bodies`, leaving a marker so they can be matched to their command."""
    lines, out, i = text.split("\n"), [], 0
    while i < len(lines):
        line = lines[i]
        i += 1

        def take(match: re.Match[str]) -> str:
            nonlocal i
            body = []
            while i < len(lines) and lines[i].strip("\t " if match.group(1) else "\r") != match.group(3):
                body.append(lines[i])
                i += 1
            i += 1
            bodies[len(bodies)] = "\n".join(body)
            return f" \x00HEREDOC{len(bodies) - 1}\x00 "

        out.append(line if "<<<" in line else _HEREDOC.sub(take, line))
    return "\n".join(out)


def _matching(text: str, start: int, open: str, close: str) -> int:
    """The index just after the bracket that closes the one before `start`."""
    depth, i, quote = 1, start, ""
    while i < len(text):
        ch = text[i]
        if ch == "\\" and quote != "'":
            i += 2
            continue
        if quote:
            quote = "" if ch == quote else quote
        elif ch in "'\"":
            quote = ch
        elif ch == open:
            depth += 1
        elif ch == close:
            depth -= 1
            if not depth:
                return i + 1
        i += 1
    return len(text)


def _scan(text: str, windows: bool) -> _Parse:
    result, words, word = _Parse(), [], _Word()
    left, escape = Command([]), "`" if windows else "\\"
    i, n = 0, len(text)

    def end_word() -> None:
        nonlocal word
        if word.seen:
            words.append(word.text)
        word = _Word()

    def end_command(pipe: bool = False) -> None:
        nonlocal words, left
        end_word()
        command = Command(words, left.program, left.argv[1:]) if words else None
        if command:
            result.commands.append(command)
        left = command if pipe and command else Command([])
        words = []

    def substitution(i: int) -> int:
        """Handle $( ... ) starting at i; returns the index after it."""
        end = _matching(text, i + 2, "(", ")")
        result.inner.append(text[i + 2 : end - 1])
        word.text += "$(...)"
        word.seen = True
        return end

    while i < n:
        ch = text[i]
        if ch == escape and i + 1 < n:
            if text[i + 1] in "\r\n":  # a line continued on the next one
                i += 3 if text[i + 1 : i + 3] == "\r\n" else 2
                continue
            word.text += text[i + 1]
            word.seen = True
            i += 2
        elif ch == "'":
            end = text.find("'", i + 1)
            end = n if end < 0 else end
            word.text += text[i + 1 : end]
            word.seen = True
            i = end + 1
        elif ch == '"':
            word.seen = True
            i += 1
            while i < n and text[i] != '"':
                if text[i] == escape and i + 1 < n and (windows or text[i + 1] in '"\\$`\n'):
                    word.text += "" if text[i + 1] == "\n" else text[i + 1]
                    i += 2
                elif text.startswith("$(", i):
                    i = substitution(i)
                elif text[i] == "`" and not windows:
                    end = text.find("`", i + 1)
                    end = n if end < 0 else end
                    result.inner.append(text[i + 1 : end])
                    word.text += "$(...)"
                    i = end + 1
                else:
                    word.text += text[i]
                    i += 1
            i += 1
        elif text.startswith("$(", i) or (windows and text.startswith("@(", i)):
            i = substitution(i)
        elif text.startswith(("<(", ">("), i):
            end = _matching(text, i + 2, "(", ")")
            result.inner.append(text[i + 2 : end - 1])
            words.append("<(...)")
            i = end
        elif ch == "`" and not windows:
            end = text.find("`", i + 1)
            end = n if end < 0 else end
            result.inner.append(text[i + 1 : end])
            word.text += "$(...)"
            word.seen = True
            i = end + 1
        elif ch == "#" and not word.seen:
            end = text.find("\n", i)
            i = n if end < 0 else end
        elif ch in ";\n\r":
            end_command()
            i += 1
        elif ch == "|":
            end_command(pipe=not text.startswith("||", i))
            i += 2 if text[i : i + 2] in ("||", "|&") else 1
        elif ch == "&":
            if text.startswith("&&", i):
                end_command()
                i += 2
            elif text.startswith("&>", i) or (word.text and word.text[-1] in "<>") or (words and words[-1][-1:] in "<>" and words[-1]):
                word.text += ch  # 2>&1 and &>file are redirections
                word.seen = True
                i += 1
            elif windows and not words and not word.seen:
                i += 1  # PowerShell's call operator
            else:
                end_command()
                i += 1
        elif plain := _PLAIN.match(text, i):
            word.text += plain.group()
            word.seen = True
            i = plain.end()
        elif ch in "()" or (ch in "{}" and not word.seen):
            end_command()
            i += 1
        elif ch.isspace():
            end_word()
            i += 1
        else:
            word.text += ch
            word.seen = True
            i += 1
    end_command()
    return result


_ASSIGN = re.compile(r"^(?:\$env:|\$)?([A-Za-z_]\w*)=(.*)$", re.S)
_VARIABLE = re.compile(r"\$(?:env:)?(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))")


class _Room:
    """How much text one review may still read. Variables and nested commands can make a short line grow without end."""

    def __init__(self, left: int) -> None:
        self.left = left
        self.bodies: dict[int, str] = {}  # here-documents. A command inside another one can use those of the whole line

    def take(self, size: int) -> bool:
        self.left -= size
        return self.left >= 0


def commands(text: str, windows: bool = False, depth: int = 0, room: _Room | None = None) -> list[Command]:
    """Every simple command in the text, including those inside other commands."""
    unread = [Command(["?"], unclear=True)]
    if depth > 6:
        return unread
    room = room or _Room(8 * min(len(text), LONGEST) + 10_000)
    if depth and not room.take(len(text)):
        return unread
    text = re.sub(r"\$\((?:which|command\s+-v)\s+([\w.-]+)\)|`(?:which|command\s+-v)\s+([\w.-]+)`", lambda m: m.group(1) or m.group(2), text)
    bodies = room.bodies
    text = _take_heredocs(text, bodies)
    if len(text) > LONGEST:
        return unread
    parsed = _scan(text, windows)
    known: dict[str, str] = {}
    aliases: dict[str, str] = {}
    written: dict[str, str] = {}  # files this same line writes and may run later
    found: list[Command] = []

    def one(found: re.Match[str]) -> str:
        value = known.get(found.group(1) or found.group(2))
        return found.group(0) if value is None or not room.take(len(value)) else value

    def fill(value: str) -> str:
        return _VARIABLE.sub(one, value) if "$" in value else value

    for command in parsed.commands:
        body = ""
        argv = []
        for word in command.argv:
            marker = re.fullmatch(r"\x00HEREDOC(\d+)\x00", word)
            if marker:
                body = bodies.get(int(marker.group(1)), "")
            else:
                argv.append(word)
        # NAME=value words before the program, and PowerShell's $name = value
        if windows and len(argv) >= 3 and argv[1] == "=" and argv[0].startswith("$"):
            known[re.sub(r"^\$(env:)?", "", argv[0])] = fill(argv[2])
            argv = argv[2:]
        while argv and argv[0].lower() in ("export", "set", "local", "declare", "readonly") and len(argv) > 1 and "=" in argv[1]:
            argv = argv[1:]
        while argv and (assign := _ASSIGN.match(argv[0])):
            known[assign.group(1)] = fill(assign.group(2))
            argv = argv[1:]
        if not argv:
            continue
        if argv[0] == "alias":
            aliases.update(a.split("=", 1) for a in argv[1:] if "=" in a)
        elif argv[0].lower() in ("set-alias", "new-alias", "sal", "nal") and len(names := [a for a in argv[1:] if not a.startswith("-")]) > 1:
            aliases[names[0]] = names[1]
        elif argv[0] in aliases and room.take(len(aliases[argv[0]])):
            argv = [*aliases[argv[0]].split(), *argv[1:]]
        # A variable can hold a whole command, so split what it held. A quoted path keeps its spaces.
        first = fill(argv[0])
        argv = ((first.split() or [first]) if first != argv[0] else [first]) + [fill(a) for a in argv[1:]]
        if body and any(">" in a for a in argv) or (body and argv[0] == "tee"):
            written.update((re.sub(r"^\d?>+", "", a), body) for a in argv[1:])
        step = Command(argv, command.piped_from, [fill(w) for w in command.piped_words])
        for word in command.piped_words:
            if marker := re.fullmatch(r"\x00HEREDOC(\d+)\x00", word):
                step.piped_text = bodies.get(int(marker.group(1)), "")
        if step.piped_from in ("echo", "printf", "write-output"):
            step.piped_text = " ".join(w for w in step.piped_words if not re.fullmatch(r"-[neE]+", w)).replace("\\n", "\n")
        if argv[0].removeprefix("./") in written:  # ./x.sh
            argv, step.argv = ["bash"], ["bash"]
            body = body or written.get(command.argv[0], "") or written.get(command.argv[0].removeprefix("./"), "")
        body = body or next((written[a] for a in argv[1:] if a in written and command.program not in ("cat", "tee", "chmod")), "")
        found += _unwrap(step, body, windows, depth, room)
    for inner in parsed.inner:
        found += commands(fill(inner), windows, depth + 1, room)
    return found if room.left >= 0 else found + unread


def _unwrap(command: Command, body: str, windows: bool, depth: int, room: _Room) -> list[Command]:
    """Look inside sudo, env, bash -c, eval and friends."""
    argv = command.argv
    while argv:
        command = Command(argv, command.piped_from, command.piped_words, command.piped_text)
        name = command.program
        if name not in WRAPPERS:
            break
        rest, takes = argv[1:], WRAPPERS[name]
        if name in ("aws-vault", "op", "doppler", "chamber"):
            if "--" not in rest:
                break
            rest = rest[rest.index("--") + 1 :]
        while rest and (rest[0].startswith("-") or (name == "env" and "=" in rest[0]) or (name == "timeout" and re.match(r"^[\d.]+[smhd]?$", rest[0]))):
            rest = rest[2:] if rest[0] in takes and len(rest) > 1 else rest[1:]
        while rest and _ASSIGN.match(rest[0]):
            rest = rest[1:]
        if not rest:
            return []
        argv = rest
    if not argv:
        return []
    name, rest = command.program, argv[1:]
    command.typed = body or command.piped_text

    if name in ("eval", "invoke-expression", "iex"):
        return commands(" ".join(rest), windows, depth + 1, room) if rest else [Command(argv, command.piped_from, unclear=True)]
    if name in SHELLS or name in POWERSHELLS or name == "cmd":
        is_windows = name in POWERSHELLS
        for i, option in enumerate(rest):
            low = option.lower()
            if name in SHELLS and "c" in option and re.fullmatch(r"-[a-z]+", option):
                if rest[i + 1 : i + 2] == ["$(...)"]:  # sh -c "$(curl ...)" runs text that nobody has seen
                    return [Command(argv, command.piped_from, unclear=True)]
                return commands(rest[i + 1], False, depth + 1, room) if i + 1 < len(rest) else [command]
            if is_windows and low in ("-command", "-c", "/c", "-comman", "-comm", "-com"):
                return commands(" ".join(rest[i + 1 :]), True, depth + 1, room)
            if is_windows and re.fullmatch(r"-e(nc|ncodedcommand|c)?", low):
                return [Command(argv, command.piped_from, unclear=True)]
            if name == "cmd" and low in ("/c", "/k"):
                return commands(" ".join(rest[i + 1 :]), True, depth + 1, room)
        if body:
            return commands(body, is_windows, depth + 1, room)
        script = next((a for a in rest if not a.startswith("-")), "")
        if script == "<(...)":
            return [Command(argv, command.piped_from, unclear=True)]
        if command.piped_from and not script:  # the shell runs whatever comes through the pipe
            if command.piped_text:
                return commands(command.piped_text, is_windows, depth + 1, room)
            if command.piped_from == "cat" and len(command.piped_words) == 1:
                return [Command([argv[0], command.piped_words[0]])]
            return [Command(argv, command.piped_from, unclear=True)]
    if name in RUNNERS or re.fullmatch(r"python[\d.]+", name):
        if "-m" in rest[:3] and rest[rest.index("-m") + 1 :]:  # python -m awscli is the same as aws
            return _unwrap(Command(rest[rest.index("-m") + 1 :]), body, windows, depth, room)
        for i, option in enumerate(rest):
            if option in ("-c", "-e", "--eval", "-r", "-p", "--print") and i + 1 < len(rest):
                command.code = rest[i + 1]
                break
        command.code = command.code or body
        if command.piped_from and not command.code and not [a for a in rest if a != "-"]:
            command.code = command.piped_text
            command.unclear = not command.code
    return [command]
