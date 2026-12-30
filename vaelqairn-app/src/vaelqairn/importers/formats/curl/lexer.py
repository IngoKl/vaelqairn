"""Splitting a paste into curl commands: bash/POSIX quoting (single quotes, ``$'…'`` ANSI-C strings,
backslash continuations, also PowerShell's backtick ones) or Windows cmd quoting (``^"…^"``, ``^``
escapes and continuations), with commands separated by ``;``, ``&&``, pipes or newlines, and comments
and junk in between."""

from __future__ import annotations

import re
from bisect import bisect_right, insort
from dataclasses import dataclass


@dataclass
class _Command:
    words: list[str]
    start: int
    end: int


#: After a backslash: optional spaces and a newline make a line continuation.
_CONTINUATION = re.compile(r"[ \t]*\n")


class _PosixLexer:
    """Splits bash-quoted text into commands (lists of words)."""

    def __init__(self, text: str, start: int = 0, first_only: bool = False) -> None:
        self.text = text
        self.i = start
        self.first_only = first_only
        self.commands: list[_Command] = []
        self.words: list[str] = []
        self.word: list[str] | None = None
        self.cmd_start: int | None = None
        self.unterminated = False

    def _begin(self) -> list[str]:
        if self.word is None:
            self.word = []
        if self.cmd_start is None:
            self.cmd_start = self.i
        return self.word

    def _end_word(self) -> None:
        if self.word is not None:
            self.words.append("".join(self.word))
            self.word = None

    def _end_command(self) -> bool:
        """Finish the current command; True when the lexer should stop (``first_only``)."""
        self._end_word()
        if self.words:
            self.commands.append(_Command(self.words, self.cmd_start or 0, self.i))
        self.words, self.cmd_start = [], None
        return self.first_only and bool(self.commands)

    def run(self) -> tuple[list[_Command], bool]:
        t, n = self.text, len(self.text)
        while self.i < n:
            c = t[self.i]
            if c == "\\":
                # A line continuation, also with spaces after the backslash (a common copy-paste
                # artifact; bash would read "\ " as an escaped space and end the command there).
                cont = _CONTINUATION.match(t, self.i + 1)
                if cont:
                    self.i = cont.end()
                    continue
                if self.i + 1 < n:
                    self._begin().append(t[self.i + 1])
                    self.i += 2
                else:
                    self.i += 1
                continue
            if c == "`" and (cont := _CONTINUATION.match(t, self.i + 1)):
                # PowerShell's line continuation, for a curl.exe command typed there.
                self.i = cont.end()
                continue
            if c in " \t\r":
                self._end_word()
                self.i += 1
                continue
            if c == "\n" or c in ";&|":
                if self._end_command():
                    return self.commands, self.unterminated
                while self.i < n and t[self.i] in ";&|\n":
                    self.i += 1
                continue
            if c == "#" and self.word is None:  # a comment runs to the end of the line
                nl = t.find("\n", self.i)
                self.i = n if nl < 0 else nl
                continue
            if c == "'":
                self._single_quoted()
                continue
            if c == "$" and t.startswith("'", self.i + 1):
                self._ansi_c()
                continue
            if c == '"' or (c == "$" and t.startswith('"', self.i + 1)):
                self._double_quoted()
                continue
            self._begin().append(c)
            self.i += 1
        self._end_command()
        return self.commands, self.unterminated

    def _single_quoted(self) -> None:
        word = self._begin()
        end = self.text.find("'", self.i + 1)
        if end < 0:
            self.unterminated = True
            end = len(self.text)
        word.append(self.text[self.i + 1 : end])
        self.i = end + 1

    def _double_quoted(self) -> None:
        t, n = self.text, len(self.text)
        word = self._begin()
        self.i += 2 if t[self.i] == "$" else 1
        while self.i < n:
            c = t[self.i]
            if c == '"':
                self.i += 1
                return
            if c == "\\" and self.i + 1 < n and t[self.i + 1] in '$`"\\\n':
                if t[self.i + 1] != "\n":
                    word.append(t[self.i + 1])
                self.i += 2
                continue
            word.append(c)
            self.i += 1
        self.unterminated = True

    def _ansi_c(self) -> None:
        text, i, ok = decode_ansi_c(self.text, self.i + 2)
        self._begin().append(text)
        self.i = i
        if not ok:
            self.unterminated = True


_SIMPLE_ESCAPES = {
    "n": "\n",
    "t": "\t",
    "r": "\r",
    "a": "\a",
    "b": "\b",
    "f": "\f",
    "v": "\v",
    "e": "\x1b",
    "E": "\x1b",
    "\\": "\\",
    "'": "'",
    '"': '"',
    "?": "?",
}


#: Up to three octal digits after a backslash in a ``$'…'`` string.
_OCTAL = re.compile(r"[0-7]{1,3}")


def decode_ansi_c(text: str, i: int) -> tuple[str, int, bool]:
    """Decode a bash ``$'…'`` string starting after ``$'``: (value, index after it, terminated)."""
    out: list[str] = []
    # ``\xHH`` and octal escapes are bytes, as in bash: ``\303\251`` is UTF-8 for "é" (``printf %q``
    # writes non-ASCII text this way), so a run of them is decoded together.
    pending = bytearray()

    def flush() -> None:
        if pending:
            try:
                out.append(pending.decode("utf-8"))
            except UnicodeDecodeError:
                out.append(pending.decode("latin-1"))
            pending.clear()

    n = len(text)
    while i < n:
        c = text[i]
        e = text[i + 1] if c == "\\" and i + 1 < n else ""
        if e == "x" and (m := re.match(r"[0-9a-fA-F]{1,2}", text[i + 2 : i + 4])):
            pending.append(int(m.group(0), 16))
            i += 2 + len(m.group(0))
            continue
        if e and (m := _OCTAL.match(text, i + 1)):
            pending.append(int(m.group(0), 8) & 0xFF)
            i += 1 + len(m.group(0))
            continue
        flush()
        if c == "'":
            return _join_surrogates("".join(out)), i + 1, True
        if not e:
            out.append(c)
            i += 1
        elif e in _SIMPLE_ESCAPES:
            out.append(_SIMPLE_ESCAPES[e])
            i += 2
        elif e in "uU" and (m := re.match(rf"[0-9a-fA-F]{{1,{4 if e == 'u' else 8}}}", text[i + 2 : i + 10])):
            out.append(chr(min(int(m.group(0), 16), 0x10FFFF)))
            i += 2 + len(m.group(0))
        elif e == "c" and i + 2 < n:
            out.append(chr(ord(text[i + 2]) & 0x1F))
            i += 3
        else:
            out.append("\\" + e)
            i += 2
    flush()
    return _join_surrogates("".join(out)), i, False


def _join_surrogates(s: str) -> str:
    """``\\uD83D\\uDE00`` pairs (as some tools write them) become one character."""
    if not any("\ud800" <= ch <= "\udfff" for ch in s):
        return s
    try:
        return s.encode("utf-16", "surrogatepass").decode("utf-16")
    except UnicodeDecodeError:
        return s


def _split_cmd_lines(text: str, start: int = 0, first_only: bool = False) -> list[tuple[str, int, int]]:
    """Phase 1 of Windows cmd parsing: ``^`` escapes and continuations, command separators.

    Returns the command lines as the program would receive them, with their offsets."""
    out: list[tuple[str, int, int]] = []
    buf: list[str] = []
    in_quote = False
    cmd_start: int | None = None
    i, n = start, len(text)

    def finish(pos: int) -> bool:
        nonlocal buf, cmd_start
        line = "".join(buf)
        if line.strip():
            out.append((line, cmd_start or 0, pos))
        buf, cmd_start = [], None
        return first_only and bool(out)

    while i < n:
        c = text[i]
        if cmd_start is None:
            if c in " \t\r\n":
                i += 1
                continue
            rest = text[i : i + 4].lower()
            if c == "#" or rest.startswith("::") or rest in {"rem ", "rem\t"}:
                nl = text.find("\n", i)
                i = n if nl < 0 else nl + 1
                continue
            cmd_start = i
        if c == "\n":
            in_quote = False
            if finish(i):
                return out
            i += 1
            continue
        if in_quote:
            buf.append(c)
            if c == '"':
                in_quote = False
            i += 1
            continue
        if c == "^":
            if i + 1 >= n:
                i += 1
                continue
            nxt = text[i + 1]
            if nxt == "\n" or (nxt == "\r" and text.startswith("\n", i + 2)):
                i += 2 if nxt == "\n" else 3
                if i < n and text[i] == "\n":  # "^" + two newlines: a literal newline
                    buf.append("\n")
                    i += 1
                continue
            buf.append(nxt)
            i += 2
            continue
        if c == '"':
            in_quote = True
            buf.append(c)
            i += 1
            continue
        if c in "&|":
            if finish(i):
                return out
            while i < n and text[i] in "&|":
                i += 1
            continue
        if c != "\r":
            buf.append(c)
        i += 1
    finish(n)
    return out


def _split_cmd_args(line: str, halve_backslashes: bool) -> list[str]:
    """Phase 2: the Microsoft C runtime's argument splitting (``\\"``, ``""``, backslash runs).

    ``halve_backslashes``: Chrome's cmd format doubles every backslash inside ``^"…^"``; undo it."""
    args: list[str] = []
    cur: list[str] | None = None
    in_quote = False
    i, n = 0, len(line)
    while i < n:
        c = line[i]
        if c == "\\":
            j = i
            while j < n and line[j] == "\\":
                j += 1
            count = j - i
            cur = cur if cur is not None else []
            if j < n and line[j] == '"':
                cur.append("\\" * (count // 2))
                if count % 2:
                    cur.append('"')
                    j += 1
            else:
                cur.append("\\" * ((count + 1) // 2 if halve_backslashes and in_quote else count))
            i = j
            continue
        if c == '"':
            cur = cur if cur is not None else []
            if in_quote and line.startswith('"', i + 1):
                cur.append('"')
                i += 2
                continue
            in_quote = not in_quote
            i += 1
            continue
        if c in " \t" and not in_quote:
            if cur is not None:
                args.append("".join(cur))
                cur = None
            i += 1
            continue
        cur = cur if cur is not None else []
        cur.append(c)
        i += 1
    if cur is not None:
        args.append("".join(cur))
    return args


#: A quote as a shell sees it: cmd's escaped ``^"``, or a plain ``"`` or ``'``.
_QUOTE = re.compile(r"""\^?["']""")
#: A doubled quote inside a quoted word, cmd's escape for ``"``.
_CMD_DOUBLED_QUOTE = re.compile(r'"[^"\s]*""[^"\s]')


def _looks_like_cmd(text: str) -> bool:
    """Windows cmd quoting (Chrome/Firefox "Copy as cURL (cmd)")."""
    if '^"' in text:
        # Chrome's cmd format quotes every argument as ^"…^". A bash paste can hold ^" too (a caret
        # that ends a JSON string), so the command's first quote decides.
        curl = _CURL_LINE.search(text)
        first = _QUOTE.search(text, curl.end()) if curl else None
        if first is None or first.group(0) == '^"':
            return True
    # Older one-line cmd copies escape a quote by doubling it inside a word ("{""message"":""Hi""}");
    # bash would write \" or use single quotes, and its empty string "" stands alone.
    if "'" not in text and '\\"' not in text and _CMD_DOUBLED_QUOTE.search(text):
        return True
    caret_lines = len(re.findall(r"\^[ \t]*\r?\n", text))
    backslash_lines = len(re.findall(r"\\[ \t]*\r?\n", text))
    return caret_lines > 0 and caret_lines >= backslash_lines


_CURL_WORD = re.compile(r"^(?:.*[\\/])?curl(?:\.exe)?$", re.IGNORECASE)
#: A line that starts with curl (after an optional shell prompt such as "$ ").
_CURL_LINE = re.compile(r"(?im)^[ \t]*(?:[$>][ \t]*)?(?P<curl>(?:\S*[\\/])?curl(?:\.exe)?)(?=[ \t]|$)")


def _is_curl(words: list[str]) -> bool:
    return bool(words) and bool(_CURL_WORD.match(words[0]))


def split_commands(text: str) -> list[list[str]]:
    """Every curl command in ``text`` as a list of words (``curl`` first), in order of appearance.

    Lexing starts at every line that begins with curl (and continues with commands after ``;`` /
    ``&&`` on the same line), so junk with an unbalanced quote between commands can't swallow
    them. A full pass then adds curl commands that don't start a line (``echo hi; curl …``)."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    cmd_mode = _looks_like_cmd(text)
    halve = '^"' in text

    def lex(start: int, first_only: bool) -> list[_Command]:
        if cmd_mode:
            lines = _split_cmd_lines(text, start, first_only)
            return [_Command(_split_cmd_args(line, halve), s, e) for line, s, e in lines]
        return _PosixLexer(text, start, first_only).run()[0]

    found: list[_Command] = []

    # ``found`` is kept in order and nothing in it overlaps, so only the neighbors of a place can.
    def inside(pos: int) -> bool:
        i = bisect_right(found, pos, key=lambda f: f.start)
        return i > 0 and pos < max(found[i - 1].end, found[i - 1].start + 1)

    def overlaps(c: _Command) -> bool:
        i = bisect_right(found, c.start, key=lambda f: f.start)
        return inside(c.start) or (i < len(found) and found[i].start < c.end)

    def add(c: _Command) -> None:
        insort(found, c, key=lambda f: f.start)

    for m in _CURL_LINE.finditer(text):
        pos = m.start("curl")
        if inside(pos):
            continue  # inside a command found already (e.g. a multi-line body)
        while True:
            cmds = lex(pos, True)
            if not cmds:
                break
            cmd = cmds[0]
            if _is_curl(cmd.words) and not overlaps(cmd):
                add(cmd)
            nl = text.find("\n", cmd.end)
            rest = text[cmd.end : nl if nl >= 0 else len(text)]
            follow = rest.lstrip(" \t;&|")
            if not follow.strip():
                break
            nxt = cmd.end + len(rest) - len(follow)
            if nxt <= pos:
                break
            pos = nxt
    for cmd in lex(0, False):
        if _is_curl(cmd.words) and not overlaps(cmd):
            add(cmd)
    return [c.words for c in found]
