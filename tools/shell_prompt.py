"""Корневое приглашение новых сборок и чтение старых журналов."""
import re

ROOT_PROMPT_REGEX = r"(?<![\w-])(?:qah|cos):/[$](?=[ \t]|$)"
ROOT_PROMPT_EXPECT = "re:" + ROOT_PROMPT_REGEX
_ROOT_PROMPT = re.compile(ROOT_PROMPT_REGEX)


def starts_root_prompt(line):
    """Совпадение только в начале уже очищенной от ANSI строки."""
    return _ROOT_PROMPT.match(line) is not None


def root_prompt_after(expected, *, at_line_start=False):
    """Ищет новое приглашение после результата команды, не перед ним."""
    body = expected[3:] if expected.startswith("re:") else re.escape(expected)
    anchor = "^" if at_line_start else ""
    return "re:(?:" + body + r")[\s\S]*" + anchor + ROOT_PROMPT_REGEX
