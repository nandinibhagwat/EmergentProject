"""Small helpers for report wording."""


def plural(n: int, phrase: str) -> str:
    """'1 issue', '2 issues', '1 vulnerability', '3 vulnerabilities': the number and
    the phrase with its last word in the right form."""
    head, _, last = phrase.rpartition(" ")
    if n != 1:
        if last.endswith("y") and last[-2:-1] not in "aeiou":
            last = last[:-1] + "ies"
        elif last.endswith(("s", "x", "ch", "sh")):
            last += "es"
        else:
            last += "s"
    return f"{n} {head + ' ' if head else ''}{last}"
