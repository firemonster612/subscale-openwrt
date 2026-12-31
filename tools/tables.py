"""Read the repository's colon-separated, whitespace-delimited tables."""
from pathlib import Path


def table_rows(path, *, comments=True):
    for number, line in enumerate(Path(path).read_text().splitlines(), 1):
        row = line.split("#", 1)[0].strip() if comments else line
        if row:
            name, separator, fields = row.partition(":")
            yield number, name, separator, fields.split()


def read_table(path, *, strict=False):
    rows = {}
    for number, name, separator, fields in table_rows(path):
        if strict and not separator:
            raise ValueError(f"{path}:{number}: expected a colon after {name!r}")
        rows[name if strict else name.strip()] = fields
    return rows


def profile_names(path):
    # Budget and symbol proofs use the names of left-aligned profile rows.
    return [name for _, name, _, _ in table_rows(path, comments=False) if name[:1].isalnum()]
