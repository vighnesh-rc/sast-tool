"""Class-specific taint values.

A `Taint` says, per vulnerability class, whether a value is

  * clean      -- not derived from attacker input (or never was),
  * live       -- attacker-controlled and dangerous for that class, or
  * sanitized  -- attacker-derived, but passed through a sanitizer whose
                  guarantee neutralizes that class. The sanitizer *kind*
                  (e.g. "numeric") is recorded, because whether a later
                  operation keeps the guarantee depends on the kind.

Values are immutable and cheap: `live` is a bitmask over TAINT_CLASSES,
`sanitized` is a (usually empty) tuple of `(kind, class_bits)` pairs, and
`origins` holds one source description per class (for finding messages).

Invariants (kept by every constructor below):
  * a class is never both live and sanitized -- live wins ("partially
    sanitized is not sanitized");
  * `sanitized` has no zero masks and at most one entry per kind; one
    class may still appear under several kinds (e.g. a join of a
    numeric- and a boolean-sanitized value). `preserve` then makes that
    class live again if *any* of those kinds is not kept (conservative).

Every operation here is per-class and monotone, so applying one to a joined
value equals joining the results of applying it to each part. The tracker
relies on that to evaluate expressions in a single left-to-right pass.
"""
from __future__ import annotations

from typing import NamedTuple

from sast.models import VulnClass
from sast.rules.sinks_sources import SQL_BOUND_KIND, SQL_BOUND_NEUTRALIZES, TAINT_CLASSES

CLASS_BIT: dict[VulnClass, int] = {c: 1 << i for i, c in enumerate(TAINT_CLASSES)}
CLASS_INDEX: dict[VulnClass, int] = {c: i for i, c in enumerate(TAINT_CLASSES)}
ALL_CLASSES: int = (1 << len(TAINT_CLASSES)) - 1
_N = len(TAINT_CLASSES)
_NO_ORIGINS: tuple[str | None, ...] = (None,) * _N


def class_mask(classes) -> int:
    mask = 0
    for c in classes:
        mask |= CLASS_BIT[c]
    return mask


class Taint(NamedTuple):
    live: int
    sanitized: tuple[tuple[str, int], ...]
    origins: tuple[str | None, ...]

    @property
    def is_clean(self) -> bool:
        return not self.live and not self.sanitized

    def sanitized_mask(self) -> int:
        mask = 0
        for _, bits in self.sanitized:
            mask |= bits
        return mask

    def is_live_for(self, vuln_class: VulnClass) -> bool:
        return bool(self.live & CLASS_BIT[vuln_class])

    def origin_for(self, vuln_class: VulnClass) -> str:
        return self.origins[CLASS_INDEX[vuln_class]] or "tainted value"

    def first_live_origin(self) -> str:
        for i in range(_N):
            if self.live & (1 << i) and self.origins[i]:
                return self.origins[i]  # type: ignore[return-value]
        return ""


CLEAN = Taint(0, (), _NO_ORIGINS)

_SQL_BOUND_MASK: int = class_mask(SQL_BOUND_NEUTRALIZES)


def source(desc: str) -> Taint:
    """A fresh attacker-controlled value: live for every class."""
    return Taint(ALL_CLASSES, (), (desc,) * _N)


def _normalize(live: int, sanitized: dict[str, int], origins: tuple[str | None, ...]) -> Taint:
    entries = tuple(sorted((k, b & ~live) for k, b in sanitized.items() if b & ~live))
    if not live and not entries:
        return CLEAN
    return Taint(live, entries, origins)


def join(a: Taint, b: Taint) -> Taint:
    """The value may be (or contain) either. Live wins over sanitized.

    Origins: for each class, prefer the origin of an operand in which the
    class is live (so a finding cites the input that actually reaches the
    sink unsanitized); otherwise the first known origin."""
    if b is CLEAN or b.is_clean:
        return a
    if a is CLEAN or a.is_clean:
        return b
    live = a.live | b.live
    merged: dict[str, int] = {}
    for k, bits in a.sanitized:
        merged[k] = merged.get(k, 0) | bits
    for k, bits in b.sanitized:
        merged[k] = merged.get(k, 0) | bits
    if a.origins == b.origins:
        origins = a.origins
    else:
        out: list[str | None] = []
        for i in range(_N):
            bit = 1 << i
            ao, bo = a.origins[i], b.origins[i]
            if a.live & bit and ao is not None:
                out.append(ao)
            elif b.live & bit and bo is not None:
                out.append(bo)
            else:
                out.append(ao if ao is not None else bo)
        origins = tuple(out)
    return _normalize(live, merged, origins)


def restore(t: Taint) -> Taint:
    """Sanitization is lost: every sanitized class becomes live again. Used
    for unknown calls and for arguments of known operations."""
    if not t.sanitized:
        return t
    return Taint(t.live | t.sanitized_mask(), (), t.origins)


def coerce(t: Taint, kind: str, neutralizes: int) -> Taint:
    """Apply a sanitizer of `kind`: the input is first restored (a sanitizer
    sees the raw value), then the classes in `neutralizes` move from live to
    sanitized-by-`kind`."""
    r = restore(t)
    if not r.live:
        return CLEAN
    removed = r.live & neutralizes
    return _normalize(r.live & ~neutralizes, {kind: removed} if removed else {}, r.origins)


def preserve(t: Taint, keeps_kind) -> Taint:
    """A known operation applied to `t`: each sanitized kind for which
    `keeps_kind(kind)` is false is restored to live."""
    if not t.sanitized:
        return t
    live = t.live
    kept: dict[str, int] = {}
    for kind, bits in t.sanitized:
        if keeps_kind(kind):
            kept[kind] = bits
        else:
            live |= bits
    return _normalize(live, kept, t.origins)


def bind_sql(t: Taint) -> Taint:
    """`t` is sent to a SQL library as a bound parameter (P1 phase 2B-2a).

    Like any sanitizer (`coerce`), the raw value is restored first: building a
    fragment is not an identity-preserving operation, so a numeric- or
    boolean-sanitized value loses that guarantee here. Then SQLI -- and only
    SQLI -- moves to sanitized-by-`sql-bound`; every other class stays live."""
    return coerce(t, SQL_BOUND_KIND, _SQL_BOUND_MASK)


def drop_kind(t: Taint, kind: str) -> Taint:
    """Restore the classes sanitized by `kind` only; other kinds are kept."""
    if not t.sanitized:
        return t
    return preserve(t, lambda k: k != kind)


def keep_only_kind(t: Taint, kind: str) -> Taint:
    """Restore every sanitized kind except `kind`."""
    if not t.sanitized:
        return t
    return preserve(t, lambda k: k == kind)


def map_origins(t: Taint, fn) -> Taint:
    """Rewrite every origin description (e.g. prefix "element of")."""
    if t.is_clean:
        return t
    return Taint(t.live, t.sanitized, tuple(fn(o) if o is not None else None for o in t.origins))
