"""Classify static Mocha resource intersections. No status conveys access rights."""
from dataclasses import dataclass

PAGE = 4096
LIMIT = 1 << 32


@dataclass(frozen=True)
class Span:
    start: int
    length: int

    def __post_init__(self):
        if not (0 <= self.start < LIMIT and 0 < self.length <= LIMIT - self.start):
            raise ValueError('expected nonempty 32-bit physical interval')

    @property
    def end(self):
        return self.start + self.length

    def pages(self):
        lo = self.start & -PAGE
        hi = (self.end + PAGE - 1) & -PAGE
        return Span(lo, hi - lo)

    def intersection(self, other):
        lo = max(self.start, other.start)
        hi = min(self.end, other.end)
        return Span(lo, hi - lo) if lo < hi else None

    def pair(self):
        return [hex(self.start), hex(self.end)]


@dataclass(frozen=True)
class Claim:
    source: str
    kind: str
    span: Span


def review(proposal, claims):
    """Record byte overlaps separately from disjoint bytes on the same 4 KiB page."""
    by_byte, page_only, intersections = [], [], []
    for claim in claims:
        cut = proposal.intersection(claim.span)
        if cut is not None:
            by_byte.append({'source': claim.source, 'kind': claim.kind, 'intersection': cut.pair()})
            intersections.append((cut.start, cut.end))
        else:
            page = proposal.pages().intersection(claim.span.pages())
            if page is not None:
                page_only.append({'source': claim.source, 'kind': claim.kind, 'shared_pages': page.pair()})
    covered = bound = 0
    for lo, hi in sorted(intersections):
        covered += max(0, hi - max(lo, bound))
        bound = max(bound, hi)
    return {'requested': proposal.pair(), 'byte_overlaps': by_byte, 'covered_unique_bytes': covered,
            'same_page_only': page_only, 'classification': 'byte_overlap' if by_byte else
            'page_only' if page_only else 'no_listed_intersection'}


def controls():
    a = Claim('model-A', 'model', Span(0x1030, 0x20))
    b = Claim('model-B', 'model', Span(0x1038, 0x10))
    rows = ((Span(0x1030, 0x20), [a, b], 'byte_overlap', 0x20, 2, 0),
            (Span(0x104f, 1), [a, b], 'byte_overlap', 1, 1, 1),
            (Span(0x1050, 4), [a], 'page_only', 0, 0, 1),
            (Span(0x1fff, 2), [a, Claim('C', 'model', Span(0x2000, 1))], 'byte_overlap', 1, 1, 1),
            (Span(0x2000, 1), [Claim('C', 'model', Span(0x1fff, 1))], 'no_listed_intersection', 0, 0, 0),
            (Span(0xfffffff0, 16), [Claim('C', 'model', Span(0xffffffff, 1))], 'byte_overlap', 1, 1, 0),
            (Span(0x1030, 1), [], 'no_listed_intersection', 0, 0, 0))
    for span, claims, verdict, n, nb, np in rows:
        r = review(span, claims)
        if (r['classification'], r['covered_unique_bytes'], len(r['byte_overlaps']), len(r['same_page_only'])) != (verdict, n, nb, np):
            raise ValueError('range classification regression')
        if r != review(span, list(claims)) or r['covered_unique_bytes'] != review(span, list(reversed(claims)))['covered_unique_bytes']:
            raise ValueError('unstable union')
    bad = ((-1, 1), (0, 0), (0, -1), (LIMIT, 1), (LIMIT - 1, 2))
    for x, y in bad:
        try:
            Span(x, y)
        except ValueError:
            continue
        raise ValueError('accepted invalid extent')
    return {'boundary_and_union_cases': len(rows), 'invalid_ranges_refused': len(bad)}
