"""Properties of matching that must hold for any answer key and any findings.

Example tests pin known cases; these check the rules that make scores fair whatever a
tool reports: more findings never lose a hit, order and duplicates don't matter, every
finding is either matched or sent to adjudication, looser CWE rules never unmatch a
finding, and a wider line tolerance never loses a hit.
"""

import random

from hypothesis import given, settings
from hypothesis import strategies as st

from insidia_bench.enums import CweMode, MatchKind
from insidia_bench.keys.base import AnswerKey, Case, Location
from insidia_bench.scoring.findings import Finding
from insidia_bench.scoring.matching import MatchParams, MatchResult, match_findings

FILES = ("app/db.py", "app/web.py", "lib/util.py")
CWES = (22, 79, 89, 564)  # 564 is a child of 89, so family mode relates them
URLS = ("/login", "/users/v1/{username}", "/users/v1/login", "/search")

lines = st.integers(min_value=1, max_value=40)
cwes = st.lists(st.sampled_from(CWES), max_size=2, unique=True).map(tuple)


@st.composite
def location_cases(draw: st.DrawFn) -> Case:
    start = draw(lines)
    end = start + draw(st.integers(min_value=0, max_value=3))
    where = Location(draw(st.sampled_from(FILES)), start, end)
    return Case(f"c{draw(st.integers())}", draw(st.booleans()), draw(cwes), (where,))


@st.composite
def location_findings(draw: st.DrawFn) -> Finding:
    start = draw(lines)
    end = start + draw(st.integers(min_value=0, max_value=30))
    return Finding("rule", draw(cwes), draw(st.sampled_from(FILES)), start, end)


@st.composite
def token_cases(draw: st.DrawFn) -> Case:
    where = Location(token=draw(st.sampled_from(URLS)))
    return Case(f"c{draw(st.integers())}", draw(st.booleans()), draw(cwes), (where,))


@st.composite
def token_findings(draw: st.DrawFn) -> Finding:
    url = "http://127.0.0.1:8000" + draw(st.sampled_from(("/login", "/users/v1/bob", "/x")))
    return Finding("rule", draw(cwes), url=url)


def _key(match: MatchKind, cases: list[Case]) -> AnswerKey:
    unique = tuple({case.case_id: case for case in cases}.values())
    return AnswerKey("t", "default", "k", match, "c" * 40, unique)


def _hit(result: MatchResult) -> set[str]:
    return {outcome.case_id for outcome in result.outcomes if outcome.hit}


def _matched(result: MatchResult) -> set[int]:
    return set(range(len(result.paths))) - set(result.unmatched)


location_keys = st.lists(location_cases(), min_size=1, max_size=8).map(
    lambda cases: _key(MatchKind.LOCATION, cases)
)
token_keys = st.lists(token_cases(), min_size=1, max_size=6).map(
    lambda cases: _key(MatchKind.TOKEN, cases)
)
keys_and_findings = st.one_of(
    st.tuples(location_keys, st.lists(location_findings(), max_size=12)),
    st.tuples(token_keys, st.lists(token_findings(), max_size=12)),
)
params = st.builds(MatchParams, st.sampled_from(CweMode), st.integers(min_value=0, max_value=5))


@settings(max_examples=300)
@given(keys_and_findings, params, st.data())
def test_another_finding_never_loses_a_hit(
    pair: tuple[AnswerKey, list[Finding]], match: MatchParams, data: st.DataObject
) -> None:
    key, findings = pair
    extra = data.draw(location_findings() if key.match == MatchKind.LOCATION else token_findings())
    before = _hit(match_findings(key, findings, match))
    assert before <= _hit(match_findings(key, [*findings, extra], match))


@settings(max_examples=300)
@given(keys_and_findings, params, st.randoms())
def test_order_and_duplicates_do_not_change_hits(
    pair: tuple[AnswerKey, list[Finding]], match: MatchParams, rng: random.Random
) -> None:
    key, findings = pair
    shuffled = [*findings, *findings]
    rng.shuffle(shuffled)
    assert _hit(match_findings(key, findings, match)) == _hit(match_findings(key, shuffled, match))


@settings(max_examples=300)
@given(keys_and_findings, params)
def test_every_finding_is_matched_or_sent_to_adjudication(
    pair: tuple[AnswerKey, list[Finding]], match: MatchParams
) -> None:
    key, findings = pair
    result = match_findings(key, findings, match)
    used = {index for outcome in result.outcomes for index in outcome.findings}
    assert used.isdisjoint(result.unmatched)
    assert used | set(result.unmatched) == set(range(len(findings)))


@settings(max_examples=300)
@given(keys_and_findings, st.integers(min_value=0, max_value=5))
def test_looser_cwe_rules_never_unmatch_a_finding(
    pair: tuple[AnswerKey, list[Finding]], tolerance: int
) -> None:
    """A finding matched under stricter CWE rules is still matched under looser ones. It
    may land on a different case: each finding counts for its nearest compatible case, and
    a looser rule can make a nearer case compatible."""
    key, findings = pair
    strict, family, anything = (
        _matched(match_findings(key, findings, MatchParams(mode, tolerance)))
        for mode in (CweMode.STRICT, CweMode.FAMILY, CweMode.ANY)
    )
    assert strict <= family <= anything


@settings(max_examples=300)
@given(location_keys, st.lists(location_findings(), max_size=12), st.sampled_from(CweMode))
def test_a_wider_line_tolerance_never_loses_a_hit(
    key: AnswerKey, findings: list[Finding], mode: CweMode
) -> None:
    narrow = _hit(match_findings(key, findings, MatchParams(mode, 0)))
    assert narrow <= _hit(match_findings(key, findings, MatchParams(mode, 3)))
