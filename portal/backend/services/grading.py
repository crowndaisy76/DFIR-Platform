"""Score learner evidence without returning the private answer sheet."""
from decimal import Decimal
import math
import re
import unicodedata


def matches(checkpoint, answer):
    kind = checkpoint.get("match_type", "exact")
    answer = answer.strip()
    if not answer:
        return False
    for expected in checkpoint["accepted_answers"]:
        if kind == "exact" and answer == expected.strip():
            return True
        if kind == "case_insensitive" and answer.casefold() == expected.strip().casefold():
            return True
        if kind == "regex" and re.fullmatch(expected, answer):
            return True
        if kind == "numeric_tolerance":
            try:
                number, target = Decimal(answer), Decimal(expected)
                tolerance = Decimal(str(checkpoint.get("numeric_tolerance", checkpoint.get("tolerance", 0))))
                if number.is_finite() and target.is_finite() and abs(number - target) <= tolerance:
                    return True
            except ArithmeticError:
                continue
    return False


def _scalar(value):
    if isinstance(value, list):
        for item in value:
            if item not in (None, ""):
                return item
        return value[0] if value else None
    return value


def _row_summary(row, field):
    cmd = _scalar(row.get("CommandLine"))
    if cmd:
        return str(cmd)[:240]
    details = _scalar(row.get("Details"))
    target = _scalar(row.get("TargetObject"))
    if target or details:
        return f"{target or ''} = {details or ''}".strip(" =")[:240]
    uri = _scalar(row.get("uri"))
    if uri:
        method = _scalar(row.get("method")) or ""
        ua = _scalar(row.get("user_agent")) or ""
        return f"{method} {uri} ({ua})".strip()[:240]
    raw = _scalar(row.get("_raw")) or _scalar(row.get(field)) or ""
    return str(raw)[:240]


def grade_rows(rule, rows):
    field = rule["match_field"]
    expected = set(rule["expected_malicious_values"])
    decoys = set(rule.get("benign_red_herring_values", []))
    known = (expected | decoys) - {""}
    tokens = sorted(known, key=len, reverse=True)
    # Match embedded text, but keep numbered identifiers distinct (e.g. evt-1 vs evt-10).
    marker_pattern = re.compile("|".join(re.escape(token) + (r"(?!\d)" if token[-1].isdigit() else "")
                                         for token in tokens))
    hits = {}
    examples = []
    fp = red = total = projected = 0
    for row in rows:
        total += 1
        markers = set()
        for key, value in row.items():
            for item in (value if isinstance(value, list) else [value]):
                if key == field and str(item) in known:
                    markers.add(str(item))
                elif isinstance(item, str):
                    markers.update(marker_pattern.findall(item))
        if not row.get(field) and not row.get("_raw"):
            projected += 1
        sample = dict(host=_scalar(row.get("host")), _time=_scalar(row.get("_time")),
                      summary=_row_summary(row, field))
        malicious = markers & expected
        if malicious:
            for marker in sorted(malicious):
                hits.setdefault(marker, dict(marker=marker, **sample))
        else:
            fp += 1
            decoy = bool(markers & decoys)
            red += int(decoy)
            if len(examples) < 25:
                examples.append(dict(**sample, red_herring=decoy))
    tp = len(hits)
    fn = len(expected) - tp
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / len(expected) if expected else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    passed = recall >= rule.get("min_recall", 1.0) and fp <= rule["max_false_positives"]
    feedback = f"악성 기록 {len(expected)}개 중 {tp}개를 찾았습니다. 놓친 기록은 {fn}개, 잘못 잡은 결과는 {fp}행입니다."
    if red:
        feedback += f" 오탐 중 {red}행은 공격처럼 보이는 정상 활동입니다."
    if fp:
        feedback += " 정상 활동과 구별할 단서를 검색 조건에 추가해 보세요."
    if projected:
        feedback += f" {projected}행에는 {field}와 _raw가 모두 없습니다. table이나 stats 결과에 {field}를 남겨 보세요."
    return dict(rule_id=rule["id"], passed=passed, tp=tp, fp=fp, fn=fn, precision=precision,
                recall=recall, f1=f1, red_herring_hits=red, total_returned_rows=total,
                matched_malicious=list(hits.values()), matched_false_positives=examples,
                missed_malicious_count=fn, feedback=feedback)


REPORT_SECTIONS = {"containment_must_include": "containment", "eradication_must_include": "eradication",
                   "recovery_and_lessons": "recovery_lessons"}


def words(text):
    return set(re.findall(r"[\w-]+", unicodedata.normalize("NFKC", text).casefold()))


def rubric_feedback(rubric, report):
    sections = {}
    total = matched = 0
    for key, field in REPORT_SECTIONS.items():
        items = rubric.get(key, [])
        submitted = words(report[field])
        covered = 0
        for item in items:
            keywords = words(item)
            # Korean particles and endings attach to nouns and verbs. Count a
            # shared stem only for words of at least two characters.
            overlap = sum(any(a == b or (min(len(a), len(b)) >= 2 and
                              (a.startswith(b) or b.startswith(a))) for b in submitted) for a in keywords)
            covered += bool(keywords) and overlap >= math.ceil(len(keywords) / 2)
        total += len(items)
        matched += covered
        sections[field] = dict(covered=covered, total=len(items), complete=bool(items) and covered == len(items),
                               hint="대상, 조치, 확인 방법을 적어 보세요." if covered < len(items) else "")
    return dict(score_percent=round(100 * matched / total) if total else None, sections=sections)
