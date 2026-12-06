"""Validate a static, read-only subset of SPL before using the lab account."""
import re

from lab.orchestrator.config_loader import PlatformError

# Unknown and installed custom commands must be rejected too. Some commands can
# dispatch a second search from a string, so inspecting only mutating verbs is unsafe.
TRANSFORMS = set("""
    search where eval fields table stats chart timechart eventstats streamstats
    top rare sort dedup head tail rename rex regex spath bin bucket fillnull
    filldown mvexpand mvcombine makemv convert fieldformat transaction reverse
    addtotals addcoltotals accum delta autoregress iplocation rangemap xyseries
    untable nomv transpose fieldsummary fieldstat strcat extract multikv
""".split())
GENERATORS = {"makeresults", "metadata", "tstats", "rest"}
MUTATING = {"delete", "outputlookup", "outputcsv", "collect", "sendemail", "script",
            "run", "tscollect", "mcollect", "sendalert"}
LITERAL = re.compile(r""" "(?:\\.|[^"\\])*" | '[\w.{}:-]+' """, re.VERBOSE)
INDEX = re.compile(r"(?<![\w.])index\b", re.I)
INDEX_VALUE = re.compile(r'\s*=\s*(?:"([\w*-]+)"|([\w*-]+))(?=\s|\)|$)', re.I)
REST_READ = re.compile(
    r"rest\s+(?:splunk_server=local\s+)?/services/(?:server/info|data/indexes)"
    r"(?:\s+(?:splunk_server=local|count=\d+|(?:method|http_method)=GET))*", re.I)


def mask_literals(text):
    # Preserve offsets for editing only real index predicates. Pipes and square
    # brackets inside quoted Windows paths or PCRE expressions are data.
    return LITERAL.sub(lambda match: "#" * len(match[0]), text)


def stages(spl):
    masked = mask_literals(spl)
    if (any(c in masked for c in "\"'[]\\;") or chr(96) in spl or "\x00" in spl):
        raise PlatformError("따옴표를 확인하세요. 하위 검색과 매크로는 여기에서 실행할 수 없습니다.")
    edges = [m.start() for m in re.finditer(r"\|", masked)]
    return [spl[start + 1:end].strip() for start, end in zip([-1, *edges], [*edges, len(spl)])]


def command(stage):
    match = re.match(r"([a-z][a-z0-9_]*)(?=\s|$)", stage, re.I)
    return match[1].lower() if match else ""


def validate_readonly_spl(spl):
    spl = spl.strip()
    if not spl:
        raise PlatformError("검색할 SPL을 입력하세요.")
    first, *pipeline = stages(spl)
    if first.casefold() == "search" and not pipeline:
        raise PlatformError("search 뒤에 검색 조건을 입력하세요.")
    if command(first) in MUTATING:
        raise PlatformError(f"읽기 전용 검색에서 허용되지 않는 명령입니다: {command(first)}")
    for pos, stage in enumerate(pipeline):
        verb = command(stage)
        allowed = TRANSFORMS | GENERATORS if not first and pos == 0 else TRANSFORMS
        if verb not in allowed:
            raise PlatformError(f"읽기 전용 검색에서 허용되지 않는 명령입니다: {verb or '(빈 명령 또는 잘못된 구문)'}")
        if verb == "rest" and not REST_READ.fullmatch(stage):
            raise PlatformError("rest는 로컬 서버 정보와 인덱스 목록의 GET 조회만 허용합니다.")
        if verb == "makeresults" and re.search(r"\bsplunk_server(?:_group)?\s*=", stage, re.I):
            raise PlatformError("makeresults는 로컬 서버에서만 사용할 수 있습니다.")
    if first and not re.match(r"search(?:\s|$)", first, re.I):
        spl = "search " + spl
    return spl


def scope_search(spl, index, *, override=False):
    """Constrain the entire base expression, including OR branches, to one index."""
    first, *pipeline = stages(validate_readonly_spl(spl))
    if not first and pipeline and command(pipeline[0]) == "search":
        first = pipeline.pop(0)
    if command(first) != "search" or any(command(s) not in TRANSFORMS for s in pipeline):
        raise PlatformError(f"검색을 index={index} 조건으로 시작하세요.")
    base = first[6:].strip()
    masked = mask_literals(base)
    depth = 0
    for char in masked:
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        if depth < 0:
            break
    if depth:
        raise PlatformError("검색 조건의 괄호를 확인하세요.")
    edits = []
    for match in INDEX.finditer(masked):
        value = INDEX_VALUE.match(base, match.end())
        if not value or (not override and (value[1] or value[2]) != index):
            raise PlatformError(f"이 검색에는 index={index} 조건만 사용할 수 있습니다.")
        edits.append((match.start(), value.end()))
    if not edits and not override:
        raise PlatformError(f"먼저 검색할 사건을 index={index} 조건으로 지정하세요.")
    if override:
        for start, end in reversed(edits):
            base = base[:start] + f'index="{index}"' + base[end:]
    if not base:
        raise PlatformError("검색 조건이 비어 있습니다.")
    return " | ".join([f'search index="{index}" ({base})', *pipeline])
