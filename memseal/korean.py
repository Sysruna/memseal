"""Korean Hangul Jamo decomposition, honorific/surname alias resolver, and bi-temporal relative-date normalizer."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import re
from typing import Dict, List, Optional, Set, Tuple
from zoneinfo import ZoneInfo

CHOSEONG = (
    "ㄱ", "ㄲ", "ㄴ", "ㄷ", "ㄸ", "ㄹ", "ㅁ", "ㅂ", "ㅃ", "ㅅ",
    "ㅆ", "ㅇ", "ㅈ", "ㅉ", "ㅊ", "ㅋ", "ㅌ", "ㅍ", "ㅎ",
)
JUNGSEONG = (
    "ㅏ", "ㅐ", "ㅑ", "ㅒ", "ㅓ", "ㅔ", "ㅕ", "ㅖ", "ㅗ", "ㅘ",
    "ㅙ", "ㅚ", "ㅛ", "ㅜ", "ㅝ", "ㅞ", "ㅟ", "ㅠ", "ㅡ", "ㅢ", "ㅣ",
)
JONGSEONG = (
    "", "ㄱ", "ㄲ", "ㄳ", "ㄴ", "ㄵ", "ㄶ", "ㄷ", "ㄹ", "ㄺ",
    "ㄻ", "ㄼ", "ㄽ", "ㄾ", "ㄿ", "ㅀ", "ㅁ", "ㅂ", "ㅄ", "ㅅ",
    "ㅆ", "ㅇ", "ㅈ", "ㅊ", "ㅋ", "ㅌ", "ㅍ", "ㅎ",
)

COMMON_KR_SURNAMES = frozenset({
    "김", "이", "박", "최", "정", "강", "조", "윤", "장", "임",
    "한", "오", "서", "신", "권", "황", "안", "송", "전", "홍",
    "유", "고", "문", "양", "손", "배", "백", "허", "남", "심",
})

HONORIFIC_SUFFIXES = (
    "선생님", "교수님", "박사님", "대표님", "이사님", "본부장님", "팀장님", "실장님",
    "부장님", "차장님", "과장님", "대리님", "주임님", "사원님", "매니저님", "매니저",
    "팀장", "과장", "대리", "대표", "님", "씨", "언니", "오빠", "누나", "형",
)

PARTICLE_SUFFIXES = (
    "에게는", "한테는", "께서는", "이랑은", "하고는",
    "에게", "한테", "께서", "이랑", "하고", "으로", "에서", "부터", "까지",
    "은", "는", "이", "가", "을", "를", "과", "와", "도", "만", "의", "랑",
)

WEEKDAY_MAP = {"월": 0, "화": 1, "수": 2, "목": 3, "금": 4, "토": 5, "일": 6}


def decompose_jamo(text: str) -> str:
    """Decompose Hangul syllables (U+AC00..U+D7A3) into deterministic Jamo sequences."""
    out: List[str] = []
    for ch in str(text or ""):
        code = ord(ch)
        if 0xAC00 <= code <= 0xD7A3:
            off = code - 0xAC00
            cho = CHOSEONG[off // 588]
            jung = JUNGSEONG[(off % 588) // 28]
            jong = JONGSEONG[off % 28]
            out.append(cho + jung + jong)
        else:
            out.append(ch.lower())
    return "".join(out)


def strip_korean_honorific_and_particles(surface: str) -> str:
    """Normalize '김민지 님에게는' / '김민지님' / '민지 씨' -> '김민지' or '민지'."""
    s = re.sub(r"\s+", " ", str(surface or "")).strip()
    for p in PARTICLE_SUFFIXES:
        if len(s) > len(p) + 1 and s.endswith(p):
            s = s[: -len(p)].strip()
            break
    for h in HONORIFIC_SUFFIXES:
        if s.endswith(" " + h):
            s = s[: -(len(h) + 1)].strip()
            break
        if len(s) >= len(h) + 2 and s.endswith(h):
            s = s[: -len(h)].strip()
            break
    for p in PARTICLE_SUFFIXES:
        if len(s) > len(p) + 1 and s.endswith(p):
            s = s[: -len(p)].strip()
            break
    return s


def alias_keys_for_entity(name: str) -> Set[str]:
    """Generate canonical alias keys linking '김민지', '민지', '김민지 님', '민지 씨'."""
    base = strip_korean_honorific_and_particles(name)
    compact = re.sub(r"\s+", "", base)
    keys: Set[str] = set()
    if not compact:
        return keys
    keys.add(compact.lower())
    keys.add("jamo:" + decompose_jamo(compact))
    # 3-syllable Korean full name (Surname + 2-syllable given name) -> also link 2-syllable given name
    if len(compact) == 3 and all(0xAC00 <= ord(c) <= 0xD7A3 for c in compact) and compact[0] in COMMON_KR_SURNAMES:
        given = compact[1:]
        keys.add(given)
        keys.add("jamo:" + decompose_jamo(given))
    return keys


class KoreanAliasResolver:
    """Maintains entity clusters so '민지', '김민지', and '김민지 팀장님' resolve to one canonical entity_id."""

    def __init__(self) -> None:
        self._key_to_canonical: Dict[str, str] = {}
        self._canonical_aliases: Dict[str, Set[str]] = {}

    def register_mention(self, mention: str) -> str:
        clean = re.sub(r"\s+", "", strip_korean_honorific_and_particles(mention))
        if not clean:
            return ""
        keys = alias_keys_for_entity(mention)
        matched_canon: Optional[str] = None
        for k in sorted(keys, key=len, reverse=True):
            if k in self._key_to_canonical:
                matched_canon = self._key_to_canonical[k]
                break

        if matched_canon is None:
            matched_canon = clean
            self._canonical_aliases[matched_canon] = {clean}
        else:
            # Upgrade canonical display name from 2-syllable given name ('민지') to 3-syllable full name ('김민지')
            if len(clean) == 3 and len(matched_canon) == 2 and clean[1:] == matched_canon and clean[0] in COMMON_KR_SURNAMES:
                old = matched_canon
                matched_canon = clean
                aliases = self._canonical_aliases.pop(old, {old})
                aliases.add(clean)
                self._canonical_aliases[matched_canon] = aliases
                for existing_k, existing_v in list(self._key_to_canonical.items()):
                    if existing_v == old:
                        self._key_to_canonical[existing_k] = matched_canon
            else:
                self._canonical_aliases.setdefault(matched_canon, set()).add(clean)

        for k in keys:
            self._key_to_canonical[k] = matched_canon
        return matched_canon

    def resolve(self, mention: str) -> str:
        keys = alias_keys_for_entity(mention)
        for k in sorted(keys, key=len, reverse=True):
            if k in self._key_to_canonical:
                return self._key_to_canonical[k]
        return re.sub(r"\s+", "", strip_korean_honorific_and_particles(mention))


def normalize_korean_temporal(
    text: str,
    *,
    reference_time: Optional[datetime] = None,
    tz_name: str = "Asia/Seoul",
) -> Tuple[Optional[str], Optional[str]]:
    """Resolve Korean relative date expressions ('내일', '모레', '다음 주 화요일', '3일 후') to UTC ISO-8601 window."""
    tz = ZoneInfo(tz_name)
    ref = (reference_time or datetime.now(timezone.utc)).astimezone(tz)
    base_date = ref.replace(hour=0, minute=0, second=0, microsecond=0)
    s = str(text or "")

    target_day: Optional[datetime] = None
    m_after = re.search(r"(\d{1,3})\s*일\s*(?:뒤|후)", s)
    m_week = re.search(r"(이번|다음|다다음)\s*주\s*([월화수목금토일])요일", s)
    m_md = re.search(r"(\d{1,2})\s*월\s*(\d{1,2})\s*일", s)

    if m_after:
        target_day = base_date + timedelta(days=int(m_after.group(1)))
    elif m_week:
        which, wd_ch = m_week.group(1), m_week.group(2)
        week_offset = {"이번": 0, "다음": 7, "다다음": 14}[which]
        monday = base_date - timedelta(days=base_date.weekday())
        target_day = monday + timedelta(days=week_offset + WEEKDAY_MAP[wd_ch])
    elif "글피" in s:
        target_day = base_date + timedelta(days=3)
    elif "모레" in s or "내일모레" in s:
        target_day = base_date + timedelta(days=2)
    elif "내일" in s:
        target_day = base_date + timedelta(days=1)
    elif "그제" in s or "그저께" in s:
        target_day = base_date - timedelta(days=2)
    elif "어제" in s:
        target_day = base_date - timedelta(days=1)
    elif "오늘" in s:
        target_day = base_date
    elif m_md:
        month, day = int(m_md.group(1)), int(m_md.group(2))
        try:
            cand = base_date.replace(month=month, day=day)
            if cand < base_date - timedelta(days=30):
                cand = cand.replace(year=cand.year + 1)
            target_day = cand
        except ValueError:
            target_day = None

    if target_day is None:
        return None, None

    end_day = target_day + timedelta(days=1) - timedelta(seconds=1)
    vf = target_day.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    vu = end_day.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return vf, vu
