"""Offline region labels for standalone profiles. Never infer a region from an IP."""

import re
import unicodedata

# ISO 3166-1 alpha-2 (tzdata iso3166.tab, public domain). ZZ means missing input,
# not a region. Display names and recognition hints are independent of eligibility.
CODES = frozenset("""
AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ
CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR
GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP
KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS
MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS
RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ
UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW
""".split())

HINTS = {
    "SG": "新加坡|狮城|獅城|Singapore|SGP",
    "HK": "香港|Hong Kong|HongKong|HKG",
    "US": "美国|美國|美西|美东|美東|洛杉矶|纽约|United States|USA",
    "JP": "日本|东京|東京|大阪|Japan|Tokyo|Osaka|JPN",
    "TW": "台湾|台灣|臺灣|台北|臺北|Taiwan|Taipei|TWN",
    "KR": "韩国|韓國|首尔|首爾|South Korea|Korea|Seoul|KOR",
    "GB": "英国|英國|伦敦|United Kingdom|Britain|London|UK|GBR",
    "DE": "德国|德國|法兰克福|Germany|Frankfurt|DEU",
    "FR": "法国|法國|巴黎|France|Paris",
    "CA": "加拿大|Canada|Toronto|Vancouver",
    "NL": "荷兰|荷蘭|Netherlands|Amsterdam",
    "AU": "澳大利亚|澳洲|悉尼|Australia|Sydney",
    "IN": "印度|India|Mumbai",
    "ID": "印度尼西亚|印尼|Indonesia|Jakarta",
    "MY": "马来西亚|馬來西亞|Malaysia",
    "TH": "泰国|泰國|Thailand|Bangkok",
    "VN": "越南|Vietnam",
    "PH": "菲律宾|菲律賓|Philippines",
    "MO": "澳门|澳門|Macao|Macau",
    "CN": "中国大陆|中國大陸|Mainland China",
    "BR": "巴西|Brazil",
    "RU": "俄罗斯|俄羅斯|Russia",
    "TR": "土耳其|Turkey|Türkiye",
    "CH": "瑞士|Switzerland",
    "SE": "瑞典|Sweden",
    "IT": "意大利|Italy",
    "ES": "西班牙|Spain",
    "NZ": "新西兰|紐西蘭|New Zealand",
    "AE": "阿联酋|迪拜|Dubai|UAE",
}
NAMES = {r: hints.split("|")[0] for r, hints in HINTS.items()}
ALIASES = {v.casefold(): r for r, hints in HINTS.items() for v in hints.split("|")}
# Longer names first (印度尼西亚 before 印度). Do not match US in "Russia" or
# JP in an arbitrary hostname. Numbers next to the code are common, e.g. JP01.
WORDS = re.compile(
    "|".join(
        r"(?<![a-z])" + re.escape(k) + r"(?![a-z])" if k.isascii() else re.escape(k)
        for k in sorted(ALIASES, key=len, reverse=True)
    )
)


def label(code):
    return NAMES.get(code, code)


def upstream_region(name):
    text = unicodedata.normalize("NFKC", name)
    codes = {
        "".join(chr(ord("A") + ord(c) - ord("🇦")) for c in flag)
        for flag in re.findall(r"[🇦-🇿]{2}", text)
    }
    codes.update(ALIASES[m.group()] for m in WORDS.finditer(text.casefold()))
    # Avoid mistaking protocol names, traffic quotas, "AI" and ordinary English
    # words for places. A country flag does not disambiguate a cross-region name.
    for match in re.finditer(r"(?<![A-Za-z])([A-Za-z]{2})(?![A-Za-z])", text):
        token = match.group()
        code = token.upper()
        if code not in CODES or code in {"SS", "WS", "AI"}:
            continue
        if not token.isupper() and (code not in HINTS or code in {"IN", "IT"}):
            continue
        if code == "GB" and text[: match.start()].rstrip()[-1:].isdigit():
            continue
        if code in {"LA", "CA"} and "US" in codes and text[: match.start()].endswith("US-"):
            continue
        codes.add(code)
    return next(iter(codes)) if len(codes) == 1 and codes <= CODES else "unknown"


def valid_choice(choice, menus):
    region, sep, shared = choice.partition(" · ")
    name, _, number = region.rpartition(" ")
    return (
        (name in NAMES.values() or name in CODES)
        and re.fullmatch(r"[0-9]{2,}", number) is not None
        and (not sep or shared in menus)
    )
