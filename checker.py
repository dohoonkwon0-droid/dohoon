"""비밀번호 검사 함수 모음 (화면 없이 쓰는 부분)

- 기능01 check_policy()      : 정책 조건별 통과·미통과
- 기능02 score_password()    : 0~100점 강도 점수와 등급
- 기능03 find_weak_patterns(): 반복·연속·키보드 배열·흔한 비밀번호
- 기능04 generate_password() : secrets 모듈로 만드는 추천 비밀번호

보안 원칙: 이 파일의 어떤 함수도 비밀번호를 print 하거나 저장하지 않는다.
"""

import re
import secrets
import string

# ── 기본 정책 ─────────────────────────────────────────────
DEFAULT_POLICY = {
    "min_length": 8,        # 최소 길이
    "require_upper": True,  # 영문 대문자 필수
    "require_lower": True,  # 영문 소문자 필수
    "require_digit": True,  # 숫자 필수
    "require_special": True,  # 특수문자 필수
}

SPECIALS = string.punctuation  # !"#$%&'()*+,-./:;<=>?@[\]^_`{|}~


def count_upper(pw):
    return sum(1 for c in pw if c in string.ascii_uppercase)


def count_lower(pw):
    return sum(1 for c in pw if c in string.ascii_lowercase)


def count_digit(pw):
    return sum(1 for c in pw if c in string.digits)


def count_special(pw):
    return sum(1 for c in pw if c in SPECIALS)


# ── 기능01 정책 조건별 검사 ─────────────────────────────────
def check_policy(password, policy=None):
    """조건마다 {이름, 통과 여부, 설명}을 담은 목록을 돌려준다.
    정책에서 꺼진 조건은 목록에 넣지 않는다."""
    policy = policy or DEFAULT_POLICY
    password = password or ""
    results = []

    n = len(password)
    results.append({
        "name": f"최소 길이 {policy['min_length']}자",
        "ok": n >= policy["min_length"],
        "detail": f"현재 {n}자",
    })

    rules = [
        ("require_upper", "영문 대문자", count_upper),
        ("require_lower", "영문 소문자", count_lower),
        ("require_digit", "숫자", count_digit),
        ("require_special", "특수문자", count_special),
    ]
    for key, name, counter in rules:
        if not policy.get(key):
            continue
        cnt = counter(password)
        results.append({
            "name": f"{name} 1개 이상",
            "ok": cnt >= 1,
            "detail": f"현재 {cnt}개",
        })
    return results


def policy_label(policy, long=False):
    """정책을 짧은 글자로. long=True면 화면용 긴 문장."""
    if long:
        parts = [f"{policy['min_length']}자 이상"]
        names = [("require_upper", "대문자"), ("require_lower", "소문자"),
                 ("require_digit", "숫자"), ("require_special", "특수문자")]
    else:
        parts = [f"{policy['min_length']}자"]
        names = [("require_upper", "대"), ("require_lower", "소"),
                 ("require_digit", "숫"), ("require_special", "특")]
    parts += [label for key, label in names if policy.get(key)]
    return " · ".join(parts) if long else "·".join(parts)


# ── 기능03 약한 패턴 검사 ──────────────────────────────────
COMMON_PASSWORDS = {
    "password", "password1", "password123", "p@ssw0rd", "passw0rd",
    "12345678", "123456789", "1234567890", "11111111", "00000000",
    "qwerty", "qwerty123", "qwer1234", "qwertyuiop", "asdf1234",
    "1q2w3e4r", "1q2w3e4r5t", "1qaz2wsx", "zxcvbnm", "iloveyou",
    "admin", "admin123", "administrator", "letmein", "welcome",
    "welcome1", "abc12345", "sunshine", "princess", "dragon",
    "football", "baseball", "monkey", "master", "superman",
}

KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm"]


def _find_repeat(pw):
    m = re.search(r"(.)\1\1", pw)
    return m.group(0) if m else None


def _find_sequence(pw):
    """연속 문자 3개 이상 (abc, cba, 123, 321) - 대소문자 구분 없음"""
    low = pw.lower()
    found = []
    for i in range(len(low) - 2):
        a, b, c = low[i], low[i + 1], low[i + 2]
        same_kind = (a.isdigit() and b.isdigit() and c.isdigit()) or \
                    (a in string.ascii_lowercase and b in string.ascii_lowercase
                     and c in string.ascii_lowercase)
        if not same_kind:
            continue
        d1, d2 = ord(b) - ord(a), ord(c) - ord(b)
        if d1 == d2 and abs(d1) == 1:
            piece = pw[i:i + 3]
            if piece.lower() not in [f.lower() for f in found]:
                found.append(piece)
    return found


def _find_keyboard(pw):
    """영문 키보드 줄에서 4글자 이상 이어진 부분 - 대소문자 구분 없음"""
    low = pw.lower()
    found = []
    for row in KEYBOARD_ROWS:
        for i in range(len(row) - 3):
            piece = row[i:i + 4]
            if piece in low and piece not in found:
                found.append(piece)
    return found


def find_weak_patterns(password):
    """감점 목록 [(종류, 화면용 이유, 감점)]과 흔한 비밀번호 여부를 돌려준다.
    종류마다 한 번만 감점한다.
    화면용 이유에는 찾은 부분(abc 등)이 들어가므로 DB에는 '종류'만 저장한다."""
    pw = password or ""
    penalties = []

    rep = _find_repeat(pw)
    if rep:
        penalties.append(("같은 문자 반복", f"같은 문자가 3번 이상 이어집니다 ({rep})", 15))

    seq = _find_sequence(pw)
    if seq:
        penalties.append(("연속 문자", f"연속 문자({', '.join(seq[:3])})가 있습니다", 15))

    kb = _find_keyboard(pw)
    if kb:
        penalties.append(("키보드 배열", f"키보드 배열({', '.join(kb[:3])})이 있습니다", 15))

    is_common = pw.lower() in COMMON_PASSWORDS
    return penalties, is_common


# ── 기능02 강도 점수와 등급 ─────────────────────────────────
GRADES = [
    # (최저 점수, 등급 이름, css 이름)
    (80, "매우 강함", "g5"),
    (60, "강함", "g4"),
    (40, "보통", "g3"),
    (20, "약함", "g2"),
    (0, "매우 약함", "g1"),
]
GRADE_ORDER = ["매우 약함", "약함", "보통", "강함", "매우 강함"]


def grade_of(score):
    for low, name, css in GRADES:
        if score >= low:
            return name, css
    return "매우 약함", "g1"


def score_password(password):
    pw = password or ""
    length_score = min(len(pw) * 3, 40)
    kinds = sum([
        count_upper(pw) > 0,
        count_lower(pw) > 0,
        count_digit(pw) > 0,
        count_special(pw) > 0,
    ])
    type_score = kinds * 15

    penalties, is_common = find_weak_patterns(pw)
    penalty_total = sum(p for _, _, p in penalties)

    raw = length_score + type_score - penalty_total
    score = max(0, min(100, raw))
    breakdown = (f"길이 {length_score}점 + 문자 종류 {type_score}점 "
                 f"- 감점 {penalty_total}점 = {score}점")

    reasons = [f"{reason} (-{p}점)" for _, reason, p in penalties]   # 화면용
    kinds_found = [kind for kind, _, _ in penalties]                  # DB 저장용
    if is_common:
        score = min(score, 10)
        breakdown += " → 흔한 비밀번호라서 10점으로 제한"
        reasons.insert(0, "자주 쓰이는 비밀번호입니다 (10점으로 제한)")
        kinds_found.insert(0, "흔한 비밀번호")

    grade, css = grade_of(score)
    return {
        "score": score,
        "grade": grade,
        "css": css,
        "length_score": length_score,
        "type_score": type_score,
        "penalty_total": penalty_total,
        "is_common": is_common,
        "reasons": reasons,
        "penalty_kinds": kinds_found,
        "breakdown": breakdown,
    }


# ── 기능04 안전한 추천 비밀번호 ─────────────────────────────
# 헷갈리는 문자 0, O, o, 1, l, I 는 뺐다.
GEN_UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ"
GEN_LOWER = "abcdefghijkmnpqrstuvwxyz"
GEN_DIGIT = "23456789"
GEN_SPECIAL = "!@#$%^&*-_=+?"
GEN_LENGTHS = [12, 16, 20]

_sysrand = secrets.SystemRandom()


def generate_password(length=16):
    """secrets 모듈만 사용. 네 종류를 최소 1개씩 넣고,
    감점 패턴이 나오면 다시 만든다."""
    if length not in GEN_LENGTHS:
        length = 16
    all_chars = GEN_UPPER + GEN_LOWER + GEN_DIGIT + GEN_SPECIAL
    for _ in range(100):
        chars = [
            secrets.choice(GEN_UPPER),
            secrets.choice(GEN_LOWER),
            secrets.choice(GEN_DIGIT),
            secrets.choice(GEN_SPECIAL),
        ]
        chars += [secrets.choice(all_chars) for _ in range(length - 4)]
        _sysrand.shuffle(chars)
        pw = "".join(chars)
        penalties, is_common = find_weak_patterns(pw)
        if not penalties and not is_common:
            return pw
    return pw  # 100번 안에 거의 항상 끝나지만, 만약을 위해


# ── 터미널 확인용 (2·4단계 확인) ───────────────────────────
if __name__ == "__main__":
    samples = ["abc", "password", "Abcdefgh", "Abcd1234", "P@ssw0rd", "Haesa#2026!ok"]
    print("테스트용 예시 비밀번호 검사 결과")
    head = f"{'예시':<15}{'길이':>4}{'대':>3}{'소':>3}{'숫':>3}{'특':>3}  {'점수':>4}  등급"
    print(head)
    for s in samples:
        r = check_policy(s)
        marks = ["O" if x["ok"] else "X" for x in r]
        sc = score_password(s)
        print(f"{s:<15}{marks[0]:>4}{marks[1]:>3}{marks[2]:>3}{marks[3]:>3}{marks[4]:>3}"
              f"  {sc['score']:>4}  {sc['grade']}")
