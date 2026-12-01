"""비밀번호 정책 검사기 - Flask 실행과 화면 연결

실행: python app.py  →  브라우저에서 http://127.0.0.1:5000

보안 원칙
- 비밀번호는 POST로만 받고, DB·URL·로그·print 어디에도 남기지 않는다.
- 결과 화면의 입력칸은 비워 둔다 (원문을 HTML에 다시 넣지 않는다).
"""

import secrets

from flask import Flask, flash, redirect, render_template, request, url_for

import db
from checker import (DEFAULT_POLICY, GEN_LENGTHS, GRADE_ORDER, GRADES,
                     check_policy, generate_password, policy_label,
                     score_password)

app = Flask(__name__)
app.secret_key = secrets.token_hex(16)  # 안내 메시지(flash)용, 실행할 때마다 새로 만든다

MAX_INPUT = 128  # 너무 긴 입력 방지
MIN_LEN_CHOICES = list(range(8, 17))  # 정책 최소 길이 선택지 8~16
GRADE_CSS = {name: css for _, name, css in GRADES}

db.init_db()


def page_context(policy):
    """검사 화면 공통 값"""
    return {
        "policy": policy,
        "policy_text": policy_label(policy, long=True),
        "gen_lengths": [(n, n >= policy["min_length"]) for n in GEN_LENGTHS],
        "grade_order": GRADE_ORDER,
        "active": "check",
    }


# ── 검사 화면 (기능01~03) ──────────────────────────────────
@app.route("/", methods=["GET", "POST"])
def index():
    policy = db.get_policy()
    result = None
    error = None

    if request.method == "POST":
        password = request.form.get("password", "")
        if not password:
            error = "비밀번호를 입력한 뒤 [검사하기]를 눌러 주세요."
        elif len(password) > MAX_INPUT:
            error = f"비밀번호는 {MAX_INPUT}자 이하로 입력해 주세요."
        else:
            conditions = check_policy(password, policy)
            score = score_password(password)
            passed = sum(1 for c in conditions if c["ok"])
            result = {
                "conditions": conditions,
                "passed": passed,
                "total": len(conditions),
                "policy_ok": passed == len(conditions),
                "score": score,
            }
            # 기능05: 원문 없이 결과만 저장
            db.add_history(
                length=len(password),
                score=score["score"],
                grade=score["grade"],
                passed=passed,
                total=len(conditions),
                reasons=score["penalty_kinds"],  # 찾은 부분(abc 등)은 빼고 종류만
                policy_label=policy_label(policy),
            )
        password = None  # 더 이상 쓰지 않는다

    return render_template("index.html", result=result, error=error, gen=None,
                           **page_context(policy))


# ── 추천 비밀번호 (기능04) ─────────────────────────────────
@app.route("/generate", methods=["POST"])
def generate():
    policy = db.get_policy()
    try:
        length = int(request.form.get("length", 16))
    except ValueError:
        length = 16
    allowed = [n for n in GEN_LENGTHS if n >= policy["min_length"]]
    if length not in allowed:
        length = allowed[0]

    pw = generate_password(length)
    gen = {"password": pw, "length": length, "score": score_password(pw)}
    # 추천 비밀번호는 기록에 저장하지 않는다
    return render_template("index.html", result=None, error=None, gen=gen,
                           **page_context(policy))


# ── 검사 기록 (기능05) ─────────────────────────────────────
@app.route("/history")
def history():
    rows = db.list_history()
    counts = db.grade_counts()
    max_count = max([n for _, n in counts] + [1])
    return render_template("history.html", rows=rows, counts=counts, max_count=max_count,
                           grade_css=GRADE_CSS, active="history")


@app.route("/history/<int:record_id>/delete", methods=["POST"])
def history_delete(record_id):
    db.delete_history(record_id)
    flash(f"{record_id}번 기록을 삭제했습니다.", "ok")
    return redirect(url_for("history"))


@app.route("/history/clear", methods=["POST"])
def history_clear():
    db.clear_history()
    flash("검사 기록을 모두 삭제했습니다.", "ok")
    return redirect(url_for("history"))


# ── 정책 설정 (기능06) ─────────────────────────────────────
@app.route("/policy", methods=["GET", "POST"])
def policy_page():
    if request.method == "POST":
        raw = request.form.get("min_length", "")
        if not raw.isdigit() or int(raw) not in MIN_LEN_CHOICES:
            flash("최소 길이는 8~16 사이의 숫자만 저장할 수 있습니다.", "error")
            return redirect(url_for("policy_page"))
        new_policy = {
            "min_length": int(raw),
            "require_upper": "require_upper" in request.form,
            "require_lower": "require_lower" in request.form,
            "require_digit": "require_digit" in request.form,
            "require_special": "require_special" in request.form,
        }
        db.save_policy(new_policy)
        flash("정책을 저장했습니다. 검사 화면에 바로 반영됩니다.", "ok")
        return redirect(url_for("policy_page"))

    policy = db.get_policy()
    return render_template("policy.html", policy=policy, choices=MIN_LEN_CHOICES,
                           default=DEFAULT_POLICY, policy_text=policy_label(policy, long=True),
                           active="policy")


@app.route("/policy/reset", methods=["POST"])
def policy_reset():
    db.reset_policy()
    flash("기본 정책(8자 이상 · 대문자 · 소문자 · 숫자 · 특수문자)으로 되돌렸습니다.", "ok")
    return redirect(url_for("policy_page"))


if __name__ == "__main__":
    # debug=True는 내 PC 수업용. 다른 사람이 접속하는 곳에 올릴 때는 꺼야 한다.
    app.run(host="127.0.0.1", port=5000, debug=True)
