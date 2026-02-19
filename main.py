import os, json, time, uuid, secrets
from datetime import datetime, timedelta
from urllib.parse import urlencode

import requests
import dateparser
from fastapi import FastAPI, HTTPException, Header
from fastapi.responses import RedirectResponse

AUTH_URL = "https://nid.naver.com/oauth2.0/authorize"
TOKEN_URL = "https://nid.naver.com/oauth2.0/token"
CREATE_SCHEDULE_URL = "https://openapi.naver.com/calendar/createSchedule.json"

NAVER_CLIENT_ID = os.environ.get("NAVER_CLIENT_ID", "")
NAVER_CLIENT_SECRET = os.environ.get("NAVER_CLIENT_SECRET", "")
BASE_URL = os.environ.get("BASE_URL", "")  # 예: https://xxx.onrender.com
GPT_ACTION_API_KEY = os.environ.get("GPT_ACTION_API_KEY", "")

TOKEN_PATH = os.environ.get("TOKEN_PATH", "/data/naver_token.json")
DEFAULT_CALENDAR_ID = os.environ.get("DEFAULT_CALENDAR_ID", "defaultCalendarId")
DEFAULT_DURATION_MIN = int(os.environ.get("DEFAULT_DURATION_MIN", "60"))

app = FastAPI(title="Naver Calendar Bridge", version="1.0.0")

def ensure_config():
    missing = []
    if not NAVER_CLIENT_ID: missing.append("NAVER_CLIENT_ID")
    if not NAVER_CLIENT_SECRET: missing.append("NAVER_CLIENT_SECRET")
    if not BASE_URL: missing.append("BASE_URL")
    if not GPT_ACTION_API_KEY: missing.append("GPT_ACTION_API_KEY")
    if missing:
        raise RuntimeError(f"Missing env vars: {', '.join(missing)}")

def load_token():
    try:
        with open(TOKEN_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return None

def save_token(data: dict):
    os.makedirs(os.path.dirname(TOKEN_PATH), exist_ok=True)
    with open(TOKEN_PATH, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)

def exchange_code_for_token(code: str, state: str):
    params = {
        "grant_type": "authorization_code",
        "client_id": NAVER_CLIENT_ID,
        "client_secret": NAVER_CLIENT_SECRET,
        "code": code,
        "state": state,
    }
    r = requests.get(TOKEN_URL, params=params, timeout=20)
    r.raise_for_status()
    return r.json()

def refresh_access_token(refresh_token: str):
    params = {
        "grant_type": "refresh_token",
        "client_id": NAVER_CLIENT_ID,
        "client_secret": NAVER_CLIENT_SECRET,
        "refresh_token": refresh_token,
    }
    r = requests.get(TOKEN_URL, params=params, timeout=20)
    r.raise_for_status()
    return r.json()

def escape_ical_text(s: str) -> str:
    return (s or "").replace("\\", "\\\\").replace("\n", "\\n").replace(",", "\\,").replace(";", "\\;")

def dt_to_ical(dt: datetime) -> str:
    return dt.strftime("%Y%m%dT%H%M%S")

def build_ical(summary: str, description: str, location: str, start_dt: datetime, end_dt: datetime, tzid="Asia/Seoul"):
    uid = str(uuid.uuid4())
    now_utc = datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    lines = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:Naver Calendar Bridge",
        "CALSCALE:GREGORIAN",
        "BEGIN:VTIMEZONE",
        f"TZID:{tzid}",
        "BEGIN:STANDARD",
        "DTSTART:19700101T000000",
        "TZNAME:GMT+09:00" if tzid == "Asia/Seoul" else "TZNAME:LOCAL",
        "TZOFFSETFROM:+0900" if tzid == "Asia/Seoul" else "TZOFFSETFROM:+0000",
        "TZOFFSETTO:+0900" if tzid == "Asia/Seoul" else "TZOFFSETTO:+0000",
        "END:STANDARD",
        "END:VTIMEZONE",
        "BEGIN:VEVENT",
        "SEQUENCE:0",
        "CLASS:PUBLIC",
        "TRANSP:OPAQUE",
        f"UID:{uid}",
        f"DTSTART;TZID={tzid}:{dt_to_ical(start_dt)}",
        f"DTEND;TZID={tzid}:{dt_to_ical(end_dt)}",
        f"SUMMARY:{escape_ical_text(summary)}",
        f"DESCRIPTION:{escape_ical_text(description)}",
        f"LOCATION:{escape_ical_text(location)}",
        f"CREATED:{now_utc}",
        f"LAST-MODIFIED:{now_utc}",
        f"DTSTAMP:{now_utc}",
        "END:VEVENT",
        "END:VCALENDAR",
    ]
    return "\n".join(lines)

def parse_title_location(text: str):
    parts = [p.strip() for p in text.split(",") if p.strip()]
    title = parts[0] if parts else text.strip()
    loc = parts[1] if len(parts) >= 2 else ""
    if "에서" in title:
        before, after = title.split("에서", 1)
        before, after = before.strip(), after.strip()
        if before and after:
            return after, before
    return title, loc

def parse_datetime_ko(text: str):
    base = datetime.now()
    dt = dateparser.parse(
        text,
        languages=["ko"],
        settings={
            "PREFER_DATES_FROM": "future",
            "RELATIVE_BASE": base,
            "TIMEZONE": "Asia/Seoul",
            "RETURN_AS_TIMEZONE_AWARE": False,
        },
    )
    if not dt:
        raise ValueError("날짜/시간을 인식하지 못했어요. 예: '2월 19일 오전 9시 법무법인 조율'")
    return dt

def require_api_key(x_api_key: str | None):
    if not x_api_key or x_api_key != GPT_ACTION_API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API key")

@app.get("/health")
def health():
    return {"ok": True}

@app.get("/naver/start")
def naver_start():
    ensure_config()
    state = secrets.token_urlsafe(16)
    save_token({"_oauth_state": state, "_stage": "start"})
    redirect_uri = f"{BASE_URL}/naver/callback"
    params = {
        "response_type": "code",
        "client_id": NAVER_CLIENT_ID,
        "redirect_uri": redirect_uri,
        "state": state,
    }
    return RedirectResponse(f"{AUTH_URL}?{urlencode(params)}")

@app.get("/naver/callback")
def naver_callback(code: str | None = None, state: str | None = None, error: str | None = None):
    ensure_config()
    if error:
        raise HTTPException(status_code=400, detail=f"OAuth error: {error}")
    saved = load_token() or {}
    expected_state = saved.get("_oauth_state")
    if not code or not state or state != expected_state:
        raise HTTPException(status_code=400, detail="Invalid OAuth state/code. 다시 /naver/start로 시도하세요.")

    token_json = exchange_code_for_token(code, state)
    token_store = {
        "access_token": token_json.get("access_token"),
        "refresh_token": token_json.get("refresh_token"),
        "expires_in": token_json.get("expires_in"),
        "obtained_at": int(time.time()),
    }
    save_token(token_store)
    return {"ok": True, "message": "네이버 인증 완료! 이제 GPT에서 일정 등록이 가능합니다."}

def get_valid_access_token():
    tok = load_token()
    if not tok or not tok.get("access_token"):
        raise HTTPException(status_code=400, detail="네이버 인증이 필요합니다. 먼저 /naver/start를 열어 로그인하세요.")

    access_token = tok["access_token"]
    refresh_token_val = tok.get("refresh_token")
    obtained_at = tok.get("obtained_at", 0)
    expires_in = int(tok.get("expires_in") or 0)

    if refresh_token_val and expires_in and (int(time.time()) > obtained_at + expires_in - 60):
        refreshed = refresh_access_token(refresh_token_val)
        if refreshed.get("access_token"):
            tok["access_token"] = refreshed["access_token"]
            tok["obtained_at"] = int(time.time())
            if refreshed.get("refresh_token"):
                tok["refresh_token"] = refreshed["refresh_token"]
            save_token(tok)
            access_token = tok["access_token"]

    return access_token

@app.post("/calendar/add")
def calendar_add(payload: dict, x_api_key: str | None = Header(default=None)):
    ensure_config()
    require_api_key(x_api_key)

    text = (payload.get("text") or "").strip()
    if not text:
        raise HTTPException(status_code=400, detail="text is required")

    calendar_id = payload.get("calendar_id") or DEFAULT_CALENDAR_ID

    start_dt = parse_datetime_ko(text)
    end_dt = start_dt + timedelta(minutes=DEFAULT_DURATION_MIN)

    title, location = parse_title_location(text)
    if len(title) > 60:
        title = "일정"

    ical = build_ical(title, text, location, start_dt, end_dt)

    access_token = get_valid_access_token()
    headers = {"Authorization": f"Bearer {access_token}"}
    data = {"calendarId": calendar_id, "scheduleIcalString": ical}
    r = requests.post(CREATE_SCHEDULE_URL, headers=headers, data=data, timeout=20)

    if r.status_code != 200:
        raise HTTPException(status_code=500, detail=f"Naver API error: {r.status_code} {r.text}")

    return {"ok": True, "title": title, "start": start_dt.isoformat(), "end": end_dt.isoformat(), "location": location}
