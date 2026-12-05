"""
app.py — ALL-IN-ONE API for Render.com
Sources merged:
  - apex_mobile.py  (Apex vehicle→mobile)
  - apex_rc.py      (Apex RC lookup)
  - main.py         (VahanDetails proxy)
  - vehicle_api_server.py (Vehicle Info + Vahan mobile + veh2num)
  - api.py          (Vehicle OSINT / vinfo - Flask)
  - ftosint_common.py
  - nic_gateway.py  (NAPIX NIC)
  - epic_api.py + epic_direct.py (Voter EPIC)
  - smc_api.py

All 127.0.0.1 / port references removed.
Every service is now an in-process function or mounted sub-app.
Deploy:  uvicorn app:app --host 0.0.0.0 --port $PORT
"""

import os
import re
import json
import time
import base64
import asyncio
import logging
import threading
import subprocess
from datetime import datetime

import requests
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse

# --- Optional deps (guarded) ---
try:
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import pad, unpad
    HAVE_CRYPTO = True
except Exception:
    HAVE_CRYPTO = False

try:
    from curl_cffi import requests as creq
    HAVE_CURL_CFFI = True
except Exception:
    creq = None
    HAVE_CURL_CFFI = False

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.asymmetric import padding as _asym_pad
    from cryptography.hazmat.primitives.serialization import load_der_public_key
    HAVE_CRYPTOGRAPHY = True
except Exception:
    HAVE_CRYPTOGRAPHY = False

try:
    import ddddocr
    _DDDD = ddddocr.DdddOcr(show_ad=False)
except Exception:
    _DDDD = None

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("allinone")

app = FastAPI(title="All-in-One OSINT API", version="3.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

# ============================================================================
# SHARED CONSTANTS
# ============================================================================
SMC_URL         = "https://www.smcinsurance.com/central/centralcall/CallReqWithHeader"
APEX_BASE       = "https://apex.renewbuyinsurance.com"
APEX_MOBILE_NO  = "9361046680"
VAHANDETAILS_URL = os.environ.get("VAHANDETAILS_URL", "https://restapi.vahandetails.com/api/vehicles/search")
FTOSINT_KEY     = os.environ.get("FTOSINT_KEY", "demo41d9")
FTOSINT_FULL    = "https://ftosint.world/api/vehicle"
FTOSINT_V3      = "https://ftosint.world/api/veh3"

NAPIX_BASE      = "https://delhigw.napix.gov.in/nic/parivahan"
NAPIX_WRAP      = NAPIX_BASE + "/mparivahan/wrapperapi"
NAPIX_VC        = NAPIX_WRAP + "/vahan/vahancapi"
NAPIX_CLIENT_ID = "b91c303443f61b37106750823881cd2f"
NAPIX_SECRET    = "de83eeeb148878ae375f28756492e8a0"

ECI_BASE        = "https://gateway-voters.eci.gov.in/api/v1"
ECI_CAPTCHA_KEY = base64.b64decode("e855n97lc4tcPkj7WWsi38yNWpalLBLZzQdkqHWYbZ0=")
ECI_RSA_SPKI_B64 = (
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArb7++BxL/YN8OIln+6FL9Gnw5DNmQ/VFZXss+J+TuQyJc891JbqbijxYQNEin2c2u+CnpXpoGQ/1gUSzDMJeNS3sNSlIUykp2dt7xIm/cmV4sZ/c769vCxVRosMfRaZJnBAah+m1X26lEhnOo0wpAB9Txr8RIyBe6h7PiQWykeJeh6UacOBBX28kgkq7+vJhW8HgB38lt32XRocznRYwS9LqR7ZweFmQhTr1+EGrqiEKCOCxMYgHR2SQckb96hZ9kWzfzeun4bUO5oXKJciLkiS1IgKieADEvYLgu129ZIpn1H+8H+8ikNNVETqEDDMtqcQcQmWppJvcWHaXAs+f8QIDAQAB"
)

UA_CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
             "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36")

# ============================================================================
# UTIL
# ============================================================================
def norm_vehicle(s: str) -> str:
    return re.sub(r"[^A-Z0-9]", "", (s or "").upper())

VEHICLE_RE = re.compile(r"^[A-Z]{2}\d{1,2}[A-Z]{1,2}\d{4}$")

# ============================================================================
# 1) SMC LOOKUP (from smc_api.py)
# ============================================================================
def smc_lookup(reg_no: str):
    reg = norm_vehicle(reg_no)
    if len(reg) < 4:
        return None
    try:
        r = requests.post(
            SMC_URL,
            json={"URL": "GetVaahanDetailsByVehicleNo", "Props": [reg], "Token": ""},
            headers={
                "accept": "*/*",
                "content-type": "application/json",
                "origin": "https://www.smcinsurance.com",
                "referer": "https://www.smcinsurance.com/",
                "user-agent": UA_CHROME,
            },
            timeout=30,
        )
        if r.status_code != 200:
            return None
        data = r.json()
        resp = data.get("response")
        if not resp or not isinstance(resp, dict):
            return None
        if resp.get("dataStatus") != 1 or not resp.get("regNo"):
            return None
        return resp
    except Exception:
        return None

# ============================================================================
# 2) APEX RC LOOKUP (from apex_rc.py)
# ============================================================================
def _apex_headers(referer="https://apex.renewbuyinsurance.com/motor/?vehicle=fourWheeler"):
    return {
        "accept": "application/json, text/plain, */*",
        "authorization": "null",
        "referer": referer,
        "user-agent": UA_CHROME,
    }

def apex_rc_lookup(rc: str):
    rc = norm_vehicle(rc)
    if len(rc) < 6:
        return {"status": "error", "message": "Invalid RC number"}

    def _call(url, headers):
        try:
            r = requests.get(url, params={"regn_no": rc, "mobile_no": APEX_MOBILE_NO,
                                          "source": "apex", "originData": "false",
                                          "partner_code": ""},
                             headers=headers, timeout=25)
            try:
                return r.status_code, r.json()
            except Exception:
                return r.status_code, {}
        except Exception as e:
            return 0, {"error": str(e)[:150]}

    with __import__("concurrent.futures").futures.ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(_call, f"{APEX_BASE}/api/v1/vaahan/registration_number/",
                         _apex_headers())
        f2 = pool.submit(_call, f"{APEX_BASE}/cv/api/v1/vaahan/registration_number/",
                         _apex_headers("https://apex.renewbuyinsurance.com/cv/"))
        results = {"motor": f1.result(), "commercial": f2.result()}

    def _extract(payload):
        if not isinstance(payload, dict):
            return None
        if payload.get("status") is True and isinstance(payload.get("vaahan_details"), dict):
            return payload["vaahan_details"]
        if payload.get("chassis_number") or payload.get("engine_number"):
            return payload
        meta = payload.get("meta_data")
        if isinstance(meta, dict):
            signzy = meta.get("signzy_response")
            if isinstance(signzy, dict) and isinstance(signzy.get("result"), dict):
                return signzy["result"]
        return None

    for src in ("motor", "commercial"):
        status, payload = results[src]
        data = _extract(payload)
        if status == 200 and data is not None:
            return {"status": "success", "rc": rc, "matched_source": src,
                    "data": data,
                    "attempts": {k: v[0] for k, v in results.items()}}
    return {"status": "error", "rc": rc, "message": "No record found",
            "attempts": {k: v[0] for k, v in results.items()}}

# ============================================================================
# 3) FTOSINT COMMON (from ftosint_common.py)
# ============================================================================
def ftosint_lookup(reg: str):
    out = {}
    for url in (FTOSINT_FULL, FTOSINT_V3):
        try:
            r = requests.get(url, params={"key": FTOSINT_KEY, "vehicle": reg}, timeout=40)
            r.raise_for_status()
            j = r.json()
        except Exception:
            continue
        if not isinstance(j, dict) or j.get("success") is False:
            continue
        if not any(k in j for k in ("chassis", "chassis_number", "regNo", "registration_number")):
            continue
        for k, v in j.items():
            if v not in (None, "", [], {}) and k not in out:
                out[k] = v
    return out

# ============================================================================
# 4) NAPIX NIC GATEWAY (from nic_gateway.py)
# ============================================================================
_tok_lock = threading.Lock()
_tok = {"value": None, "exp": 0}

def _napix_token(force=False):
    with _tok_lock:
        now = time.time()
        if not force and _tok["value"] and now < _tok["exp"]:
            return _tok["value"]
    r = requests.post(NAPIX_BASE + "/oauth2/token", data={
        "grant_type": "client_credentials", "scope": "napix",
        "client_id": NAPIX_CLIENT_ID, "client_secret": NAPIX_SECRET,
    }, timeout=30)
    r.raise_for_status()
    j = r.json()
    with _tok_lock:
        _tok["value"] = j["access_token"]
        _tok["exp"] = time.time() + int(j.get("expires_in", 3600)) - 60
        return _tok["value"]

def _key_from(ts):
    rev = ts[::-1]
    return (rev[:4] + rev[-4:] + "!~)#@*&^").encode()

def _napix_encrypt(obj, key):
    raw = json.dumps(obj, separators=(",", ":")).encode()
    ct = AES.new(key, AES.MODE_ECB).encrypt(pad(raw, 16))
    return json.dumps({"data": base64.b64encode(base64.b64encode(ct)).decode()},
                      separators=(",", ":"))

def _napix_decrypt(text, key):
    outer = json.loads(text.strip())
    data = outer.get("data") or ""
    for blob in (base64.b64decode(data),
                 base64.b64decode(base64.b64decode(data))):
        try:
            return json.loads(unpad(AES.new(key, AES.MODE_ECB).decrypt(blob), 16).decode())
        except Exception:
            continue
    raise ValueError("decrypt failed")

def napix_call(url, payload):
    if not HAVE_CRYPTO:
        return 599, {"error": "pycryptodome not installed"}
    last = None
    for attempt in (1, 2, 3):
        ts = str(int(time.time() * 1000))
        key = _key_from(ts)
        try:
            r = requests.post(url, data=_napix_encrypt(payload, key), headers={
                "Content-Type": "application/json",
                "Param1": "abcd", "Param2": "2.0.142",
                "Authorization": "Bearer " + _napix_token(force=(attempt == 3)),
                "timestamp": ts, "User-Agent": "okhttp/4.9.2",
            }, timeout=60)
            return r.status_code, _napix_decrypt(r.text, key)
        except Exception as e:
            last = e
            time.sleep(0.4)
    return 599, {"error": str(last)}

# ============================================================================
# 5) VAHAN MOBILE (from vehicle_api_server.py - trimmed)
# ============================================================================
VAHAN_HP = ("https://vahan.parivahan.gov.in/vahanservice/vahan/ui/"
            "statevalidation/homepage.xhtml?statecd=Mzc2MzM2MzAzNjY0MzIzODM3NjIzNjY0MzY2MjM3NDQ0Yw==")
VAHAN_HB = "https://vahan.parivahan.gov.in/vahanservice/vahan/ui/statevalidation/homepage.xhtml"
VAHAN_LI = "https://vahan.parivahan.gov.in/vahanservice/vahan/ui/usermgmt/login.xhtml"
VAHAN_FR = "https://vahan.parivahan.gov.in/vahanservice/vahan/ui/balanceservice/form_reschedule_fitness.xhtml"

_vahan_cache = {}
_mobile_cache_file = os.path.join(os.path.dirname(__file__), "mobile_cache.json")
try:
    if os.path.exists(_mobile_cache_file):
        with open(_mobile_cache_file) as f:
            _vahan_cache = json.load(f)
except Exception:
    pass

def _save_cache():
    try:
        with open(_mobile_cache_file, "w") as f:
            json.dump(_vahan_cache, f)
    except Exception:
        pass

def _extract_vs(html):
    m = re.search(r'<input[^>]*name="javax\.faces\.ViewState"[^>]*value="([^"]+)"', html)
    return m.group(1) if m else None

def _extract_vs_ajax(html):
    m = re.search(r'<update id="j_id1:javax\.faces\.ViewState:0"><!\[CDATA\[(.*?)\]\]></update>', html)
    return m.group(1) if m else None

def fetch_mobile_from_vahan(reg_no, chassis_last5):
    key = f"{reg_no}:{chassis_last5}"
    cached = _vahan_cache.get(key)
    if cached and time.time() - cached.get("_at", 0) < 900:
        return cached.get("mobile")

    sess = requests.Session()
    sess.headers.update({"User-Agent": UA_CHROME})
    sess.verify = False
    ajax_h = {
        "Accept": "application/xml, text/xml, */*; q=0.01",
        "Content-Type": "application/x-www-form-urlencoded",
        "Faces-Request": "partial/ajax",
        "X-Requested-With": "XMLHttpRequest",
        "Origin": "https://vahan.parivahan.gov.in",
    }

    def _rq(url, data=None, headers=None, referer=None):
        hdrs = dict(headers or {})
        if referer:
            hdrs["Referer"] = referer
        try:
            if data is not None:
                return sess.post(url, data=data, headers=hdrs, timeout=12).text
            return sess.get(url, headers=hdrs, timeout=12).text
        except Exception:
            return ""

    try:
        html = _rq(VAHAN_HP)
        vs = _extract_vs(html)
        if not vs:
            return None
        cid_m = re.search(r'<div[^>]*id="(j_idt\d+)"[^>]*class="[^"]*ui-chkbox', html)
        cid = cid_m.group(1) if cid_m else "j_idt193"

        ajax_h["Referer"] = VAHAN_HP
        html = _rq(VAHAN_HB, data={
            "javax.faces.partial.ajax": "true", "homepageformid": "homepageformid",
            "javax.faces.ViewState": vs, "javax.faces.source": "fit_c_office_to",
            "javax.faces.partial.execute": "fit_c_office_to",
            "javax.faces.behavior.event": "change", "javax.faces.partial.event": "change",
            "fit_c_office_to_input": "1",
        }, headers=ajax_h)
        vs = _extract_vs_ajax(html) or vs

        html = _rq(VAHAN_HB, data={
            "javax.faces.partial.ajax": "true", "homepageformid": "homepageformid",
            "javax.faces.ViewState": vs, "javax.faces.source": cid,
            "javax.faces.partial.execute": cid, "javax.faces.partial.render": "proccedHomeButtonId",
            "javax.faces.behavior.event": "change", f"{cid}_input": "on",
        }, headers=ajax_h)
        vs = _extract_vs_ajax(html) or vs

        html = _rq(VAHAN_HB, data={
            "javax.faces.partial.ajax": "true", "homepageformid": "homepageformid",
            "javax.faces.ViewState": vs, "javax.faces.source": "proccedHomeButtonId",
            "javax.faces.partial.execute": "@all", "proccedHomeButtonId": "proccedHomeButtonId",
            f"{cid}_input": "on",
        }, headers=ajax_h)
        vs = _extract_vs_ajax(html) or vs

        dlg_m = re.search(r'id="(j_idt\d+)"[^>]*class="[^"]*ui-button', html)
        dlg = dlg_m.group(1) if dlg_m else "j_idt536"
        html = _rq(VAHAN_HB, data={
            "javax.faces.partial.ajax": "true", "homepageformid": "homepageformid",
            "javax.faces.ViewState": vs, "javax.faces.source": dlg,
            "javax.faces.partial.execute": "@all", dlg: dlg, f"{cid}_input": "on",
        }, headers=ajax_h)
        vs = _extract_vs_ajax(html) or vs

        html = _rq(VAHAN_LI + "?faces-redirect=true", referer=VAHAN_HP)
        vs = _extract_vs(html)
        if not vs:
            return None
        fit_m = re.search(r'id="(j_idt\d+)"[^>]*name="\1"[^>]*type="submit"', html)
        fit = fit_m.group(1) if fit_m else "j_idt506"
        _rq(VAHAN_LI, data={"loginForm": "loginForm", fit: fit,
                            "javax.faces.ViewState": vs,
                            "fitbalcTest": "fitbalcTest", "pur_cd": "86"},
            headers={"Content-Type": "application/x-www-form-urlencoded",
                     "Origin": "https://vahan.parivahan.gov.in"},
            referer=VAHAN_LI + "?faces-redirect=true")

        html = _rq(VAHAN_FR, referer=VAHAN_LI + "?faces-redirect=true")
        vs = _extract_vs(html)
        if not vs:
            return None
        ajax_h["Referer"] = VAHAN_FR
        html = _rq(VAHAN_FR, data={
            "javax.faces.partial.ajax": "true",
            "javax.faces.source": "balanceFeesFine:validate_dtls",
            "javax.faces.partial.execute": "@all",
            "javax.faces.partial.render": "balanceFeesFine:auth_panel",
            "balanceFeesFine:validate_dtls": "balanceFeesFine:validate_dtls",
            "balanceFeesFine": "balanceFeesFine",
            "balanceFeesFine:tf_reg_no": reg_no,
            "balanceFeesFine:tf_chasis_no": chassis_last5,
            "javax.faces.ViewState": vs,
        }, headers=ajax_h)

        mobile = None
        for pat in (r'id="balanceFeesFine:tf_mobile"[^>]*value="(\d{10})"',
                    r'value="(\d{10})"[^>]*id="balanceFeesFine:tf_mobile"'):
            m = re.search(pat, html)
            if m and re.match(r"^[6-9]", m.group(1)):
                mobile = m.group(1)
                break
        if not mobile:
            nums = re.findall(r"\b[6-9]\d{9}\b", html)
            if nums:
                mobile = nums[0]

        if mobile:
            _vahan_cache[key] = {"mobile": mobile, "_at": time.time()}
            _save_cache()
        return mobile
    except Exception as e:
        log.warning("vahan mobile fetch failed: %s", e)
        return None

# ============================================================================
# 6) VAHANDETAILS PROXY (from main.py)
# ============================================================================
def vahandetails_proxy(vehicle):
    vrn = norm_vehicle(vehicle)
    if not VEHICLE_RE.match(vrn):
        raise HTTPException(400, f"Invalid vehicle: {vehicle}")
    try:
        r = requests.get(VAHANDETAILS_URL, headers={
            "Accept": "application/json",
            "Origin": "https://vahandetails.com",
            "Referer": "https://vahandetails.com/",
            "User-Agent": UA_CHROME,
        }, params={"rc_regn_no": vrn}, timeout=30)
        if r.status_code == 200:
            return r.json()
        raise HTTPException(502, f"VahanDetails HTTP {r.status_code}")
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(502, str(e))

# ============================================================================
# 7) VOTER EPIC (from epic_direct.py + epic_api.py)
# ============================================================================
_voter_cache = {}
_voter_lock = threading.Lock()

def _decrypt_captcha_blob(data_b64):
    if not HAVE_CRYPTOGRAPHY:
        raise RuntimeError("cryptography not installed")
    raw = base64.b64decode(data_b64)
    iv, ct = raw[:12], raw[12:]
    return json.loads(AESGCM(ECI_CAPTCHA_KEY).decrypt(iv, ct, None))

def _encrypt_eci_payload(obj):
    aes_key = os.urandom(32)
    iv = os.urandom(12)
    ct = AESGCM(aes_key).encrypt(iv, json.dumps(obj, separators=(",", ":")).encode(), None)
    pub = load_der_public_key(base64.b64decode(ECI_RSA_SPKI_B64))
    enc_key = pub.encrypt(aes_key, _asym_pad.OAEP(
        mgf=_asym_pad.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(), label=None))
    return {"encryptedPayload": base64.b64encode(ct).decode(),
            "encryptedKey": base64.b64encode(enc_key).decode(),
            "iv": base64.b64encode(iv).decode()}

def _ocr(img_bytes):
    if _DDDD is not None:
        try:
            t = "".join(c for c in str(_DDDD.classification(img_bytes)).strip() if c.isalnum())
            if 4 <= len(t) <= 8:
                return t
        except Exception:
            pass
    return ""

def voter_search(epic):
    epic = (epic or "").strip().upper()
    if not re.fullmatch(r"[A-Z0-9]{4,20}", epic):
        raise HTTPException(400, "Invalid EPIC format (4-20 alnum)")

    with _voter_lock:
        hit = _voter_cache.get(epic)
        if hit and time.time() - hit[0] < 600:
            r = dict(hit[1]); r["cached"] = True; return r

    if not HAVE_CURL_CFFI:
        raise HTTPException(500, "curl_cffi not installed")
    if not HAVE_CRYPTOGRAPHY:
        raise HTTPException(500, "cryptography not installed")

    headers = {
        "accept": "application/json, text/plain, */*",
        "applicationname": "ELECTORAL-SEARCH",
        "appname": "ELECTORAL-SEARCH",
        "channelidobo": "ELECTORAL-SEARCH",
        "content-type": "application/json",
        "origin": "https://electoralsearch.eci.gov.in",
        "referer": "https://electoralsearch.eci.gov.in/",
        "user-agent": UA_CHROME,
    }
    sess = creq.Session(impersonate="chrome", headers=headers)
    t0 = time.time()
    last_err = "unknown"

    for attempt in range(1, 7):
        try:
            r = sess.get(f"{ECI_BASE}/captcha-service/getCaptcha/sir", timeout=30)
            if r.status_code == 429:
                time.sleep(5)
                r = sess.get(f"{ECI_BASE}/captcha-service/getCaptcha/sir", timeout=30)
            r.raise_for_status()
            info = _decrypt_captcha_blob(r.json()["data"])
            cap_id, img = info["id"], base64.b64decode(info["captcha"])
        except Exception as e:
            last_err = f"captcha: {e}"
            time.sleep(1.5); continue

        text = _ocr(img)
        if not text:
            last_err = "OCR failed"
            continue

        payload = {"isPortal": True, "epicNumber": epic, "captchaId": cap_id,
                   "captchaData": text, "securityKey": "na", "eSEARCHYNEFjd3S": "1021"}
        sr = sess.post(f"{ECI_BASE}/elastic/search-by-epic-from-national-display-v1",
                       json=_encrypt_eci_payload(payload), timeout=30)
        if sr.status_code == 200:
            data = sr.json()
            rows = data if isinstance(data, list) else [data]
            res = {"success": True, "query": epic, "attempts": attempt,
                   "time_taken_seconds": round(time.time() - t0, 1),
                   "databases_found": len(rows), "data": rows}
            with _voter_lock:
                _voter_cache[epic] = (time.time(), res)
            return res
        last_err = f"HTTP {sr.status_code}"
        time.sleep(min(1.2 * attempt, 4))

    raise HTTPException(502, f"EPIC search failed: {last_err}")

# ============================================================================
# 8) VEHICLE INFO (from vehicle_api_server.py, no 127.0.0.1)
# ============================================================================
def _smc_to_vehicle_format(d):
    return {
        "registration_number": d.get("regNo", ""),
        "registration_date": d.get("regDate", ""),
        "chassis_number": d.get("chassis", ""),
        "engine_number": d.get("engine", ""),
        "class_category": d.get("vehicleClass", ""),
        "make": d.get("manufacturer", ""),
        "model": d.get("vehicle", ""),
        "variant": d.get("variant", ""),
        "fuel_type": d.get("fuelType", ""),
        "owner_name": d.get("owner", ""),
        "permanent_address": d.get("permAddress", ""),
        "correspondence_address": d.get("presentAddress", d.get("permAddress", "")),
        "previous_insurance_carrier": d.get("insuranceCompanyName", ""),
        "previous_policy_number": d.get("insurancePolicyNumber", ""),
        "previous_policy_valid_upto": d.get("insuranceUpto", ""),
        "registered_at": d.get("regAuthority", ""),
        "manufacturing_month_year": d.get("manufacturerMonthYear", ""),
        "cubic_capacity": str(d.get("cubicCapacity", "")),
        "seat_capacity": str(d.get("seatCapacity", "")),
        "financer": d.get("financerName", ""),
        "pucc_number": d.get("puccNumber", ""),
        "pucc_expiry_date": d.get("puccValidUpto", ""),
        "rto_code": str(d.get("rtoCode", "")),
    }

def vehicle_info_full(reg, skip_mobile=False):
    reg = norm_vehicle(reg)
    if len(reg) < 4:
        raise HTTPException(400, "Invalid registration number")

    # 1st source: SMC (direct, no port)
    raw = None
    smc = smc_lookup(reg)
    if smc:
        raw = _smc_to_vehicle_format(smc)

    # 2nd source: Apex RC
    if not raw:
        apex = apex_rc_lookup(reg)
        if apex.get("status") == "success":
            d = apex.get("data") or {}
            raw = {
                "registration_number": reg,
                "chassis_number": (d.get("chassis_number") or "").replace(" ", ""),
                "engine_number": d.get("engine_number") or "",
                "owner_name": d.get("owner_name") or "",
                "make": d.get("maker_description") or d.get("maker") or "",
                "model": d.get("model") or "",
                "fuel_type": d.get("fuel_type") or "",
                "permanent_address": d.get("present_address") or d.get("permanent_address") or "",
            }

    if not raw:
        raise HTTPException(502, "Failed to fetch vehicle data from any source")

    mobile = None
    if not skip_mobile and raw.get("chassis_number") and len(raw["chassis_number"]) >= 5:
        mobile = fetch_mobile_from_vahan(reg, raw["chassis_number"][-5:])

    raw["mobile_number"] = mobile
    raw["mobile_number_found"] = mobile is not None
    return raw

# ============================================================================
# ROUTES
# ============================================================================

@app.get("/")
def root():
    return {
        "service": "All-in-One API",
        "version": "3.0",
        "endpoints": [
            "/health",
            "/docs",
            "/vahan?vehicle=KA01AB1234",
            "/smc?reg_no=MH16BZ7090",
            "/apex-rc?rc=DL2CAF4984",
            "/apex-mobile?vehicle=KA03HL6603",
            "/vehicle-info?registration_number=KL41V3504",
            "/mobile-only?registration_number=KL41V3504",
            "/veh2num?vehicle=KL41V3504",
            "/vehicle?reg=MH16BZ7090  (OSINT)",
            "/vinfo/state?reg=MH16BZ7090",
            "/vinfo/services?reg=MH16BZ7090",
            "/vinfo/hpt?reg=MH16BZ7090",
            "/vinfo/rto?state=WB",
            "/vinfo/districts?state=WB",
            "/vinfo/states",
            "/voter/search/ZNO1150077",
        ],
    }

@app.get("/health")
@app.get("/healthz")
def health():
    return {"status": "ok", "uptime": round(time.time(), 0)}

# --- SMC ---
@app.get("/smc")
def smc_route(reg_no: str = Query(..., min_length=4)):
    v = smc_lookup(reg_no)
    if not v:
        raise HTTPException(404, "no info found")
    return {"success": True, "reg_no": norm_vehicle(reg_no), "data": v}

# --- Apex RC ---
@app.get("/apex-rc")
@app.get("/rc-lookup")
def apex_rc_route(rc: str = Query(...)):
    return apex_rc_lookup(rc)

# --- Apex Mobile (vehicle -> mobile) ---
@app.get("/apex-mobile")
@app.get("/veh2mob")
def apex_mobile_route(vehicle: str = Query(None),
                      reg_no: str = Query(None),
                      number: str = Query(None)):
    reg = norm_vehicle(vehicle or reg_no or number or "")
    if len(reg) < 6:
        raise HTTPException(400, "valid vehicle number required")

    chassis, engine, src = "", "", "none"

    # 1. policyboss
    try:
        v = requests.get("https://rax-xftosint.vercel.app/api/policyboss",
                         params={"number": reg}, timeout=40)
        if v.status_code == 200:
            vd = (v.json().get("data") or {})
            ch = str(vd.get("Chassis_Number") or "").replace(" ", "")
            if len(ch) >= 5:
                chassis, engine, src = ch, str(vd.get("Engin_Number") or ""), "vercel"
    except Exception:
        pass

    # 2. SMC
    if not chassis:
        s = smc_lookup(reg)
        if s:
            ch = str(s.get("chassis") or "").replace(" ", "")
            if len(ch) >= 5:
                chassis, engine, src = ch, s.get("engine") or "", "smc"

    # 3. Apex RC
    if not chassis:
        a = apex_rc_lookup(reg)
        if a.get("status") == "success":
            d = a.get("data") or {}
            ch = (d.get("chassis_number") or "").replace(" ", "")
            if len(ch) >= 5:
                chassis, engine, src = ch, d.get("engine_number") or "", "apex"

    if not chassis or len(chassis) < 5:
        raise HTTPException(404, "chassis not found")

    mobile = fetch_mobile_from_vahan(reg, chassis[-5:])
    return {"success": mobile is not None, "vehicle": reg,
            "chassis_number": chassis, "engine_number": engine,
            "mobile_number": mobile or "", "apex_source": src}

# --- Vahan details proxy ---
@app.get("/vahan")
def vahan_route(vehicle: str = Query(...)):
    return vahandetails_proxy(vehicle)

# --- Vehicle full info ---
@app.get("/vehicle-info")
def vehicle_info_route(registration_number: str = Query(..., min_length=4),
                       skip_mobile: bool = Query(False)):
    return vehicle_info_full(registration_number, skip_mobile)

@app.get("/mobile-only")
def mobile_only_route(registration_number: str = Query(..., min_length=4),
                      chassis: str = Query(None)):
    reg = norm_vehicle(registration_number)
    c5 = chassis
    if not c5:
        s = smc_lookup(reg)
        if s and s.get("chassis"):
            c5 = s["chassis"][-5:]
    if not c5:
        raise HTTPException(404, "Chassis not found")
    m = fetch_mobile_from_vahan(reg, c5)
    return {"success": m is not None, "mobile_number": m}

@app.get("/veh2num")
@app.get("/api/veh2num")
def veh2num_route(registration_number: str = Query(None),
                  vehicle: str = Query(None)):
    reg = norm_vehicle(vehicle or registration_number or "")
    if len(reg) < 4:
        raise HTTPException(400, "provide registration_number or vehicle")
    info = vehicle_info_full(reg, skip_mobile=False)
    return {
        "registration_number": reg,
        "chassis_number": info.get("chassis_number"),
        "engine_number": info.get("engine_number"),
        "owner_name": info.get("owner_name"),
        "mobile_number": info.get("mobile_number"),
    }

# --- Vehicle OSINT (from api.py, Flask→FastAPI) ---
@app.get("/vehicle")
@app.get("/vinfo/vehicle")
def osint_vehicle(reg: str = Query(...)):
    reg = norm_vehicle(reg)
    if len(reg) < 2:
        raise HTTPException(400, "reg required")
    # 1. apex
    a = apex_rc_lookup(reg)
    if a.get("status") == "success":
        return dict(a.get("data") or {}, apex_source=a.get("matched_source", ""))
    # 2. smc
    s = smc_lookup(reg)
    if s:
        return dict(s, apex_source="smc")
    # 3. ftosint fallback
    f = ftosint_lookup(reg)
    if f:
        return dict(f, apex_source="ftosint")
    raise HTTPException(502, "lookup failed")

@app.get("/vinfo/state")
@app.get("/state")
def osint_state(reg: str = Query(...)):
    if len(reg) < 2:
        raise HTTPException(400, "reg required")
    code, out = napix_call(NAPIX_VC + "/masterconfig/getstate_cdOffcd", {"regNo": reg})
    return {"http": code, "reg": reg, "result": out}

@app.get("/vinfo/services")
@app.get("/services")
def osint_services(reg: str = Query(...)):
    if len(reg) < 2:
        raise HTTPException(400, "reg required")
    code, out = napix_call(NAPIX_VC + "/masterconfig/getallowedservicesbyregnno", {"regNo": reg})
    return {"http": code, "reg": reg, "result": out}

@app.get("/vinfo/hpt")
@app.get("/hpt")
def osint_hpt(reg: str = Query(...)):
    if len(reg) < 2:
        raise HTTPException(400, "reg required")
    code, out = napix_call(NAPIX_VC + "/hpt/gethptdetails", {"regNo": reg})
    return {"http": code, "reg": reg, "result": out}

@app.get("/vinfo/rto")
@app.get("/rto")
def osint_rto(state: str = Query(...)):
    if len(state) < 2:
        raise HTTPException(400, "state required")
    code, out = napix_call(NAPIX_VC + "/common/getOfficeListByStateCode",
                           {"stateCode": state.upper()})
    ok = isinstance(out, list) and bool(out)
    return {"http": code, "state": state.upper(), "count": len(out) if ok else 0,
            "offices": out if ok else []}

@app.get("/vinfo/districts")
@app.get("/districts")
def osint_districts(state: str = Query(...)):
    if len(state) < 2:
        raise HTTPException(400, "state required")
    code, out = napix_call(NAPIX_VC + "/common/getdistrictlistbyStateCode",
                           {"stateCode": state.upper()})
    return {"http": code, "state": state.upper(),
            "districts": out if isinstance(out, list) else [],
            "result": None if isinstance(out, list) else out}

@app.get("/vinfo/states")
@app.get("/states")
def osint_states():
    code, out = napix_call(NAPIX_VC + "/common/getstates", {})
    return {"http": code,
            "states": out if isinstance(out, list) else [],
            "result": None if isinstance(out, list) else out}

# --- Voter EPIC ---
@app.get("/voter/search/{epic}")
@app.get("/voter/search")
def voter_route(epic: str = Query(None, alias="epic"), **kw):
    if not epic:
        # path-based
        epic = kw.get("epic")
    return voter_search(epic)

# Path-style route (single arg)
@app.get("/epic/{epic}")
def epic_path(epic: str):
    return voter_search(epic)

if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run(app, host="0.0.0.0", port=port, log_level="info")
