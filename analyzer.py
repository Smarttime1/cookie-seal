"""محرّك مراجعة دفاعي محلي من SMART TIME."""

from __future__ import annotations

import ipaddress

import json

import re

from urllib.parse import urlsplit

_HEADER_NAME = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]+\Z", re.ASCII)

_CTRL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")

def _json(text):
    def distinct(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("JSON فيه مفاتيح مكررة.")
            result[key] = value
        return result
    try:
        result = json.loads(text, object_pairs_hook=distinct)
    except (json.JSONDecodeError, RecursionError):
        raise ValueError("JSON غير صالح.") from None
    if not isinstance(result, dict):
        raise ValueError("المطلوب كائن JSON.")
    return result

def _parse(text):
    """Read a single response as saved text, or headers in a JSON envelope."""
    headers = {}
    context = {}

    def add(name, value):
        if not isinstance(name, str) or not _HEADER_NAME.fullmatch(name):
            raise ValueError("اسم ترويسة HTTP غير صالح.")
        if not isinstance(value, str) or _CTRL.search(value):
            raise ValueError("قيمة ترويسة HTTP غير صالحة.")
        headers.setdefault(name.lower(), []).append(value.strip(" \t"))

    if text.lstrip().startswith(("{", "[")):
        obj = _json(text)
        raw = obj.get("headers", obj)
        if "headers" in obj:
            context = {key: val for key, val in obj.items() if key != "headers"}
        if not isinstance(raw, dict):
            raise ValueError("الحقل headers لازم يكون كائن JSON.")
        for name, values in raw.items():
            if not isinstance(values, list):
                values = [values]
            for value in values:
                add(name, value)
        return headers, context

    lines = text.lstrip("\r\n").split("\n")
    if lines and re.fullmatch(r"HTTP/\d+(?:\.\d+)?[ \t]+[1-5]\d\d(?:[ \t]+[^\r\n]*)?\r?", lines[0]):
        lines = lines[1:]
    for line in lines:
        if line.endswith("\r"):
            line = line[:-1]
        if not line:
            break
        name, sep, value = line.partition(":")
        if not sep:
            raise ValueError("كل سطر لازم يكون ترويسة بصيغة Name: value.")
        add(name, value)
    if not headers and not text.strip():
        raise ValueError("المدخل فارغ؛ استخدم {} لعينة بلا ترويسات.")
    return headers, context

def _add(out, severity, message, fix=None):
    finding = {"severity": severity, "message": message}
    if fix:
        finding["fix"] = fix
    out.append(finding)

def _result(title, out, **details):
    return {"summary": f"{title}: {len(out)} ملاحظة في العينة.", "findings": out, "details": details}

def _cookies(headers, _):
    findings = []
    cookies = headers.get("set-cookie", [])
    if not cookies:
        _add(findings, "info", "لا توجد ترويسة Set-Cookie في العينة.")
    for i, value in enumerate(cookies, 1):
        cookie, *fields = value.split(";")
        name, sep, _val = cookie.partition("=")
        if not sep or not _HEADER_NAME.fullmatch(name.strip()):
            _add(findings, "medium", f"كوكي {i}: صيغة غير صالحة أو غير قابلة للتحليل.")
            continue
        attrs = {}
        for field in fields:
            key, _, val = field.strip().partition("=")
            if key:
                attrs[key.lower()] = val.strip().lower()
        secure = "secure" in attrs
        if not secure:
            _add(findings, "medium", f"كوكي {i}: لا توجد خاصية Secure.",
                 "أضف Secure للكوكيز التي لا تحتاج اتصال HTTP.")
        if "httponly" not in attrs:
            _add(findings, "info", f"كوكي {i}: خاصية HttpOnly غير موجودة.",
                 "فعّلها إذا لم تكن قراءة الكوكي من JavaScript مطلوبة.")
        if attrs.get("samesite") not in ("strict", "lax", "none"):
            _add(findings, "low", f"كوكي {i}: لا توجد سياسة SameSite صريحة وصالحة.")
        if attrs.get("samesite") == "none" and not secure:
            _add(findings, "medium", f"كوكي {i}: SameSite=None من دون Secure، وقد يرفضه المتصفح.")
        if name.strip().lower().startswith("__host-") and (not secure or "domain" in attrs or attrs.get("path") != "/"):
            _add(findings, "medium", f"كوكي {i}: شروط البادئة __Host- غير مستوفاة.")
        if name.strip().lower().startswith("__secure-") and not secure:
            _add(findings, "medium", f"كوكي {i}: البادئة __Secure- تتطلب خاصية Secure.")
    return _result("خصائص الكوكيز", findings, cookies=len(cookies))

def audit(text: str) -> dict:
    if not isinstance(text, str) or len(text) > 1_000_000:
        raise ValueError("أدخل عينة نصية لا تتجاوز مليون محرف.")
    return _cookies(*_parse(text))
