#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""WorkBuddy Token 池：从环境变量自举、自动续期、状态文件持久化。"""

from __future__ import annotations

import base64
import json
import os
import time

import requests

from ..common import STATE_DIR, env

REFRESH_URL = "https://copilot.tencent.com/v2/plugin/auth/token/refresh"
STORE_PATH = os.path.join(STATE_DIR, "workbuddy_tokens.json")
REFRESH_AFTER = 10 * 86400  # 距上次刷新 10 天即续期
EXPIRE_BEFORE = 7 * 86400  # AT 剩余不足 7 天即续期


def _decode_jwt(token: str) -> dict:
    try:
        payload = token.split(".")[1]
        payload += "=" * (4 - len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload))
    except Exception:
        return {}


def jwt_user(token: str) -> str:
    return str(_decode_jwt(token).get("preferred_username", "") or "?")


def jwt_uid(token: str) -> str:
    return str(_decode_jwt(token).get("sub", "") or "")


def jwt_nick(token: str) -> str:
    return str(_decode_jwt(token).get("nickname", "") or "用户")


def parse_env_tokens(raw: str) -> list[tuple[str, str, str]]:
    """解析 WORKBUDDY_REFRESH_TOKEN：每行 手机号:AT:RT，也支持 @ 分隔。"""
    items: list[tuple[str, str, str]] = []
    if not raw:
        return items
    for line in raw.replace("@", "\n").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(":")
        if len(parts) >= 3 and not parts[0].startswith("eyJ"):
            items.append((parts[0].strip(), parts[1].strip(), ":".join(parts[2:]).strip()))
        elif len(parts) == 2 and not parts[0].startswith("eyJ"):
            items.append((parts[0].strip(), "", parts[1].strip()))
        else:
            items.append(("", line, ""))
    return items


def _read_store() -> dict:
    if not os.path.exists(STORE_PATH):
        return {}
    try:
        with open(STORE_PATH, encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _write_store(store: dict) -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(STORE_PATH, "w", encoding="utf-8") as handle:
        json.dump(store, handle, ensure_ascii=False, indent=1)


def _merge_env(store: dict, logger=print) -> bool:
    added = 0
    existing = {entry.get("refresh_token") for entry in store.values()}
    for user, access_token, refresh_token in parse_env_tokens(env("WORKBUDDY_REFRESH_TOKEN")):
        if not refresh_token or refresh_token in existing:
            continue
        key = user or jwt_user(access_token)
        # 状态仓库已有该账号时，旧的环境变量不再覆盖，避免轮换后重复建号
        if key and store.get(key, {}).get("refresh_token"):
            continue
        key = key or "env-%d" % (len(store) + 1)
        store[key] = {
            "refresh_token": refresh_token,
            "access_token": access_token or store.get(key, {}).get("access_token", ""),
        }
        existing.add(refresh_token)
        added += 1
    if added:
        logger("  📝 从 WORKBUDDY_REFRESH_TOKEN 新增 %d 个账号" % added)
        _write_store(store)
    return added > 0


def refresh_one(refresh_token: str) -> tuple[str, str]:
    """返回 (新 AT, 新 RT)；失败时 AT 为空、第二项为错误信息。"""
    session = requests.Session()
    session.trust_env = False
    try:
        response = session.post(
            REFRESH_URL,
            json={},
            timeout=25,
            verify=False,
            headers={
                "X-Refresh-Token": refresh_token,
                "X-Auth-Refresh-Source": "plugin",
                "Content-Type": "application/json",
            },
        )
        payload = response.json()
    except Exception as exc:
        return "", str(exc)[:80]
    inner = payload.get("data") or {}
    if payload.get("code") == 0 and inner.get("accessToken"):
        return inner["accessToken"], inner.get("refreshToken") or refresh_token
    return "", str(payload.get("msg", ""))[:120]


def _needs_refresh(entry: dict, now: float) -> bool:
    access_token = entry.get("access_token", "")
    if not access_token:
        return True
    expires = float(_decode_jwt(access_token).get("exp", 0) or 0)
    try:
        updated = time.mktime(time.strptime(entry.get("updated", ""), "%Y-%m-%d %H:%M"))
    except Exception:
        updated = 0
    return (now - updated > REFRESH_AFTER) or (expires and expires - now < EXPIRE_BEFORE)


def auto_refresh(logger=print) -> None:
    store = _read_store()
    _merge_env(store, logger)
    if not store:
        return
    now = time.time()
    due = {user: entry for user, entry in store.items() if _needs_refresh(entry, now)}
    if not due:
        return
    logger("  🔑 %d 个账号需要续期" % len(due))
    changed = False
    for user, entry in list(due.items()):
        access_token, refresh_token = refresh_one(entry.get("refresh_token", ""))
        if access_token:
            real_user = jwt_user(access_token)
            if real_user and real_user not in ("", "?") and real_user != user:
                store.pop(user, None)
                user = real_user
            store[user] = {
                "refresh_token": refresh_token,
                "access_token": access_token,
                "updated": time.strftime("%Y-%m-%d %H:%M"),
            }
            changed = True
            logger("     🔄 %s 已续期" % user)
        else:
            logger("     ⚠️ %s 续期失败：%s" % (user, refresh_token))
        time.sleep(1)
    if changed:
        _write_store(store)


def _probe(access_token: str) -> bool:
    """用只读接口探活，401/403 视为登录态已失效。"""
    if not access_token:
        return False
    session = requests.Session()
    session.trust_env = False
    try:
        response = session.get(
            "https://www.workbuddy.cn/v2/activity/growth/tasks",
            timeout=20,
            verify=False,
            headers={
                "Authorization": "Bearer " + access_token,
                "Accept": "application/json, text/plain, */*",
                "Origin": "https://www.workbuddy.cn",
                "Referer": "https://www.workbuddy.cn/profile/growth-center",
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) WorkBuddy/5.5.4 Chrome/138.0.7204.251 Electron/37.10.3 Safari/537.36",
            },
        )
        return response.status_code == 200
    except Exception:
        return False


def load_access_tokens(logger=print) -> list[str]:
    """续期后返回全部可用 AT；探活失败的账号强制用 RT 换新。"""
    auto_refresh(logger)
    store = _read_store()
    changed = False
    for user, entry in list(store.items()):
        if _probe(entry.get("access_token", "")):
            continue
        refresh_token = entry.get("refresh_token", "")
        if not refresh_token:
            logger("     ⚠️ %s 登录态失效且无 refresh_token，需要重新提取" % user)
            continue
        access_token, new_refresh = refresh_one(refresh_token)
        if not access_token:
            logger("     ⚠️ %s 登录态失效，续期也失败：%s" % (user, new_refresh))
            continue
        store[user] = {
            "refresh_token": new_refresh,
            "access_token": access_token,
            "updated": time.strftime("%Y-%m-%d %H:%M"),
        }
        changed = True
        logger("     🔄 %s 登录态失效，已自动续期" % user)
        time.sleep(1)
    if changed:
        _write_store(store)
    tokens = [entry.get("access_token", "") for entry in store.values() if entry.get("access_token")]
    if tokens:
        return tokens
    # 兜底：只有 AT 没有 RT 时也能直接跑
    return [access_token for _, access_token, _ in parse_env_tokens(env("WORKBUDDY_REFRESH_TOKEN")) if access_token]


def refresh_all(logger=print) -> int:
    store = _read_store()
    _merge_env(store, logger)
    updated = 0
    for user, entry in list(store.items()):
        access_token, refresh_token = refresh_one(entry.get("refresh_token", ""))
        if not access_token:
            logger("  ⚠️ %s 续期失败：%s" % (user, refresh_token))
            continue
        store[user] = {
            "refresh_token": refresh_token,
            "access_token": access_token,
            "updated": time.strftime("%Y-%m-%d %H:%M"),
        }
        updated += 1
        logger("  🔄 %s 已续期" % user)
        time.sleep(1)
    if updated:
        _write_store(store)
    return updated
