#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
三国咸话（com.yoka.tablepark 8.4.0）每日任务自动化
- 纯 HTTP，不依赖 Frida / 手机界面
- 需要本人账号的 H5 JWT（Authorization: Bearer ...）
- 无第三方 Python 依赖；答题解密用系统 openssl

用法：
    export SGXH_TOKEN='<H5 JWT>'
    python3 sgxh_daily.py            # 执行今日任务
    python3 sgxh_daily.py --check    # 只读状态，不做任何写操作

说明：
- 发帖、评论、点赞、关注、视频任务会真实影响社区账号；脚本会先查任务面板，
  已完成的任务不会重复执行。每日首次运行前建议用 --check 查看状态。
- 3035/3036/3037、5002/5003/5004/5005 需要额外用户、游戏、实名/审核或人工操作，
  脚本只提示，不会伪造。
- Token 不写入日志，不写入状态文件。
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import random
import re
import string
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

API_BASE = "https://api-xh.sanguosha.cn"
FORUM_BASE = "https://wxforum.sanguosha.cn"
XH_BASE = "https://xh.sanguosha.cn"

GAME_ID = 2

# 与抓包一致的 Android WebView UA
USER_AGENT = (
    "Mozilla/5.0 (Linux; Android 14; Pixel 7 Build/AP2A.240905.003; wv) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/130.0.6723.86 "
    "Mobile Safari/537.36"
)

# H5 答题/笔墨演武响应整体 AES-CBC 加密（公开前端 JS 中的同一密钥和 IV）。
QUIZ_AES_KEY = b"fQfFvSi5AF!w2icahmkwqH77#B4WOo3K"
QUIZ_AES_IV = QUIZ_AES_KEY[:16]

# 战绩周报 / 答题页的 RSC 客户端导航状态（抓包值）。
RSC_STATE_TREE = (
    "%5B%22%22%2C%7B%22children%22%3A%5B%22game%22%2C%7B%22children%22%3A%5B"
    "%22bmyw%22%2C%7B%22children%22%3A%5B%22__PAGE__%22%2C%7B%7D%2Cnull%2Cnull"
    "%5D%7D%2Cnull%2Cnull%5D%7D%2Cnull%2Cnull%5D%7D%2Cnull%2Cnull%2Ctrue%5D"
)

DEFAULT_POST_TITLE = "日常打卡 {month}-{day}"
DEFAULT_POST_TEXT = "今日签到打卡，三国杀冲冲冲。"
DEFAULT_COMMENT_TEXT = "每日打卡，支持一下！"

CHANNEL_TASK_LIST = "/task/channel-task/taskList?channelId=2"
APP_TASK_LIST = "/task/app-task-v2/taskList"

# 本次实测已完成、或客观上需要第二人/游戏/审核的任务。
MANUAL_REASONS = {
    3035: "本周冒泡 3 天：脚本会领取每日红点碎片（selfProduce），并在有冒泡值时自动领；每天一次，需累计 3 天。",
    3036: "每周战报：脚本会尝试打开 /h5/week 页面触发；若仍未完成请在 App 内打开一次周报。",
    3037: "每日获赞 1 次：被动任务，需其他用户点赞。",
    5002: "成为社区评议员：需实名、注册满 180 天、规则考试和审核，脚本不代办。",
    5003: "创建语音聊天室：涉及公开房间和房间资料，脚本不代办。",
    5004: "语音房给他人送互动道具：需房间内其他用户。",
    5005: "从 App 启动三国杀移动版：需安装并登录与社区绑定的游戏账号，约 1 小时延迟。",
}

STATE_FILE = Path(
    os.environ.get(
        "SGXH_STATE_FILE",
        str(Path(__file__).resolve().parent / ".sgxh_state.json"),
    )
)

TOKEN = ""
ACCOUNT_LABEL = os.environ.get("SGXH_ACCOUNT_LABEL", "")
ACCOUNT_ENV_NAME = os.environ.get("SGXH_ACCOUNT_ENV_NAME", "SGXH_TOKEN")
MY_APP_ID = 0
MY_FORUM_ID = 0
DRY_RUN = False
ERRORS = []
RUN_LOG = []
RUN_STARTED = time.time()


# ---------------------------------------------------------------------------
# 日志
# ---------------------------------------------------------------------------
def beijing_now() -> datetime:
    return datetime.now(timezone(timedelta(hours=8)))


def log(msg: str) -> None:
    line = f"[{beijing_now().strftime('%H:%M:%S')}] {msg}"
    RUN_LOG.append(line)
    if len(RUN_LOG) > 500:
        del RUN_LOG[: len(RUN_LOG) - 500]
    print(line, flush=True)


def ok(msg: str) -> None:
    log(f"OK  {msg}")


def warn(msg: str) -> None:
    log(f"WARN {msg}")


def err(msg: str) -> None:
    ERRORS.append(msg)
    log(f"ERR {msg}")


def sleep(sec: float) -> None:
    if not DRY_RUN:
        time.sleep(sec)


# ---------------------------------------------------------------------------
# Token 与请求
# ---------------------------------------------------------------------------
def load_token() -> str:
    raw = os.environ.get("SGXH_TOKEN", "").strip()
    if raw:
        return raw[7:].strip() if raw.lower().startswith("bearer ") else raw
    candidates = []
    if os.environ.get("SGXH_TOKEN_FILE"):
        candidates.append(Path(os.environ["SGXH_TOKEN_FILE"]))
    candidates.extend(
        [
            Path(__file__).resolve().parent / ".sgs_token",
            Path.home() / ".sgs_token",
        ]
    )
    for path in candidates:
        try:
            if path.is_file():
                value = path.read_text(encoding="utf-8").strip()
                if value:
                    return value[7:].strip() if value.lower().startswith("bearer ") else value
        except OSError:
            continue
    raise SystemExit(
        "缺少 H5 token：设置环境变量 SGXH_TOKEN，或把 JWT 放到脚本同目录的 .sgs_token（仅本人可读）。"
    )


def jwt_payload(token: str) -> dict:
    try:
        part = token.split(".")[1]
        part += "=" * (-len(part) % 4)
        return json.loads(base64.urlsafe_b64decode(part).decode("utf-8"))
    except Exception:
        return {}


def default_headers(app_version: str = "8.4.0") -> dict:
    return {
        "Authorization": "Bearer " + TOKEN,
        "App-System": "h5",
        "App-Version": app_version,
        "App-Code": "1",
        "X-Requested-With": "com.yoka.tablepark",
        "Origin": "https://xh.sanguosha.cn",
        "Referer": "https://xh.sanguosha.cn/",
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "zh-CN,zh;q=0.9,en-US;q=0.8,en;q=0.7",
        "User-Agent": USER_AGENT,
        "Content-Type": "application/json",
    }


def http_raw(
    method: str,
    url: str,
    body=None,
    headers: dict | None = None,
    timeout: int = 25,
):
    """返回 (status, text)。Token 只放在 header 中，绝不打印。"""
    h = dict(headers or {})
    data = None
    if body is not None:
        if isinstance(body, (bytes, bytearray)):
            data = bytes(body)
        elif isinstance(body, str):
            data = body.encode("utf-8")
        else:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    elif method.upper() == "POST":
        data = b"{}"
    req = urllib.request.Request(url, data=data, method=method.upper(), headers=h)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except Exception as exc:
        return 0, f"{type(exc).__name__}: {exc}"


def parse_json(text: str):
    try:
        return json.loads(text)
    except Exception:
        return None


def api_raw(
    method: str,
    path: str,
    body=None,
    *,
    app_version: str = "8.4.0",
    base: str = API_BASE,
    extra_headers: dict | None = None,
):
    url = base + path
    headers = default_headers(app_version)
    if extra_headers:
        headers.update(extra_headers)
    return http_raw(method, url, body=body, headers=headers)


def api_json(
    method: str,
    path: str,
    body=None,
    *,
    app_version: str = "8.4.0",
    base: str = API_BASE,
):
    status, text = api_raw(
        method, path, body, app_version=app_version, base=base
    )
    data = parse_json(text)
    if data is None:
        log(f"非 JSON 响应 {method} {path}: HTTP {status} {text[:120]}")
    return status, data


def decrypt_aes(text: str) -> str:
    """H5 答题接口的 AES-CBC/PKCS7 解密；key 为 32 字节，IV 为 key 前 16 字节。"""
    text = text.strip()
    try:
        proc = subprocess.run(
            [
                "openssl",
                "enc",
                "-d",
                "-aes-256-cbc",
                "-base64",
                "-A",
                "-K",
                QUIZ_AES_KEY.hex(),
                "-iv",
                QUIZ_AES_IV.hex(),
            ],
            input=text.encode("utf-8"),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=15,
        )
    except FileNotFoundError:
        raise RuntimeError("系统缺少 openssl，无法解密答题接口")
    if proc.returncode != 0:
        raise RuntimeError(
            "答题接口解密失败：" + proc.stderr.decode("utf-8", "replace")[:120]
        )
    return proc.stdout.decode("utf-8", "replace")


def api_decrypt_json(
    method: str,
    path: str,
    body=None,
    *,
    app_version: str = "5.2.1",
):
    status, text = api_raw(method, path, body, app_version=app_version)
    parsed = parse_json(text)
    if parsed is not None:
        return status, parsed
    try:
        plain = decrypt_aes(text)
        return status, json.loads(plain)
    except Exception as exc:
        log(f"答题接口响应无法解密 {method} {path}: {exc}")
        return status, None


def forum_get(path: str):
    return api_json("GET", path, base=FORUM_BASE)


def task_list(kind: str):
    path = CHANNEL_TASK_LIST if kind == "channel" else APP_TASK_LIST
    status, data = api_json("GET", path)
    if not isinstance(data, dict) or data.get("code") != 1000:
        log(f"读取任务面板失败 {kind}: HTTP {status} {str(data)[:180]}")
        return []
    return data.get("data") or []


def all_tasks(kind: str) -> list[dict]:
    raw = task_list(kind)
    if kind == "channel":
        return [t for t in raw if isinstance(t, dict)]
    out = []
    for category in raw:
        if isinstance(category, dict):
            for task in category.get("taskInfos") or []:
                if isinstance(task, dict):
                    task = dict(task)
                    task["_clazz_desc"] = category.get("taskClazzDesc")
                    out.append(task)
    return out


def find_task(tasks: list[dict], task_id: int) -> dict | None:
    for task in tasks:
        if int(task.get("taskId") or 0) == int(task_id):
            return task
    return None


def task_completed(task: dict | None) -> bool:
    if not task:
        return False
    return int(task.get("progressStatus") or -1) in (1, 2)


def wait_task(kind: str, task_id: int, timeout: int = 45, target: int | None = None):
    """等待任务进度落库，返回最新任务对象。"""
    deadline = time.time() + timeout
    last = None
    while True:
        tasks = all_tasks(kind)
        task = find_task(tasks, task_id)
        last = task
        if task:
            progress = int(task.get("currentProgressValue") or 0)
            if task_completed(task) or (target is not None and progress >= target):
                return task
        if time.time() >= deadline:
            return last
        sleep(2)


def claim_rewards(label: str = "领奖") -> None:
    if DRY_RUN:
        return
    for kind in ("channel", "app"):
        for task in all_tasks(kind):
            if int(task.get("progressStatus") or 0) != 1:
                continue
            pid = task.get("taskProgressId")
            if not pid:
                continue
            if kind == "channel":
                status, data = api_json(
                    "POST",
                    "/task/channel-task/getReward",
                    {"taskProgressId": pid},
                )
            else:
                status, data = api_json(
                    "POST",
                    "/task/app-task-v2/getReward",
                    {"taskProgressId": str(pid)},
                )
            if isinstance(data, dict) and data.get("code") == 1000:
                ok(f"{label}: {task.get('taskDesc')} (task {task.get('taskId')})")
            else:
                warn(
                    f"{label}失败: {task.get('taskDesc')} → HTTP {status} "
                    f"{str(data)[:160]}"
                )
            sleep(0.3)


# ---------------------------------------------------------------------------
# 状态文件
# ---------------------------------------------------------------------------
def today_key() -> str:
    return beijing_now().strftime("%Y-%m-%d")


def load_state() -> dict:
    try:
        state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        if state.get("date") == today_key():
            return state
    except Exception:
        pass
    return {"date": today_key()}


def save_state(state: dict) -> None:
    state["date"] = today_key()
    try:
        STATE_FILE.write_text(
            json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        try:
            STATE_FILE.chmod(0o600)
        except OSError:
            pass
    except OSError as exc:
        warn(f"状态文件写入失败: {exc}")


# ---------------------------------------------------------------------------
# 基础业务：签到 / 任务奖励
# ---------------------------------------------------------------------------
def do_sign_in() -> None:
    status, data = api_json("GET", f"/user/sign/home?gameId={GAME_ID}")
    if not isinstance(data, dict) or data.get("code") != 1000:
        err(f"签到状态读取失败: HTTP {status} {str(data)[:160]}")
        return
    home = data.get("data") or {}
    if home.get("todaySigned"):
        log(
            f"签到：今日已签到（本周 {home.get('weekDays', 0)} 天 / "
            f"本月 {home.get('monthDays', 0)} 天）"
        )
        return
    if DRY_RUN:
        log("签到：今日未签到（--check，不执行）")
        return
    status, data = api_json(
        "POST",
        f"/user/sign/checkin?gameId={GAME_ID}",
        {"gameId": GAME_ID},
    )
    if not isinstance(data, dict) or data.get("code") != 1000:
        err(f"签到失败: HTTP {status} {str(data)[:200]}")
        return
    rewards = (data.get("data") or {}).get("rewards") or []
    got = "、".join(
        f"{r.get('name')}×{r.get('rewardNum')}" for r in rewards if r.get("name")
    )
    ok(f"签到成功{'，获得 ' + got if got else ''}")
    status, data = api_json("GET", f"/user/sign/home?gameId={GAME_ID}")
    if isinstance(data, dict) and data.get("code") == 1000:
        home = data.get("data") or {}
        log(
            f"签到后：本周 {home.get('weekDays', 0)} 天 / "
            f"本月 {home.get('monthDays', 0)} 天，今日已签到={home.get('todaySigned')}"
        )
    # 月累计/周累计奖励由服务端在签到时自动发放；节点若还提供 taskProgressId，
    # 可在此处按需领取，但当前抓包未见独立的周/月领取接口。
    sleep(0.5)


# ---------------------------------------------------------------------------
# 社区任务（活动好礼 / 社区任务）
# ---------------------------------------------------------------------------
def fetch_posts(page: int = 1, page_size: int = 30) -> list[dict]:
    status, data = api_json(
        "POST",
        "/postings/list/v2",
        {"page": page, "pageSize": page_size, "gameId": GAME_ID},
    )
    if not isinstance(data, dict) or data.get("code") != 1000:
        log(f"帖子列表失败: HTTP {status} {str(data)[:160]}")
        return []
    out = []
    for item in data.get("data") or []:
        if not isinstance(item, dict):
            continue
        info = item.get("postListInfo") or (
            (item.get("postListVO") or {}).get("postListInfo") or {}
        )
        if info.get("id"):
            out.append(info)
    return out


def is_my_post(post: dict) -> bool:
    uid = post.get("userId")
    try:
        return int(uid or 0) in (MY_APP_ID, MY_FORUM_ID)
    except (TypeError, ValueError):
        return False


def do_channel_like() -> None:
    task = find_task(all_tasks("channel"), 3030)
    if not task:
        return
    if int(task.get("progressStatus") or -1) >= 1:
        log("点赞任务 3030：已完成/可领，跳过")
        return
    target = int(task.get("targetProgressValue") or 5)
    current = int(task.get("currentProgressValue") or 0)
    need = max(0, target - current)
    if need == 0:
        return
    posts = []
    for page in (1, 2):
        posts.extend(fetch_posts(page))
        if len(posts) >= need + 4:
            break
    candidates = [p for p in posts if not p.get("ifLike") and not is_my_post(p)]
    if not candidates:
        warn("点赞任务 3030：没有可点的新帖子")
        return
    if DRY_RUN:
        log(f"点赞任务 3030：待补 {need} 次（--check，不执行）")
        return
    done = 0
    for post in candidates[:need]:
        status, data = api_json(
            "POST",
            "/postings/sgxh/post/upvote",
            {"postId": post.get("id"), "isUpvote": 1},
        )
        if isinstance(data, dict) and data.get("code") == 1000:
            done += 1
        else:
            warn(
                f"点赞失败 #{post.get('id')}: HTTP {status} {str(data)[:120]}"
            )
        sleep(1.2)
    log(f"点赞任务 3030：已执行 {done}/{need}")
    updated = wait_task("channel", 3030)
    if updated:
        log(
            f"点赞任务 3030：进度 {updated.get('currentProgressValue')}/"
            f"{updated.get('targetProgressValue')}，状态 {updated.get('progressStatus')}"
        )


def do_channel_browse() -> None:
    task = find_task(all_tasks("channel"), 3029)
    if not task:
        return
    if int(task.get("progressStatus") or -1) >= 1:
        log("浏览任务 3029：已完成/可领，跳过")
        return
    target = int(task.get("targetProgressValue") or 1)
    current = int(task.get("currentProgressValue") or 0)
    need = max(0, target - current)
    if need == 0:
        return
    posts = [p for p in fetch_posts(1, 20) if not is_my_post(p)]
    if not posts:
        warn("浏览任务 3029：没有可浏览的帖子")
        return
    if DRY_RUN:
        log(f"浏览任务 3029：待浏览 {need} 次（--check，不执行）")
        return
    for post in posts[:need]:
        status, _ = forum_get(f"/api/topics/{post.get('id')}?include=user%2Clabel")
        _, data = api_json(
            "POST", "/task/sgxh-task/updateTaskProgress", {"operateType": 1}
        )
        log(
            f"浏览帖子 #{post.get('id')}：HTTP {status} / 上报 "
            f"{(data or {}).get('code') if isinstance(data, dict) else '?'}"
        )
        sleep(0.8)
    updated = wait_task("channel", 3029)
    if updated:
        log(
            f"浏览任务 3029：进度 {updated.get('currentProgressValue')}/"
            f"{updated.get('targetProgressValue')}，状态 {updated.get('progressStatus')}"
        )


def do_channel_share() -> None:
    task = find_task(all_tasks("channel"), 3033)
    if not task:
        return
    if int(task.get("progressStatus") or -1) >= 1:
        log("分享任务 3033：已完成/可领，跳过")
        return
    if DRY_RUN:
        log("分享任务 3033：待执行（--check，不执行）")
        return
    _, data = api_json(
        "POST",
        "/task/sgxh-task/updateTaskProgress",
        {"operateType": 2, "gameId": GAME_ID},
    )
    if isinstance(data, dict) and data.get("code") == 1000:
        ok("分享任务 3033：进度已上报")
        wait_task("channel", 3033)
    else:
        err(f"分享任务 3033 失败: {str(data)[:160]}")


def do_channel_weekly_report() -> None:
    task = find_task(all_tasks("channel"), 3036)
    if not task:
        return
    if int(task.get("progressStatus") or -1) >= 1:
        log("每周战报任务 3036：已完成/可领，跳过")
        return
    if DRY_RUN:
        log("每周战报任务 3036：待打开周报页（--check，不执行）")
        return
    headers = default_headers("8.4.0")
    headers["Cookie"] = "sessionid=Bearer " + TOKEN
    headers["Accept"] = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
    status, _ = http_raw(
        "GET",
        XH_BASE + "/h5/week?fullscreen=1",
        headers=headers,
    )
    log(f"每周战报页：HTTP {status}")
    updated = wait_task("channel", 3036, timeout=20)
    if updated:
        log(
            f"每周战报任务 3036：进度 {updated.get('currentProgressValue')}/"
            f"{updated.get('targetProgressValue')}，状态 {updated.get('progressStatus')}"
        )


def do_channel_post(state: dict) -> None:
    task = find_task(all_tasks("channel"), 3031)
    if not task:
        return
    if int(task.get("progressStatus") or -1) >= 1:
        log("发帖任务 3031：已完成/可领，跳过")
        return
    if state.get("post_done"):
        log("发帖任务 3031：今日已发过（本地状态），不再重复发帖")
        return
    if DRY_RUN:
        log("发帖任务 3031：待发帖（--check，不执行）")
        return
    now = beijing_now()
    title = os.environ.get("SGXH_POST_TITLE", DEFAULT_POST_TITLE).format(
        month=now.month, day=now.day
    )
    text = os.environ.get("SGXH_POST_TEXT", DEFAULT_POST_TEXT)
    content = json.dumps(
        [{"children": [{"text": text}], "type": "paragraph"}],
        ensure_ascii=False,
    )
    payload = {
        "content": content,
        "gameId": GAME_ID,
        "labelId": int(os.environ.get("SGXH_POST_LABEL_ID", "4") or 4),
        "postingsType": 1,
        "title": title,
        "topicIds": [],
        "vodList": [],
        "vote": None,
        "htmlContent": "",
        "bgmId": None,
        "scheduledPost": None,
        "lotteryJson": None,
    }
    status, data = api_json("POST", "/postings/sendPost", payload)
    if not isinstance(data, dict) or data.get("code") != 1000:
        err(f"发帖任务 3031 失败: HTTP {status} {str(data)[:200]}")
        return
    post_id = data.get("data")
    ok(f"发帖成功: {title}（id {post_id}）")
    state["post_done"] = True
    save_state(state)
    # 活动侧进度上报；失败不重发帖，交给 wait_task/面板后续刷新。
    _, up = api_json(
        "POST",
        "/user/act-user-task/updateTaskProgress",
        {
            "channelId": 2,
            "postId": post_id,
            "operationType": 1,
            "gameId": GAME_ID,
        },
    )
    if isinstance(up, dict) and up.get("code") == 1000:
        log("发帖活动任务进度已上报")
    sleep(1.0)
    updated = wait_task("channel", 3031)
    if updated and not task_completed(updated):
        warn(
            "发帖任务 3031 尚未变为可领取；已记录本地状态避免重复发帖，"
            "稍后再次运行会自动补领/刷新。"
        )


def do_channel_fish() -> None:
    task = find_task(all_tasks("channel"), 3034)
    if not task:
        return
    if int(task.get("progressStatus") or -1) >= 1:
        log("鱼塘周任务 3034：已完成/可领，跳过")
        return
    if DRY_RUN:
        log("鱼塘周任务 3034：待摸鱼（--check，不执行）")
        return
    _, data = api_json(
        "POST",
        "/user/fishPond/friendRank?page=1&pageNum=1&pageSize=30",
        {"page": 1, "pageNum": 1, "pageSize": 30},
    )
    if not isinstance(data, dict) or data.get("code") != 1000:
        warn(f"鱼塘排行读取失败: {str(data)[:140]}")
        return
    info = data.get("data") or {}
    remain = int(info.get("selfRemainStealCount") or 0)
    self_id = (info.get("self") or {}).get("userId")
    friends = [
        x
        for x in (info.get("list") or [])
        if x
        and x.get("userId")
        and x.get("userId") != self_id
        and x.get("canSteal") is not False
    ]
    if remain <= 0:
        log("鱼塘周任务 3034：今日摸鱼次数已用完")
        return
    if not friends:
        log("鱼塘周任务 3034：没有可摸的互关好友")
        return
    target = friends[0]
    _, steal = api_json(
        "POST", "/user/fishPond/steal", {"targetUserId": target.get("userId")}
    )
    if isinstance(steal, dict) and steal.get("code") == 1000:
        ok(f"鱼塘摸鱼成功: {target.get('nickname') or target.get('userId')}")
        wait_task("channel", 3034)
    else:
        warn(f"鱼塘摸鱼失败: {str(steal)[:160]}")


def do_channel_bubble() -> None:
    task = find_task(all_tasks("channel"), 3035)
    if not task:
        return
    if int(task.get("progressStatus") or -1) >= 1:
        return
    _, home = api_json("POST", "/user/fishPond/userHome", {})
    if not isinstance(home, dict) or home.get("code") != 1000:
        warn(f"冒泡状态读取失败: {str(home)[:140]}")
        return
    data = home.get("data") or {}
    pond_id = data.get("pondId") or 1
    # 用户确认的「咸鱼百市点击红点碎片」动作：每日鱼类碎片领取。
    # 该动作会让本周冒泡任务 3035 进度 +1（2026-12-27 实测 1/3 -> 2/3）。
    if not data.get("dailyShardClaimed"):
        if DRY_RUN:
            log(f"冒泡周任务 3035：可领取每日红点碎片（pondId={pond_id}，--check，不执行）")
        else:
            _, shard = api_json(
                "GET", f"/user/fishPond/selfProduce?pondId={pond_id}"
            )
            if isinstance(shard, dict) and shard.get("code") == 1000:
                ok("鱼塘每日红点碎片已领取")
                wait_task("channel", 3035)
                _, home = api_json("POST", "/user/fishPond/userHome", {})
                if isinstance(home, dict) and home.get("code") == 1000:
                    data = home.get("data") or {}
            else:
                warn(f"鱼塘每日红点碎片领取失败: {str(shard)[:160]}")
    value = int(data.get("dailyBubbleValue") or 0)
    if value <= 0 or data.get("dailyBubbleValueClaimed"):
        log("冒泡周任务 3035：今日暂无可领冒泡值（该值由摸鱼/互动产生）")
        return
    if DRY_RUN:
        log(f"冒泡周任务 3035：可领 {value}（--check，不执行）")
        return
    _, claim = api_json(
        "POST", "/user/fishPond/claimDailyBubbleValue", {"gameId": GAME_ID}
    )
    if isinstance(claim, dict) and claim.get("code") == 1000:
        ok(f"冒泡值已领取: {value}")
        wait_task("channel", 3035)
    else:
        warn(f"冒泡值领取失败: {str(claim)[:160]}")


# ---------------------------------------------------------------------------
# 赚社区币（每日赚币 / 活跃 / 进阶 / 限时）
# ---------------------------------------------------------------------------
def do_app_comment(state: dict) -> None:
    task = find_task(all_tasks("app"), 3001)
    if not task:
        return
    if int(task.get("progressStatus") or -1) >= 1:
        log("评论任务 3001：已完成/可领，跳过")
        return
    if state.get("comment_done"):
        log("评论任务 3001：今日已评论（本地状态），不再重复评论")
        return
    if DRY_RUN:
        log("评论任务 3001：待评论（--check，不执行）")
        return
    posts = [p for p in fetch_posts(1, 20) if not is_my_post(p)]
    if not posts:
        warn("评论任务 3001：没有可评论的帖子")
        return
    post = random.choice(posts[: min(8, len(posts))])
    content = os.environ.get("SGXH_COMMENT_TEXT", DEFAULT_COMMENT_TEXT)
    _, reply = api_json(
        "POST",
        "/postings/releaseReply",
        {
            "postId": post.get("id"),
            "content": content,
            "images": [],
            "gameId": GAME_ID,
            "replyCommenter": 0,
            "pageId": "",
        },
    )
    if not isinstance(reply, dict) or reply.get("code") != 1000:
        err(f"评论任务 3001 失败: {str(reply)[:200]}")
        return
    ok(f"评论成功: 帖子 #{post.get('id')} " f"{str(post.get('title') or '')[:20]}")
    state["comment_done"] = True
    save_state(state)
    sleep(1.0)
    updated = wait_task("app", 3001)
    if updated and not task_completed(updated):
        warn("评论 3001 进度暂未变为可领取；稍后运行会自动刷新/补领。")


def do_app_follow_official() -> None:
    task = find_task(all_tasks("app"), 3101)
    if not task:
        return
    if int(task.get("progressStatus") or -1) >= 1:
        log("关注官方任务 3101：已完成/可领，跳过")
        return
    target = int(task.get("targetProgressValue") or 3)
    current = int(task.get("currentProgressValue") or 0)
    need = max(0, target - current)
    if need == 0:
        return
    _, data = api_json("GET", "/user/recommendUser/officialUsers")
    if not isinstance(data, dict) or data.get("code") != 1000:
        warn(f"官方用户列表读取失败: {str(data)[:140]}")
        return
    users = [
        u
        for u in (data.get("data") or [])
        if isinstance(u, dict) and u.get("id") and int(u.get("focusStatus") or 0) == 0
    ]
    if DRY_RUN:
        log(f"关注官方任务 3101：待关注 {min(need, len(users))} 人（--check，不执行）")
        return
    done = 0
    for user in users[:need]:
        _, followed = api_json(
            "POST",
            "/user/focus/operate",
            {"gameId": 1, "opUserId": user.get("id"), "type": 1},
        )
        if isinstance(followed, dict) and followed.get("code") == 1000:
            done += 1
            log(f"关注官方用户: {user.get('name') or user.get('id')}")
        sleep(1.0)
    log(f"关注官方任务 3101：已关注 {done}/{need}")
    updated = wait_task("app", 3101)
    if updated:
        log(
            f"关注官方任务 3101：进度 {updated.get('currentProgressValue')}/"
            f"{updated.get('targetProgressValue')}，状态 {updated.get('progressStatus')}"
        )


def do_app_video() -> None:
    task = find_task(all_tasks("app"), 4004)
    if not task:
        return
    if int(task.get("progressStatus") or -1) >= 1:
        log("进阶视频任务 4004：已完成/可领，跳过")
        return
    target = int(task.get("targetProgressValue") or 20)
    current = int(task.get("currentProgressValue") or 0)
    need = max(0, target - current)
    if need == 0:
        return
    if DRY_RUN:
        log(f"进阶视频任务 4004：待观看+点赞 {need} 个（--check，不执行）")
        return
    videos = []
    seen = set()
    for page in range(1, 7):
        _, data = api_json(
            "GET", f"/postings/sgsVideoList?page={page}&pageSize=20&gameId={GAME_ID}"
        )
        if not isinstance(data, dict) or data.get("code") != 1000:
            break
        for item in (data.get("data") or {}).get("list") or []:
            if not isinstance(item, dict):
                continue
            info = item.get("postListInfo") or (
                (item.get("postListVO") or {}).get("postListInfo") or {}
            )
            pid = info.get("id")
            if not pid or pid in seen:
                continue
            seen.add(pid)
            if info.get("ifLike") is not True and not is_my_post(info):
                videos.append(pid)
        if len(videos) >= need + 5:
            break
    if not videos:
        warn("进阶视频任务 4004：没有可处理的视频贴")
        return
    done = 0
    for pid in videos[:need]:
        _, watched = api_json(
            "GET", f"/postings/sgsVideoWatchLog?postId={pid}"
        )
        _, liked = api_json(
            "POST",
            "/postings/postLike",
            {"postId": pid, "like": True, "gameId": GAME_ID, "likeType": 1},
        )
        if (
            isinstance(watched, dict)
            and watched.get("code") == 1000
            and isinstance(liked, dict)
            and liked.get("code") == 1000
        ):
            done += 1
            log(f"视频 #{pid} 已观看+点赞 ({done}/{need})")
        else:
            warn(
                f"视频 #{pid} 处理异常: watch={str(watched)[:80]} like={str(liked)[:80]}"
            )
        sleep(1.2)
    log(f"进阶视频任务 4004：已处理 {done}/{need}")
    updated = wait_task("app", 4004, timeout=60)
    if updated:
        log(
            f"进阶视频任务 4004：进度 {updated.get('currentProgressValue')}/"
            f"{updated.get('targetProgressValue')}，状态 {updated.get('progressStatus')}"
        )


# ---------------------------------------------------------------------------
# 答题英雄 / 笔墨演武（H5）
# ---------------------------------------------------------------------------
def fetch_quiz_questions() -> list[dict]:
    """从笔墨演武 battle 页的 Next.js RSC 数据中取当次 10 题和答案。"""
    rsc = "".join(random.choices(string.ascii_lowercase + string.digits, k=5))
    url = XH_BASE + "/h5/game/bmyw/battle?_rsc=" + rsc
    headers = {
        "Cookie": "sessionid=Bearer " + TOKEN,
        "RSC": "1",
        "Next-Url": "/game/bmyw",
        "Next-Router-State-Tree": RSC_STATE_TREE,
        "Accept": "*/*",
        "Accept-Encoding": "identity",
        "X-Requested-With": "com.yoka.tablepark",
        "Referer": "https://xh.sanguosha.cn/h5/game/bmyw?topSafeArea=39",
        "User-Agent": USER_AGENT,
    }
    status, text = http_raw("GET", url, headers=headers)
    if status != 200:
        warn(f"笔墨演武题目页 HTTP {status}")
        return []
    decoder = json.JSONDecoder()
    for match in re.finditer(r'"data"\s*:\s*', text):
        start = match.end()
        if start >= len(text) or text[start] != "[":
            continue
        try:
            value, _ = decoder.raw_decode(text[start:])
        except Exception:
            continue
        if (
            isinstance(value, list)
            and value
            and isinstance(value[0], dict)
            and "question" in value[0]
            and "answer" in value[0]
        ):
            return value
    warn("笔墨演武题目页未找到题目数据（可能今日已完成或入口状态变化）")
    return []


def do_quiz() -> None:
    if os.environ.get("SGXH_QUIZ", "1") == "0":
        log("答题英雄/笔墨演武：已通过 SGXH_QUIZ=0 关闭")
        return
    status, info = api_decrypt_json(
        "GET", "/sgxh/go/api/brainstorm/v1/getQaInfo"
    )
    if not isinstance(info, dict) or info.get("code") != 0:
        warn(f"笔墨演武状态读取失败: HTTP {status} {str(info)[:160]}")
        return
    data = info.get("data") or {}
    log(
        "笔墨演武：今日已完成={}，挑战次数={}，耐久值={}/{}，贡献值={}".format(
            data.get("is_today_finish"),
            data.get("today_times"),
            data.get("current_value"),
            data.get("total_value"),
            data.get("my_value"),
        )
    )
    if data.get("is_today_finish"):
        log("答题英雄/笔墨演武：今日已完成，跳过")
        return
    if int(data.get("today_times") or 0) >= 5:
        log("答题英雄/笔墨演武：今日 5 次机会已用完，跳过")
        return
    if DRY_RUN:
        log("答题英雄/笔墨演武：待答题（--check，不执行）")
        return
    questions = fetch_quiz_questions()
    if not questions:
        return
    answers = [int(q.get("answer") or 0) for q in questions]
    log(f"笔墨演武：取到 {len(questions)} 题，答案序列 {answers}")
    _, result = api_decrypt_json(
        "POST",
        "/sgxh/go/api/brainstorm/v1/submitQa",
        {"answers": answers},
    )
    if not isinstance(result, dict) or result.get("code") != 0:
        warn(f"笔墨演武提交失败: {str(result)[:200]}")
        return
    rd = result.get("data") or {}
    ok(
        f"笔墨演武提交成功：获得贡献值 {rd.get('get_value')}，"
        f"社区币 {rd.get('get_coin')}"
    )
    # 若本期奖励可领，顺带领取（页面“领取奖励”对应 getQaBonus）。
    _, info2 = api_decrypt_json(
        "GET", "/sgxh/go/api/brainstorm/v1/getQaInfo"
    )
    if isinstance(info2, dict) and info2.get("code") == 0:
        d2 = info2.get("data") or {}
        log(
            f"笔墨演武刷新：今日已完成={d2.get('is_today_finish')}，"
            f"本期可领奖={d2.get('is_bonus')}"
        )
        if d2.get("is_bonus"):
            _, bonus = api_decrypt_json(
                "POST", "/sgxh/go/api/brainstorm/v1/getQaBonus", {}
            )
            log(f"笔墨演武阶段奖励领取: {str(bonus)[:160]}")


# ---------------------------------------------------------------------------
# 汇总
# ---------------------------------------------------------------------------
def report_remaining() -> None:
    print("\n========== 今日未自动完成 / 手工项 ==========")
    channel = all_tasks("channel")
    app = all_tasks("app")
    shown = False
    for task, kind in [(t, "channel") for t in channel] + [(t, "app") for t in app]:
        if int(task.get("progressStatus") or -1) in (1, 2):
            continue
        tid = int(task.get("taskId") or 0)
        reason = MANUAL_REASONS.get(tid)
        if not reason:
            if kind == "channel" and tid == 3036:
                reason = MANUAL_REASONS[3036]
            elif kind == "channel" and tid == 3037:
                reason = MANUAL_REASONS[3037]
            elif tid == 5004:
                reason = MANUAL_REASONS[5004]
            elif tid == 5005:
                reason = MANUAL_REASONS[5005]
            elif tid == 5002:
                reason = MANUAL_REASONS[5002]
            elif tid == 5003:
                reason = MANUAL_REASONS[5003]
        if reason:
            shown = True
            log(
                f"{tid} {task.get('taskDesc')} "
                f"({task.get('currentProgressValue', 0)}/{task.get('targetProgressValue', 0)}): "
                f"{reason}"
            )
        else:
            shown = True
            log(
                f"{tid} {task.get('taskDesc')} "
                f"({task.get('currentProgressValue', 0)}/{task.get('targetProgressValue', 0)}): "
                "未自动处理（请查看面板）"
            )
    if not shown:
        log("没有未完成的可见任务（或全部任务均已领取）。")
    active = next((t for t in app if t.get("taskId") == 3101), None)
    if active and task_completed(active):
        log("活跃任务当前已全部可见项完成；15 天全 7 项额外奖励接口需在面板可领时再确认。")


def write_run_summary() -> None:
    """把本轮个人运行结果写到对应账号的独立 JSON，供 APK 按设备读取。"""
    env_name = str(ACCOUNT_ENV_NAME or "SGXH_TOKEN")
    if env_name == "SGXH_TOKEN_FILE" or not re.fullmatch(
        r"SGXH_TOKEN(?:_[A-Za-z0-9_]{1,32})?", env_name
    ):
        env_name = "SGXH_TOKEN"
    candidates = []
    if os.environ.get("SGXH_SUMMARY_DIR"):
        candidates.append(Path(os.environ["SGXH_SUMMARY_DIR"]))
    candidates.append(Path("/ql/data/log/sgxh_summary"))
    candidates.append(STATE_FILE.parent / "sgxh_summary")
    target = None
    for directory in candidates:
        try:
            directory.mkdir(parents=True, exist_ok=True)
            os.chmod(directory, 0o755)
            target = directory
            break
        except OSError:
            continue
    if target is None:
        return
    try:
        token_exp = jwt_payload(TOKEN).get("exp") if TOKEN else None
    except Exception:
        token_exp = None
    payload = {
        "env_name": env_name,
        "label": ACCOUNT_LABEL or "legacy",
        "date": beijing_now().strftime("%Y-%m-%d"),
        "started_at": int(RUN_STARTED),
        "finished_at": int(time.time()),
        "ok": not ERRORS,
        "error_count": len(ERRORS),
        "errors": ERRORS[:20],
        "token_exp": token_exp,
        "log": RUN_LOG[-400:],
    }
    try:
        temp = target / (env_name + ".json.tmp")
        temp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        os.chmod(temp, 0o644)
        os.replace(temp, target / (env_name + ".json"))
    except OSError:
        return


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------
def main() -> int:
    global TOKEN, MY_APP_ID, MY_FORUM_ID, DRY_RUN
    parser = argparse.ArgumentParser(description="三国咸话每日任务自动化")
    parser.add_argument(
        "--check", action="store_true", help="只读检查状态，不做任何写操作"
    )
    args = parser.parse_args()
    DRY_RUN = args.check

    # 多账号模式：青龙中除旧的 SGXH_TOKEN 外，可放
    # SGXH_TOKEN_<标签>（扫码授权服务写入的 H5 Bearer token）。
    # 父进程逐账号调用自身，避免不同账号的全局状态互相污染。
    if not os.environ.get("SGXH_CHILD"):
        app_envs = []
        for key, value in os.environ.items():
            if key == "SGXH_TOKEN" or key == "SGXH_TOKEN_FILE":
                continue
            if key.startswith("SGXH_TOKEN_") and value.strip():
                app_envs.append((key[len("SGXH_TOKEN_"):], value.strip()))
        if app_envs:
            base_state = str(STATE_FILE)
            jobs = []
            if os.environ.get("SGXH_TOKEN", "").strip():
                jobs.append(
                    ("legacy", os.environ["SGXH_TOKEN"].strip(), base_state, "SGXH_TOKEN")
                )
            for label, token in sorted(app_envs):
                state = str(Path(base_state).with_name(f".sgxh_state_{label}.json"))
                jobs.append((label, token, state, "SGXH_TOKEN_" + label))
            any_failed = False
            for label, token, state, env_name in jobs:
                child_env = dict(os.environ)
                child_env["SGXH_CHILD"] = "1"
                child_env["SGXH_TOKEN"] = token
                child_env["SGXH_ACCOUNT_LABEL"] = label
                child_env["SGXH_STATE_FILE"] = state
                child_env["SGXH_ACCOUNT_ENV_NAME"] = env_name
                log(f"===== 账号 {label} 开始 =====")
                rc = subprocess.run(
                    [sys.executable, os.path.abspath(__file__), *sys.argv[1:]],
                    env=child_env,
                ).returncode
                if rc != 0:
                    any_failed = True
                    err(f"账号 {label} 执行失败 (rc={rc})")
            return 1 if any_failed else 0

    TOKEN = load_token()
    payload = jwt_payload(TOKEN)
    exp = payload.get("exp")
    if exp:
        left = exp - time.time()
        if left <= 0:
            err("H5 token 已过期，请重新打开 App/抓取 H5 JWT 后更新 SGXH_TOKEN")
            return 1
        log(
            f"账号 {ACCOUNT_LABEL or 'default'} token 剩余约 {left / 86400:.1f} 天"
            "（不显示 token/用户信息）"
        )
    else:
        log("账号 token 未解析到 exp，继续尝试请求")

    # 读取自己的社区 ID，用于过滤自己帖子。
    _, profile = api_json("GET", "/sgxh/api/profile")
    if isinstance(profile, dict) and profile.get("code") == 0:
        MY_FORUM_ID = int((profile.get("data") or {}).get("id") or MY_FORUM_ID)
    try:
        MY_APP_ID = int(payload.get("userId") or MY_APP_ID)
    except (TypeError, ValueError):
        pass

    if DRY_RUN:
        log("===== --check：只读模式，不签到、不点赞、不发帖、不评论、不答题 =====")
        _, sign = api_json("GET", f"/user/sign/home?gameId={GAME_ID}")
        if isinstance(sign, dict) and sign.get("code") == 1000:
            h = sign.get("data") or {}
            log(
                f"签到：todaySigned={h.get('todaySigned')}，本周={h.get('weekDays')}，"
                f"本月={h.get('monthDays')}"
            )
        elif sign is not None:
            log(f"签到状态：{str(sign)[:160]}")
        for kind in ("channel", "app"):
            tasks = all_tasks(kind)
            log(f"--- {kind} 任务 ---")
            for task in tasks:
                if int(task.get("progressStatus") or -1) in (1, 2):
                    continue
                log(
                    f"{task.get('taskId')} {task.get('taskDesc')} "
                    f"{task.get('currentProgressValue', 0)}/{task.get('targetProgressValue', 0)} "
                    f"status={task.get('progressStatus')}"
                )
        report_remaining()
        return 0

    log("===== 三国咸话每日任务开始 =====")
    claim_rewards("补领")
    do_sign_in()

    state = load_state()
    do_channel_like()
    do_channel_browse()
    do_channel_share()
    do_channel_weekly_report()
    do_channel_post(state)
    do_channel_fish()
    do_channel_bubble()

    do_app_comment(state)
    do_app_follow_official()
    if os.environ.get("SGXH_VIDEO", "1") != "0":
        do_app_video()
    else:
        log("进阶视频任务 4004：已通过 SGXH_VIDEO=0 关闭")
    if os.environ.get("SGXH_QUIZ", "1") != "0":
        do_quiz()

    claim_rewards("结算领奖")
    report_remaining()
    print("\n========== 汇总 ==========")
    if ERRORS:
        log(f"有 {len(ERRORS)} 个错误，请查看上方 ERR 行；核心接口如 token 过期需更新。")
        for line in ERRORS[:10]:
            log("  - " + line)
    else:
        log("本轮执行结束，没有记录到错误。")
    write_run_summary()
    return 0


if __name__ == "__main__":
    sys.exit(main())
