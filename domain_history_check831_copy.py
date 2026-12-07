#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
domain_title_checker.py
=======================
域名历史筛查：年份筛选 + Title 变化 + 敏感词 + Owner 判断

每域名只发：1 次 CDX + 最多 3 次 title 抓取，速度很快。

输出字段：
  domain, status, recent_years, titles, title_changed,
  owner_check, sensitive_hits, reason, wayback_url, elapsed

status 优先级（高→低）：
  SKIP           — 年份不符合
  SENSITIVE       — URL 或 title 含敏感 niche
  OWNER-SUSPECT   — title 归一化后差异大，疑似 owner 更换
  TITLE-CHANGED   — title 有变化，但主体可能未换
  CLEAN           — 三年 title 一致
  NO-TITLE        — 抓不到 title，无法判断
  ERROR           — 出错

用法：
  python domain_history_check831.py example.com
  python domain_history_check831_copy.py -i domains.txt -o report --excel --workers 5
"""

import argparse
import csv
import hashlib
import json
import os
import re
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from email.utils import parsedate_to_datetime
from urllib.parse import urlparse, unquote

try:
    import requests
    from requests.adapters import HTTPAdapter
except ImportError:
    sys.exit("缺少 requests。请运行：pip install requests")

# ============================================================
# 配置
# ============================================================
CDX = "https://web.archive.org/cdx/search/cdx"
WB  = "https://web.archive.org/web"

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/150.0 Safari/537.36 "
    "DomainTitleChecker/2.0"
)

CACHE_DIR = ".cdx_cache"
CACHE_TTL = 86400

# ============================================================
# 敏感 niche 关键词
# ============================================================
BAD_NICHE_PATTERNS = [
    # 赌博
    "casino", "casinos", "poker", "betting", "bet",
    "gambling", "slots", "slot", "sportsbook", "bookmaker",
    "roulette", "blackjack", "baccarat", "jackpot",
    "lottery", "bet365",
    "博彩", "娱乐城", "赌场", "下注", "投注",
    "百家乐", "老虎机", "扑克",
    # 成人
    "porn", "porno", "pornography", "xxx",
    "escort", "camgirl", "webcam",
    "成人", "色情", "情色",
    # 药品
    "viagra", "cialis", "pharmacy", "pills",
    "levitra", "xanax",
    # 高风险
    "replica", "payday loan", "payday",
    "essay writing",
]

PARKED_PATTERNS = [
    "domain is for sale", "buy this domain",
    "this domain is for sale", "domain for sale",
    "parked", "parking", "coming soon",
    "under construction", "godaddy", "sedo",
    "namecheap", "hugedomains", "bodis", "dan.com",
    "default web page", "apache2 ubuntu default",
    "welcome to nginx", "index of /", "it works!",
    "future home of",
    "买域名", "域名出售", "此域名", "域名停放",
    "建设中", "敬请期待",
]

# owner 判断时过滤的通用词
OWNER_NOISE = {
    "home", "homepage", "welcome", "official",
    "official website", "official site", "contact",
    "about", "login", "sign in", "privacy",
    "terms", "copyright", "index", "page",
    "website", "site", "web",
}

# ============================================================
# 自适应节流
# ============================================================
class AdaptiveThrottle:
    def __init__(self, base_delay=0.05, max_delay=15.0):
        self.delay = base_delay
        self.base = base_delay
        self.max = max_delay
        self.lock = threading.Lock()
        self._ok = 0

    def wait(self):
        with self.lock:
            d = self.delay
        if d > 0:
            time.sleep(d)

    def on_success(self):
        with self.lock:
            self._ok += 1
            if self._ok >= 5:
                self.delay = max(self.base, self.delay * 0.7)
                self._ok = 0

    def on_rate_limit(self, retry_after=None):
        with self.lock:
            self._ok = 0
            if retry_after and retry_after > 0:
                self.delay = max(self.delay, retry_after)
            else:
                self.delay = min(self.delay * 2.5, self.max)

    @property
    def current_delay(self):
        with self.lock:
            return self.delay

# ============================================================
# 全局
# ============================================================
WB_SEMAPHORE = None
_print_lock = threading.Lock()

def eprint(*a, **kw):
    with _print_lock:
        print(*a, file=sys.stderr, **kw)

def safe_print(*a, **kw):
    with _print_lock:
        print(*a, **kw)

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)

# ============================================================
# Session
# ============================================================
def make_session(pool_size=20):
    s = requests.Session()
    ad = HTTPAdapter(pool_connections=pool_size, pool_maxsize=pool_size, max_retries=0)
    s.mount("https://", ad)
    s.mount("http://", ad)
    s.headers.update({"User-Agent": USER_AGENT, "Connection": "keep-alive"})
    return s

# ============================================================
# 域名清洗 / 读取
# ============================================================
def clean_domain(raw: str) -> str:
    raw = raw.strip().lower()
    if not raw:
        return ""
    if "://" in raw:
        try:
            raw = urlparse(raw).netloc
        except Exception:
            pass
    raw = raw.split("/")[0].split("?")[0].split("#")[0]
    if raw.startswith("www."):
        raw = raw[4:]
    return raw.strip()

def load_domains(args):
    domains = list(args.domains)
    if args.input:
        with open(args.input, "r", encoding="utf-8-sig", errors="ignore") as f:
            if args.input.lower().endswith(".csv"):
                for row in csv.reader(f):
                    if row:
                        domains.append(row[0])
            else:
                for line in f:
                    line = line.strip()
                    if line:
                        domains.append(line)
    seen = set()
    result = []
    for d in domains:
        cd = clean_domain(d)
        if cd and cd not in seen:
            seen.add(cd)
            result.append(cd)
    return result

# ============================================================
# 缓存
# ============================================================
def cache_key(params):
    return hashlib.md5(json.dumps(params, sort_keys=True).encode()).hexdigest()

def cache_get(params):
    path = os.path.join(CACHE_DIR, f"{cache_key(params)}.json")
    if not os.path.exists(path):
        return None
    try:
        if time.time() - os.path.getmtime(path) > CACHE_TTL:
            return None
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None

def cache_set(params, data):
    try:
        os.makedirs(CACHE_DIR, exist_ok=True)
        with open(os.path.join(CACHE_DIR, f"{cache_key(params)}.json"), "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)
    except Exception:
        pass

def parse_retry_after(value):
    if not value:
        return None
    try:
        return float(value)
    except Exception:
        pass
    try:
        dt = parsedate_to_datetime(value)
        return max(0, (dt - datetime.now(dt.tzinfo)).total_seconds())
    except Exception:
        return None

# ============================================================
# CDX 查询
# ============================================================
def cdx_query(session, params, throttle, timeout=40, use_cache=True):
    if use_cache:
        cached = cache_get(params)
        if cached is not None:
            return cached

    for attempt in range(3):
        if WB_SEMAPHORE:
            WB_SEMAPHORE.acquire()
        try:
            throttle.wait()
            resp = session.get(CDX, params=params, timeout=timeout)
            if resp.status_code == 200:
                throttle.on_success()
                text = resp.text.strip()
                if not text:
                    result = []
                else:
                    data = resp.json()
                    result = data[1:] if isinstance(data, list) and len(data) > 1 else []
                if use_cache:
                    cache_set(params, result)
                return result
            if resp.status_code in (429, 503):
                throttle.on_rate_limit(parse_retry_after(resp.headers.get("Retry-After")))
                time.sleep(throttle.current_delay)
                continue
            if attempt == 2:
                return []
            time.sleep(0.5 * (2 ** attempt))
        except Exception as exc:
            if attempt == 2:
                eprint(f"  [warn] CDX 失败: {exc}")
                return []
            time.sleep(0.5 * (2 ** attempt))
        finally:
            if WB_SEMAPHORE:
                WB_SEMAPHORE.release()
    return []

# ============================================================
# 年份筛选
# ============================================================
def check_year_filter(years):
    sy = sorted(years)
    if len(sy) < 3:
        return False, f"不足3年 ({','.join(map(str, sy))})"
    last3 = tuple(sy[-3:])
    valid = {(2022,2023,2024), (2023,2024,2025), (2024,2025,2026)}
    if last3 not in valid:
        return False, f"最后3年不连续 ({','.join(map(str, last3))})"
    if 2024 not in last3:
        return False, f"最后3年不含2024 ({','.join(map(str, last3))})"
    return True, "通过"

# ============================================================
# CDX 数据 + 年份
# ============================================================
def get_all_data(session, domain, throttle, args):
    rows = cdx_query(session, {
        "url": domain,
        "matchType": "domain",
        "output": "json",
        "fl": "timestamp,original,statuscode,digest,mimetype",
        "collapse": "timestamp:6",
        "limit": "100000",
    }, throttle, timeout=args.timeout, use_cache=not args.no_cache)

    years = set()
    for row in rows:
        if row:
            ts = str(row[0])
            if len(ts) >= 4:
                try:
                    years.add(int(ts[:4]))
                except ValueError:
                    pass
    return years, rows

# ============================================================
# URL / path 敏感词扫描（零成本：纯内存操作）
# ============================================================
def scan_urls(rows):
    """扫描 URL/path，返回 (sensitive_hits, parked_hits)。"""
    sensitive = set()
    parked = set()
    for row in rows:
        if not row or len(row) < 2:
            continue
        original = unquote(str(row[1])).lower()
        try:
            path = urlparse(original).path or ""
        except Exception:
            path = ""
        text = original + " " + path
        for kw in BAD_NICHE_PATTERNS:
            if kw in text:
                sensitive.add(kw)
        for kw in PARKED_PATTERNS:
            if kw in text:
                parked.add(kw)
    return sorted(sensitive), sorted(parked)

# ============================================================
# title 敏感词扫描（零成本：用已有 title）
# ============================================================
def scan_titles_sensitive(year_titles):
    """扫描已抓到的 title，返回 (sensitive_hits, parked_hits)。"""
    sensitive = set()
    parked = set()
    for title in year_titles.values():
        t = title.lower()
        for kw in BAD_NICHE_PATTERNS:
            if kw in t:
                sensitive.add(kw)
        for kw in PARKED_PATTERNS:
            if kw in t:
                parked.add(kw)
    return sorted(sensitive), sorted(parked)

# ============================================================
# 每年选首页快照
# ============================================================
def pick_homepage_per_year(rows, target_years):
    by_year = {}
    for row in rows:
        if not row or len(row) < 2:
            continue
        ts = str(row[0])
        if len(ts) < 4:
            continue
        try:
            y = int(ts[:4])
        except ValueError:
            continue
        if y not in target_years:
            continue
        original = unquote(str(row[1])).lower()
        try:
            path = urlparse(original).path or "/"
        except Exception:
            path = "/"
        is_home = path in ("", "/", "/index.html", "/index.htm", "/index.php")
        if y not in by_year:
            by_year[y] = (row, is_home)
        elif is_home and not by_year[y][1]:
            by_year[y] = (row, is_home)
    return {y: info[0] for y, info in by_year.items()}

# ============================================================
# 抓 title
# ============================================================
def fetch_title(session, timestamp, original, throttle, timeout=30):
    url = f"{WB}/{timestamp}id_/{original}"
    if WB_SEMAPHORE:
        WB_SEMAPHORE.acquire()
    try:
        throttle.wait()
        resp = session.get(url, timeout=timeout, allow_redirects=True)
        if resp.status_code == 200 and resp.text:
            throttle.on_success()
            m = TITLE_RE.search(resp.text[:60000])
            if m:
                return re.sub(r"\s+", " ", m.group(1)).strip()[:200]
        elif resp.status_code in (429, 503):
            throttle.on_rate_limit(parse_retry_after(resp.headers.get("Retry-After")))
        return None
    except Exception:
        return None
    finally:
        if WB_SEMAPHORE:
            WB_SEMAPHORE.release()

# ============================================================
# Owner 判断（零成本：用已有 title）
# ============================================================
def normalize_for_owner(title, domain=""):
    """
    归一化 title 用于 owner 对比：
    去标点、去通用词、去域名本身 → 剩下的就是"主体名称"核心词。
    """
    if not title:
        return ""
    t = title.lower()
    # 去标点分隔符
    t = re.sub(r"[\|\-_–—:：·•\(\)\[\]【】「」《》,，.。!！?？/\\]+", " ", t)
    t = re.sub(r"\s+", " ", t).strip()
    words = t.split()

    # 去通用词
    words = [w for w in words if w not in OWNER_NOISE]

    # 去域名自身（比如 title 含 "example" 而域名是 example.com）
    if domain:
        dom_base = domain.split(".")[0].lower()
        if len(dom_base) > 2:
            words = [w for w in words if w != dom_base]

    return " ".join(words)


def check_owner(year_titles, domain=""):
    """
    基于 title 判断 owner 是否变化。
    返回 ("SAME"/"SUSPECT"/"UNCERTAIN", reason)
    """
    if len(year_titles) < 2:
        return "UNCERTAIN", "title 不足，无法判断 owner"

    normed = {}
    for y, t in year_titles.items():
        normed[y] = normalize_for_owner(t, domain)

    # 过滤空值
    non_empty = {y: n for y, n in normed.items() if n}
    if len(non_empty) < 2:
        return "UNCERTAIN", "归一化后 title 内容不足"

    unique = set(non_empty.values())

    if len(unique) == 1:
        return "SAME", "owner 主体词一致"

    # 两两比较：看核心词重叠度
    values = list(non_empty.values())
    all_words = [set(v.split()) for v in values]

    # 任意两年之间完全没有共同核心词 → 高度疑似换 owner
    for i in range(len(all_words)):
        for j in range(i + 1, len(all_words)):
            if all_words[i] and all_words[j]:
                overlap = all_words[i] & all_words[j]
                if not overlap:
                    years_pair = list(non_empty.keys())
                    return "SUSPECT", (
                        f"{years_pair[i]} 和 {years_pair[j]} "
                        f"title 核心词完全不同，疑似 owner 更换"
                    )

    # 有部分重叠但不完全一致
    if len(unique) >= 2:
        return "UNCERTAIN", "title 核心词有变化，owner 可能更换"

    return "SAME", "owner 主体词一致"

# ============================================================
# 核心：分析单域名
# ============================================================
def analyze_domain(domain, session, throttle, args):
    t0 = time.time()

    result = {
        "domain": domain,
        "status": "",
        "recent_years": "",
        "titles": "",
        "title_changed": "",
        "owner_check": "",
        "sensitive_hits": "",
        "parked_hits": "",
        "reason": "",
        "wayback_url": "",
        "elapsed": 0,
    }

    # ① CDX 查询（1 次请求）
    years, all_rows = get_all_data(session, domain, throttle, args)
    if not years:
        result["status"] = "SKIP"
        result["reason"] = "无 Wayback 历史"
        result["elapsed"] = round(time.time() - t0, 2)
        return result

    # ② 年份筛选（零成本）
    passed, reason = check_year_filter(years)
    if not passed:
        result["status"] = "SKIP"
        result["reason"] = reason
        result["elapsed"] = round(time.time() - t0, 2)
        eprint(f"  [{domain}] SKIP - {reason}")
        return result

    last3 = sorted(years)[-3:]
    result["recent_years"] = ",".join(map(str, last3))

    # 筛最近三年的 rows
    year_strs = {str(y) for y in last3}
    recent_rows = [r for r in all_rows if r and len(str(r[0])) >= 4 and str(r[0])[:4] in year_strs]

    # ③ URL/path 敏感词扫描（零成本）
    url_sensitive, url_parked = scan_urls(recent_rows)

    # ④ 抓 title（最多 3 次请求）
    samples = pick_homepage_per_year(all_rows, set(last3))
    year_titles = {}
    for y in sorted(last3):
        row = samples.get(y)
        if not row:
            continue
        title = fetch_title(session, row[0], row[1], throttle, args.timeout)
        if title:
            year_titles[y] = title

    # wayback URL
    if samples:
        first_year = sorted(samples.keys())[0]
        row = samples[first_year]
        result["wayback_url"] = f"{WB}/{row[0]}/{row[1]}"

    # ⑤ title 敏感词扫描（零成本）
    title_sensitive, title_parked = scan_titles_sensitive(year_titles)

    # 合并敏感词
    all_sensitive = sorted(set(url_sensitive + title_sensitive))
    all_parked = sorted(set(url_parked + title_parked))
    result["sensitive_hits"] = ",".join(all_sensitive)
    result["parked_hits"] = ",".join(all_parked)

    # ⑥ Owner 判断（零成本）
    owner_status, owner_reason = check_owner(year_titles, domain)
    result["owner_check"] = owner_status

    # ⑦ Title 变化判断（零成本）
    def norm_title(t):
        t = t.lower()
        t = re.sub(r"[\|\-_–—:：·•]+", " ", t)
        return re.sub(r"\s+", " ", t).strip()

    titles_str = " | ".join(f"{y}: {t}" for y, t in sorted(year_titles.items()))
    result["titles"] = titles_str

    if year_titles:
        unique = set(norm_title(t) for t in year_titles.values())
        result["title_changed"] = "Yes" if len(unique) >= 2 else "No"
    else:
        result["title_changed"] = ""

    # ============================================================
    # 最终状态判定（优先级：SENSITIVE > OWNER-SUSPECT > TITLE-CHANGED > CLEAN）
    # ============================================================

    if all_sensitive:
        result["status"] = "SENSITIVE"
        result["reason"] = "敏感 niche：" + ",".join(all_sensitive[:8])

    elif owner_status == "SUSPECT":
        result["status"] = "OWNER-SUSPECT"
        result["reason"] = owner_reason

    elif not year_titles:
        result["status"] = "NO-TITLE"
        result["reason"] = "三年均无法获取 title"

    elif result["title_changed"] == "Yes":
        if owner_status == "UNCERTAIN":
            result["status"] = "OWNER-SUSPECT"
            result["reason"] = owner_reason
        else:
            result["status"] = "TITLE-CHANGED"
            result["reason"] = "title 有变化，但主体核心词一致"

    else:
        result["status"] = "CLEAN"
        result["reason"] = "三年 title 一致，无敏感历史"

    # parked 补充标注（不覆盖更高优先级）
    if all_parked and result["status"] == "CLEAN":
        result["status"] = "TITLE-CHANGED"
        result["reason"] = "发现停放/出售痕迹：" + ",".join(all_parked[:5])

    result["elapsed"] = round(time.time() - t0, 2)
    eprint(f"  [{domain}] {result['status']} ({result['elapsed']}s)")
    return result

# ============================================================
# 断点续查
# ============================================================
def load_existing(out_base):
    path = out_base + "_results.csv"
    done = {}
    if not os.path.exists(path):
        return done
    try:
        with open(path, "r", encoding="utf-8-sig") as f:
            for row in csv.DictReader(f):
                d = row.get("domain", "").strip()
                if d and row.get("status"):
                    done[d] = row
    except Exception:
        pass
    return done

# ============================================================
# 输出
# ============================================================
def write_csv(rows, out_base):
    if not rows:
        return
    path = out_base + "_results.csv"
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(f"已保存: {path}")

def write_excel(rows, out_base):
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill
    except ImportError:
        eprint("未安装 openpyxl，跳过 Excel。pip install openpyxl")
        return
    if not rows:
        return
    wb = Workbook()
    ws = wb.active
    ws.title = "Results"
    headers = list(rows[0].keys())
    ws.append(headers)
    for cell in ws[1]:
        cell.font = Font(bold=True)

    fills = {
        "CLEAN":         PatternFill("solid", fgColor="C6EFCE"),
        "TITLE-CHANGED": PatternFill("solid", fgColor="FFEB9C"),
        "OWNER-SUSPECT": PatternFill("solid", fgColor="FFC7CE"),
        "SENSITIVE":     PatternFill("solid", fgColor="FF6B6B"),
        "SKIP":          PatternFill("solid", fgColor="D9D9D9"),
        "NO-TITLE":      PatternFill("solid", fgColor="D9D9D9"),
    }

    si = headers.index("status") + 1 if "status" in headers else 0
    for row in rows:
        ws.append([row.get(h, "") for h in headers])
        if si:
            cell = ws.cell(row=ws.max_row, column=si)
            f = fills.get(str(cell.value))
            if f:
                cell.fill = f

    ws.freeze_panes = "A2"
    # 自动列宽
    for col in ws.columns:
        max_len = 0
        col_letter = col[0].column_letter
        for cell in col:
            try:
                max_len = max(max_len, len(str(cell.value or "")))
            except Exception:
                pass
        ws.column_dimensions[col_letter].width = min(max_len + 2, 60)

    path = out_base + ".xlsx"
    wb.save(path)
    print(f"已保存: {path}")

# ============================================================
# 主程序
# ============================================================
def main():
    global WB_SEMAPHORE

    parser = argparse.ArgumentParser(description="域名 Title 一致性 + 敏感词 + Owner 检查")
    parser.add_argument("domains", nargs="*", help="域名")
    parser.add_argument("-i", "--input", help="域名文件 (.txt/.csv)")
    parser.add_argument("-o", "--output", default="title_check", help="输出前缀")
    parser.add_argument("--excel", action="store_true", help="输出 Excel")
    parser.add_argument("--workers", type=int, default=6, help="并发数")
    parser.add_argument("--concurrency", type=int, default=8, help="全局并发上限")
    parser.add_argument("--delay", type=float, default=0.05, help="基础延迟")
    parser.add_argument("--timeout", type=int, default=40, help="超时")
    parser.add_argument("--no-cache", action="store_true", help="关闭缓存")
    parser.add_argument("--resume", action="store_true", help="断点续查")
    args = parser.parse_args()

    domains = load_domains(args)
    if not domains:
        parser.error("没有提供域名。")

    WB_SEMAPHORE = threading.Semaphore(max(1, args.concurrency))
    throttle = AdaptiveThrottle(base_delay=args.delay)

    existing = {}
    if args.resume:
        existing = load_existing(args.output)
        if existing:
            eprint(f"  [resume] 跳过 {len(existing)} 个已完成域名")

    todo = [d for d in domains if d not in existing]

    print("=" * 60)
    print("域名 Title + Owner + 敏感词 检查 v2")
    print("=" * 60)
    print(f"总数: {len(domains)}  待处理: {len(todo)}  workers: {args.workers}")
    print(f"每域名请求: 1 CDX + 最多 3 title = 最多 4 次")
    print()

    session = make_session(pool_size=args.concurrency + 5)
    results = []

    for d in domains:
        if d in existing:
            results.append(existing[d])

    with ThreadPoolExecutor(max_workers=max(1, min(args.workers, 20))) as pool:
        futures = {pool.submit(analyze_domain, d, session, throttle, args): d for d in todo}
        done_count = 0
        for future in as_completed(futures):
            d = futures[future]
            done_count += 1
            try:
                r = future.result()
            except Exception as exc:
                eprint(f"[ERROR] {d}: {exc}")
                r = {"domain": d, "status": "ERROR", "recent_years": "",
                     "titles": "", "title_changed": "", "owner_check": "",
                     "sensitive_hits": "", "parked_hits": "",
                     "reason": str(exc), "wayback_url": "", "elapsed": 0}
            results.append(r)
            tag = r.get("title_changed", "")
            tag_str = f"title_changed={tag}" if tag else ""
            safe_print(
                f"[{done_count}/{len(todo)}] {d:<32} "
                f"→ {r['status']:<16} {tag_str}"
            )

    order = {d: i for i, d in enumerate(domains)}
    results.sort(key=lambda r: order.get(r.get("domain"), 999999))

    counter = Counter(r.get("status") for r in results)
    tc = sum(1 for r in results if r.get("title_changed") == "Yes")

    print()
    print("=" * 60)
    for s in ["CLEAN", "TITLE-CHANGED", "OWNER-SUSPECT", "SENSITIVE", "NO-TITLE", "SKIP", "ERROR"]:
        print(f"  {s:<18} {counter.get(s, 0)}")
    print(f"  {'title_changed=Yes':<18} {tc}")
    print("=" * 60)

    write_csv(results, args.output)
    if args.excel:
        write_excel(results, args.output)

if __name__ == "__main__":
    main()
