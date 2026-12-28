"""Nile 单向同步策略。由 Mac 上固定安装的副本调用，绝不检出或执行待同步代码。"""

import re
import subprocess
import tempfile
import time
from datetime import datetime
from pathlib import PurePosixPath

SOURCE = "shiyi-work/nile"
TARGET = "shiyi-log/nile"
IDS = {SOURCE: 1503369818, TARGET: 1515404068}
REVIEW_APP = 6141786
MIRROR = f"repos/{TARGET}"


class Stop(RuntimeError):
    """安全前提不满足，需要检查后再运行。"""


def require(condition, message):
    if not condition:
        raise Stop(message)


def head(api, repo):
    info = api(f"repos/{repo}")
    require(
        info["id"] == IDS[repo] and info["full_name"] == repo
        and info["default_branch"] == "main" and not info["archived"]
        and info["visibility"] == "public" and info["fork"] == (repo == TARGET)
        and (repo == SOURCE or (info.get("parent") or {}).get("id") == IDS[SOURCE]),
        "仓库身份、可见性或 Fork 关系不匹配",
    )
    branch = api(f"repos/{repo}/branches/main")
    sha = branch["commit"]["sha"]
    require(branch["name"] == "main" and branch["protected"]
            and re.fullmatch("[a-f0-9]{40}", sha), "主分支保护或提交异常")
    return sha


def check_text(data):
    # 无法审核的二进制、归档和密钥材料一律停止，日志不回显匹配内容。
    require(len(data) <= 4_000_000 and b"\0" not in data, "存在二进制或过大的对象")
    text = data.decode("utf-8")
    # 钱包示例用 startswith 比较 PEM 头。只忽略这个没有正文的字节串判断。
    text = re.sub(r"""\.startswith\(b(["'])-{5}BEGIN [A-Z ]*PRIVATE KEY-{5}\1\)""", "", text)
    require(not re.search(
        r"-{5}BEGIN [^-\n]*PRIVATE KEY|"
        r"(?im:[\"']?(?:private[_-]?key|mnemonic|seed_phrase)[\"']?[ \t]*[:=][ \t]*[\"']?[a-zA-Z\d+/]{32,})|"
        r"LS0tLS1CRUdJTi[0-9a-zA-Z+/]{18,}|^version https://git-lfs.github.com/spec/",
        text, re.MULTILINE,
    ), "出站内容需要本机人工审查")


def inspect_history(directory, old, new):
    """检查区间中每次提交的消息和对象，包括后来删除的文件。"""
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=directory, timeout=60)

    require(git("merge-base", old, new).strip().decode() == old, "个人 main 领先或分叉")
    # 逐提交核对路径，避免已有对象改名时被 rev-list --objects 去重。
    checked = set()
    for commit in git("rev-list", f"{old}..{new}").splitlines():
        check_text(git("cat-file", "commit", commit))
        for row in git("ls-tree", "-r", "-z", commit).split(b"\0"):
            if not row:
                continue
            entry, name = row.split(b"\t", 1)
            mode, kind, oid = entry.split()
            path = PurePosixPath(name.decode().lower())
            require(kind == b"blob" and mode in (b"100644", b"100755")
                    and not re.search(r"\.(pem|key|pfx|p12|enc|session|jks)(\.|$)", path.name)
                    and not set(path.parts).intersection(
                        {".ssh", ".env", "credentials", "wallets", "pem", "id_rsa", "id_ed25519"}
                    ), "含有不可同步的文件类型或路径")
            if oid not in checked:
                check_text(git("cat-file", "blob", oid))
                checked.add(oid)


def inspect_range(old, new):
    with tempfile.TemporaryDirectory() as directory:
        subprocess.run(["git", "init", "--bare", "--quiet", directory], check=True)
        subprocess.run(
            ["git", "-c", "credential.helper=", "fetch", "--quiet", "--no-tags",
             f"https://github.com/{SOURCE}.git", "refs/heads/main"],
            cwd=directory, check=True, timeout=120,
        )
        fetched = subprocess.check_output(["git", "rev-parse", "FETCH_HEAD"], cwd=directory)
        require(fetched.decode().strip() == new, "检查时组织 main 已更新")
        inspect_history(directory, old, new)


def current_review(run, pr):
    """跨仓检查的 pull_requests 可能为空，开 PR 之前的检查不能复用。"""
    if not run.get("started_at") or run["head_sha"] != pr["head"]["sha"]:
        return False
    if datetime.fromisoformat(run["started_at"]) < datetime.fromisoformat(pr["created_at"]):
        return False
    links = run.get("pull_requests") or []
    return not links or any(link["number"] == pr["number"] for link in links)


def review(api, old, new):
    # 直接用组织 main 作为源分支，不写入临时引用，也不创建新的合并提交。
    prs = api(f"{MIRROR}/pulls?state=open&base=main&head=shiyi-work:main")
    require(len(prs) <= 1, "存在多个同步 PR")
    pr = prs[0] if prs else api(f"{MIRROR}/pulls", method="POST", data={
        "head": "shiyi-work:main", "base": "main", "maintainer_can_modify": False,
        "title": "同步组织 main 到个人镜像",
        "body": "仅在个人 PR Agent 检查完成后快进到组织原提交。请勿手动合并。",
    })
    number = int(pr["number"])
    print(f"https://github.com/{TARGET}/pull/{number}", flush=True)
    for _ in range(36):
        pr = api(f"{MIRROR}/pulls/{number}")
        require(pr["number"] == number and pr["state"] == "open" and not pr["draft"]
                and all(pr[side]["ref"] == "main" and pr[side]["repo"]["id"] == IDS[repo]
                        and pr[side]["sha"] == sha
                        for side, repo, sha in (("head", SOURCE, new), ("base", TARGET, old))),
                "同步 PR 的状态或源、目标发生变化")
        checks = api(f"{MIRROR}/commits/{new}/check-runs?check_name=PR%20Agent%20-%20Review")
        runs = [c for c in checks["check_runs"] if c["app"]["id"] == REVIEW_APP
                and c["name"] == "PR Agent - Review" and c["head_sha"] == new]
        if runs:
            latest = max(runs, key=lambda c: c["id"])
            if latest["status"] == "completed" and current_review(latest, pr):
                report = latest["output"].get("text") or ""
                neutral = (latest["conclusion"] == "neutral" and "未发现重大问题" in report
                           and "未发现安全隐患" in report)
                require((latest["conclusion"] == "success" or neutral)
                        and not re.search(r"changes required|request changes|需要修改|阻断", report, re.I)
                        and latest["output"]["annotations_count"] == 0,
                        "个人 PR Agent 检查未通过")
                if pr["mergeable"] and pr["mergeable_state"] == "clean":
                    return number
        time.sleep(10)
    raise Stop("个人 PR 审查超时")


def reconcile(api, inspect_range, *, apply=False):
    new, old = head(api, SOURCE), head(api, TARGET)
    if old == new:
        return new
    inspect_range(old, new)
    if not apply:
        return None
    number = review(api, old, new)
    require(head(api, TARGET) == old and head(api, SOURCE) == new, "审查期间主分支已变更")
    api(f"{MIRROR}/git/refs/heads/main", method="PATCH", data={"sha": new, "force": False})
    require(head(api, TARGET) == new and head(api, SOURCE) == new, "快进后两端不一致")
    print(f"镜像 PR #{number} 已快进到 {new}")
    return new
