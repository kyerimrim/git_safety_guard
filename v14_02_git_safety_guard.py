"""Git Safety Guard: Claude Code의 Git 작업을 사전에 검사하는 훅.

stdin으로 받은 훅 이벤트(JSON)의 `hook_event_name`에 따라 동작한다.

- SessionStart: 현재 저장소와 브랜치를 보여주고, main/master면 경고한다.
- PreToolUse(Bash): 위험한 git 명령, main 직접 커밋, 커밋 메시지 위반,
  민감 정보, 대용량 파일을 발견하면 exit 2로 차단한다.
- Stop: 미커밋 파일과 미푸시 커밋을 터미널 메시지로 알린다(종료는 막지 않는다).

표준 라이브러리만 사용한다. 훅 자체의 오류로 작업이 막히지 않도록,
예기치 못한 오류가 나면 검사를 건너뛴다(exit 0).
"""
import json
import os
import re
import shlex
import subprocess
import sys
from typing import List, NamedTuple, Optional

MAX_FILE_BYTES = 10 * 1024 * 1024
PROTECTED_BRANCHES = ("main", "master")
COMMIT_PREFIXES = (
    "course", "fix", "feat", "docs", "refactor", "test", "chore", "style",
)
PREFIX_PATTERN = re.compile(r"^(?:%s)\s*:\s*\S" % "|".join(COMMIT_PREFIXES))
HANGUL_PATTERN = re.compile(r"[가-힣]")
HEREDOC_PATTERN = re.compile(
    r"<<-?\s*['\"]?(\w+)['\"]?[^\n]*\n(.*?)\n\s*\1\b", re.DOTALL
)

SENSITIVE_SUFFIXES = (".pem", ".key", ".p12", ".pfx")
SENSITIVE_PREFIXES = ("id_rsa", "id_ed25519", "id_ecdsa")
ENV_SAFE_SUFFIXES = (".example", ".sample", ".template")

SECRET_PATTERNS = {
    "OpenAI/Anthropic 키(sk-)": re.compile(r"sk-[A-Za-z0-9_\-]{20,}"),
    "Groq 키(gsk_)": re.compile(r"gsk_[A-Za-z0-9]{20,}"),
    "GitHub 토큰(ghp_)": re.compile(r"ghp_[A-Za-z0-9]{30,}"),
    "GitHub 토큰(github_pat_)": re.compile(r"github_pat_[A-Za-z0-9_]{30,}"),
    "AWS 키(AKIA)": re.compile(r"AKIA[0-9A-Z]{16}"),
}

BRANCH_CREATE_FLAGS = {"-b", "-B", "-c", "-C", "--create", "--force-create"}


class GitCommand(NamedTuple):
    """분석된 git 명령 하나."""

    sub: str
    args: List[str]
    cwd: str


def run_git(args, cwd):
    """git을 실행해 stdout을 돌려준다. 실패하면 None."""
    try:
        result = subprocess.run(
            ["git", "-c", "core.quotepath=off", *args],
            cwd=cwd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    return result.stdout


def repo_root(cwd) -> Optional[str]:
    """저장소 루트 경로. git 저장소가 아니면 None."""
    out = run_git(["rev-parse", "--show-toplevel"], cwd)
    return out.strip() if out and out.strip() else None


def current_branch(cwd) -> str:
    """현재 브랜치 이름. detached HEAD면 빈 문자열."""
    out = run_git(["branch", "--show-current"], cwd)
    return out.strip() if out else ""


# ---------- 명령 분석 ----------

def split_segments(command: str) -> List[str]:
    """따옴표 밖의 `;`, `&`, `|`, 줄바꿈을 기준으로 명령을 나눈다."""
    segments, buf = [], []
    quote = None
    i = 0
    while i < len(command):
        ch = command[i]
        if quote:
            buf.append(ch)
            if ch == "\\" and quote == '"' and i + 1 < len(command):
                i += 1
                buf.append(command[i])
            elif ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
            buf.append(ch)
        elif ch == "\\" and i + 1 < len(command):
            buf.append(ch)
            i += 1
            buf.append(command[i])
        elif ch in ";&|\n":
            segments.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
        i += 1
    segments.append("".join(buf))
    return [s.strip() for s in segments if s.strip()]


def parse_git_command(segment: str, cwd: str) -> Optional[GitCommand]:
    """명령 한 덩어리가 git 명령이면 하위 명령과 인자를 분리한다."""
    try:
        tokens = shlex.split(segment)
    except ValueError:
        tokens = segment.split()
    while tokens and re.match(r"^\w+=", tokens[0]):
        tokens.pop(0)
    if not tokens:
        return None
    if os.path.basename(tokens[0]).lower() not in ("git", "git.exe"):
        return None

    rest = tokens[1:]
    workdir = cwd
    i = 0
    while i < len(rest) and rest[i].startswith("-"):
        if rest[i] == "-C" and i + 1 < len(rest):
            workdir = os.path.join(workdir, rest[i + 1])
            i += 2
        elif rest[i] == "-c" and i + 1 < len(rest):
            i += 2
        else:
            i += 1
    if i >= len(rest):
        return None
    return GitCommand(sub=rest[i], args=rest[i + 1:], cwd=workdir)


def is_short_flag_with(arg: str, letter: str) -> bool:
    """`-fd`처럼 한 글자 옵션 묶음에 letter가 들어 있는지."""
    return arg.startswith("-") and not arg.startswith("--") and letter in arg[1:]


def check_dangerous(git: GitCommand) -> List[str]:
    """되돌리기 어려운 git 명령을 찾는다."""
    args = git.args
    if git.sub == "push":
        forced = any(
            a in ("--force", "--force-if-includes")
            or a.startswith("--force-with-lease")
            or is_short_flag_with(a, "f")
            or (a.startswith("+") and len(a) > 1)
            for a in args
        )
        if forced:
            return ["force push는 원격 기록을 덮어쓸 수 있어 차단합니다."]
    elif git.sub == "reset" and "--hard" in args:
        return ["reset --hard는 작업 내용을 지울 수 있어 차단합니다."]
    elif git.sub == "clean":
        forced = "--force" in args or any(is_short_flag_with(a, "f") for a in args)
        dry_run = "--dry-run" in args or any(
            is_short_flag_with(a, "n") for a in args
        )
        if forced and not dry_run:
            return ["clean -f는 추적하지 않는 파일을 지워 차단합니다."]
    elif git.sub == "branch" and "-D" in args:
        return ["branch -D는 병합되지 않은 브랜치를 지울 수 있어 차단합니다."]
    return []


# ---------- 커밋 ----------

def parse_commit_args(args: List[str]):
    """커밋 인자에서 -m 메시지 목록과 -a(전체 추가) 여부를 뽑는다."""
    messages, add_all = [], False
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--all":
            add_all = True
        elif arg == "--message" and i + 1 < len(args):
            messages.append(args[i + 1])
            i += 2
            continue
        elif arg.startswith("--message="):
            messages.append(arg.split("=", 1)[1])
        elif re.fullmatch(r"-[A-Za-z]+", arg):
            if "a" in arg[1:]:
                add_all = True
            if arg.endswith("m") and i + 1 < len(args):
                messages.append(args[i + 1])
                i += 2
                continue
        i += 1
    return messages, add_all


def unwrap_heredoc(message: str) -> str:
    """`$(cat <<'EOF' ... EOF)` 형태면 본문만 꺼낸다."""
    match = HEREDOC_PATTERN.search(message)
    return match.group(2) if match else message


def check_commit_message(messages: List[str]) -> List[str]:
    """커밋 메시지가 접두사 + 한국어 규칙을 지키는지 검사한다."""
    if not messages:
        return []
    bodies = [unwrap_heredoc(m).strip() for m in messages]
    subject = bodies[0].splitlines()[0] if bodies[0] else ""
    violations = []
    if not PREFIX_PATTERN.match(subject):
        violations.append(
            "커밋 메시지는 '%s :' 같은 접두사로 시작해야 합니다. (현재: %s)"
            % ("/".join(COMMIT_PREFIXES), subject or "비어 있음")
        )
    if not HANGUL_PATTERN.search("\n".join(bodies)):
        violations.append("커밋 메시지에는 한국어가 포함되어야 합니다.")
    return violations


# ---------- 파일 검사 ----------

def is_sensitive_name(path: str) -> bool:
    """커밋하면 안 되는 민감 파일명인지."""
    base = os.path.basename(path).lower()
    if base == ".env":
        return True
    if base.startswith(".env.") and not base.endswith(ENV_SAFE_SUFFIXES):
        return True
    if base.endswith(SENSITIVE_SUFFIXES) or base == "credentials.json":
        return True
    return base.startswith(SENSITIVE_PREFIXES) and not base.endswith(".pub")


def split_nul(output: Optional[str]) -> List[str]:
    """`-z` 출력을 항목 리스트로 바꾼다."""
    return [p for p in (output or "").split("\0") if p]


def status_paths(cwd, pathspecs=None) -> List[str]:
    """git status로 변경·추적 안 된 파일(저장소 루트 기준)을 모은다."""
    args = ["status", "--porcelain", "-z", "-uall"]
    if pathspecs:
        args += ["--", *pathspecs]
    entries = split_nul(run_git(args, cwd))
    paths, skip_next = [], False
    for entry in entries:
        if skip_next:
            skip_next = False
            continue
        status, path = entry[:2], entry[3:]
        if "R" in status or "C" in status:
            skip_next = True
        paths.append(path)
    return paths


def candidate_files(git: GitCommand):
    """add/commit이 다루게 될 파일 목록과 명시된 경로를 돌려준다."""
    if git.sub == "add":
        pathspecs = [a for a in git.args if not a.startswith("-")]
        whole = (
            not pathspecs
            or "." in pathspecs
            or any(a in ("-A", "--all", "-u", "--update") for a in git.args)
        )
        paths = status_paths(git.cwd, None if whole else pathspecs)
        return paths, pathspecs
    _, add_all = parse_commit_args(git.args)
    paths = split_nul(run_git(["diff", "--cached", "--name-only", "-z"], git.cwd))
    if add_all:
        paths += split_nul(run_git(["diff", "--name-only", "-z"], git.cwd))
    return paths, []


def check_files(git: GitCommand) -> List[str]:
    """민감 파일명, 대용량, 키 패턴을 검사한다."""
    root = repo_root(git.cwd)
    if root is None:
        return []
    paths, explicit = candidate_files(git)
    violations = []
    seen = set()
    for path in list(paths) + list(explicit):
        if path in seen:
            continue
        seen.add(path)
        if is_sensitive_name(path):
            violations.append("민감 파일은 커밋할 수 없습니다: %s" % path)
            continue
        full = os.path.join(root, path)
        if not os.path.isfile(full):
            continue
        size = os.path.getsize(full)
        if size > MAX_FILE_BYTES:
            violations.append(
                "10MB를 넘는 대용량 파일입니다: %s (%.1fMB)"
                % (path, size / 1024 / 1024)
            )
            continue
        violations += scan_secrets(full, path)
    return violations


def scan_secrets(full_path: str, display_path: str) -> List[str]:
    """텍스트 파일에서 API 키 패턴을 찾는다. 키 값은 출력하지 않는다."""
    try:
        with open(full_path, "rb") as f:
            data = f.read(MAX_FILE_BYTES)
    except OSError:
        return []
    if b"\0" in data[:8192]:
        return []
    text = data.decode("utf-8", errors="replace")
    return [
        "%s에 %s 패턴이 있습니다. 코드에 키를 직접 쓰지 마세요."
        % (display_path, name)
        for name, pattern in SECRET_PATTERNS.items()
        if pattern.search(text)
    ]


# ---------- 이벤트 처리 ----------

def handle_pre_tool_use(data: dict) -> List[str]:
    """Bash 명령을 검사해 위반 사유 목록을 돌려준다."""
    if data.get("tool_name") != "Bash":
        return []
    command = (data.get("tool_input") or {}).get("command", "")
    cwd = data.get("cwd") or os.getcwd()
    violations = []
    branch_created = False

    for segment in split_segments(command):
        git = parse_git_command(segment, cwd)
        if git is None:
            continue
        violations += check_dangerous(git)
        if git.sub in ("checkout", "switch") and BRANCH_CREATE_FLAGS & set(git.args):
            branch_created = True
        if git.sub == "commit":
            if not branch_created and current_branch(git.cwd) in PROTECTED_BRANCHES:
                violations.append(
                    "main/master 브랜치에서 직접 커밋할 수 없습니다. "
                    "새 브랜치를 만든 뒤 작업하세요."
                )
            messages, _ = parse_commit_args(git.args)
            violations += check_commit_message(messages)
            violations += check_files(git)
        elif git.sub == "add":
            violations += check_files(git)
    return violations


def handle_session_start(data: dict) -> Optional[dict]:
    """저장소와 브랜치를 알리고, 보호 브랜치면 경고한다."""
    cwd = data.get("cwd") or os.getcwd()
    root = repo_root(cwd)
    if root is None:
        return None
    branch = current_branch(cwd) or "(detached HEAD)"
    message = "📂 Git 저장소: %s | 브랜치: %s" % (os.path.basename(root), branch)
    output = {"systemMessage": message}
    if branch in PROTECTED_BRANCHES:
        warning = (
            "⚠️ 현재 %s 브랜치입니다. 작업 전에 새 브랜치를 만드세요." % branch
        )
        output["systemMessage"] = message + "\n" + warning
        output["hookSpecificOutput"] = {
            "hookEventName": "SessionStart",
            "additionalContext": warning
            + " main에서 직접 작업하지 말고 새 브랜치를 먼저 만들자고 안내하세요.",
        }
    return output


def count_lines(output: Optional[str]) -> int:
    """출력의 비어 있지 않은 줄 수."""
    return len([line for line in (output or "").splitlines() if line.strip()])


def handle_stop(data: dict) -> Optional[dict]:
    """미커밋 파일과 미푸시 커밋을 알린다."""
    cwd = data.get("cwd") or os.getcwd()
    if repo_root(cwd) is None:
        return None
    dirty = count_lines(run_git(["status", "--porcelain", "-uall"], cwd))
    upstream = run_git(["rev-parse", "--abbrev-ref", "@{u}"], cwd)
    if upstream and upstream.strip():
        unpushed_out = run_git(["rev-list", "--count", "@{u}..HEAD"], cwd)
        note = ""
    else:
        unpushed_out = run_git(["rev-list", "--count", "HEAD", "--not", "--remotes"], cwd)
        note = " (upstream 없음)"
    unpushed = int((unpushed_out or "0").strip() or 0)
    if dirty == 0 and unpushed == 0:
        return None
    lines = ["📋 Git 상태 안내"]
    if dirty:
        lines.append("- 미커밋 파일 %d개" % dirty)
    if unpushed:
        lines.append("- 미푸시 커밋 %d개%s" % (unpushed, note))
    return {"systemMessage": "\n".join(lines)}


def main() -> int:
    """stdin의 훅 이벤트를 처리하고 종료 코드를 돌려준다."""
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    try:
        data = json.loads(sys.stdin.buffer.read().decode("utf-8"))
    except ValueError:
        return 0
    event = data.get("hook_event_name")
    try:
        if event == "PreToolUse":
            violations = handle_pre_tool_use(data)
            if violations:
                print("🛑 Git Safety Guard가 실행을 차단했습니다:", file=sys.stderr)
                for item in violations:
                    print("- " + item, file=sys.stderr)
                return 2
        elif event in ("SessionStart", "Stop"):
            handler = handle_session_start if event == "SessionStart" else handle_stop
            output = handler(data)
            if output:
                print(json.dumps(output, ensure_ascii=False))
    except Exception as exc:  # 훅 오류로 작업이 막히지 않도록 검사를 건너뛴다
        print("[git_safety_guard] 오류로 검사를 건너뜁니다: %s" % exc, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
