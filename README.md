# Git Safety Guard

Claude Code가 Git을 다룰 때 위험한 작업을 사전에 막고, 세션 시작·종료 때 Git 상태를 알려주는 훅입니다.

## 동작

| 이벤트 | 동작 |
|---|---|
| `SessionStart` | 현재 저장소와 브랜치를 표시합니다. `main`/`master`면 새 브랜치를 만들라고 경고합니다. Git 저장소가 아니면 조용히 넘어갑니다. |
| `PreToolUse` (Bash) | 아래 항목에 걸리면 `exit 2`로 차단하고 이유를 Claude에게 전달합니다. |
| `Stop` | 미커밋 파일 수와 미푸시 커밋 수를 터미널 메시지로 알립니다. 종료는 막지 않습니다. |

### 차단 항목

- 위험한 명령: `push --force`/`-f`/`--force-with-lease`/`+refspec`, `reset --hard`, `clean -f`, `branch -D`
- `main`/`master` 브랜치에서 직접 `git commit` (같은 명령에서 `checkout -b`로 새 브랜치를 만들면 통과)
- 커밋 메시지: `course :`, `fix :`, `feat :`, `docs :`, `refactor :`, `test :`, `chore :`, `style :` 중 하나로 시작하고 한글이 포함돼야 합니다. `-m`이 없으면 검사하지 않습니다.
- 민감 파일명: `.env`, `.env.*`(`.example`/`.sample`/`.template` 제외), `*.pem`, `*.key`, `*.p12`, `*.pfx`, `id_rsa` 등, `credentials.json`
- 키 패턴: `sk-`, `gsk_`, `ghp_`, `github_pat_`, `AKIA` (키 값은 출력하지 않습니다)
- 10MB 초과 파일

`git add`는 add 대상 파일, `git commit`은 staged 파일(`-a`면 수정된 추적 파일 포함)을 검사합니다. `.gitignore`로 제외된 파일은 대상이 아닙니다.

훅 자체에 오류가 나면 작업이 막히지 않도록 검사를 건너뜁니다(`exit 0`). 표준 라이브러리만 사용하고 API는 호출하지 않습니다.

## 설치

마켓플레이스를 등록한 뒤 플러그인을 설치합니다.

```bash
claude plugin marketplace add kyerimrim/git_safety_guard
claude plugin install git-safety-guard@kyerimrim-marketplace --scope user
```

현재 프로젝트에만 적용하려면 `--scope local`을 씁니다.

```bash
claude plugin install git-safety-guard@kyerimrim-marketplace --scope local
```

Hook은 플러그인의 `hooks/hooks.json`으로 등록되며, `python`이 PATH에 있어야 합니다. 같은 Hook을 `settings.json`에 직접 등록해 두었다면 중복 실행되므로 한쪽을 지워 주세요.

## 실행

훅 이벤트를 stdin으로 넣어 직접 확인할 수 있습니다.

```bash
echo '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git push --force"},"cwd":"."}' | python v14_02_git_safety_guard.py
```
