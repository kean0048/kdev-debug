# Releasing

The release workflow is `.github/workflows/release.yml`. It triggers on a `v*`
tag, checks that the tag equals `dmesg_agent/__init__.py:__version__`, runs
ruff/mypy/tests/coverage/offline eval, builds the sdist and wheel, creates the
GitHub Release, and (optionally) publishes to PyPI.

## One-time PyPI setup (browser only)

PyPI Trusted Publishing uses GitHub OIDC: there is **no API token** to create
or store. The repository side is already prepared (`id-token: write` and a
guarded publish step); only the PyPI account owner can click through this.

1. Sign in at <https://pypi.org> (2FA required for the first project).
2. Open **Account settings → Publishing**:
   <https://pypi.org/manage/account/publishing/>
3. Under **Add a new pending publisher**, enter exactly:

   | Field | Value |
   |---|---|
   | PyPI Project Name | `dmesg-agent` |
   | Owner | `kean0048` |
   | Repository name | `kdev-debug` |
   | Workflow name | `release.yml` |
   | Environment name | *(leave empty)* |

   That is a *pending* publisher: it authorizes the first upload and becomes a
   normal publisher automatically after the project exists.
4. Enable the guarded publish step. Either:
   - GitHub → repo **Settings → Secrets and variables → Actions → Variables →
     New repository variable**: name `PYPI_PUBLISH`, value `true`; or
   - `gh variable set PYPI_PUBLISH --body true --repo kean0048/kdev-debug`

   Without this variable the release still succeeds but does not publish to
   PyPI (`if: vars.PYPI_PUBLISH == 'true'`).

## Cutting a release

```bash
# 1) bump the single version source and record it
$EDITOR dmesg_agent/__init__.py          # __version__ = "X.Y.Z"
$EDITOR CHANGELOG.md
# 2) run the gates locally
ruff check . && mypy
pytest tests/ -q --cov=dmesg_agent
dmesg-agent eval
# 3) commit, tag, push (the tag triggers the workflow)
git add -A && git commit -m "release: vX.Y.Z"
git tag -a vX.Y.Z -m "vX.Y.Z"
git push origin main
git push origin vX.Y.Z
```

Verify afterwards:

- Actions run is green; the PyPI step shows the uploaded files.
- `pip install dmesg-agent==X.Y.Z` in a clean venv; `dmesg-agent --version`.
- <https://pypi.org/project/dmesg-agent/> shows the release.

## One-time setup (needs a human, browser + GitHub)

Not required until you actually want `pip install dmesg-agent` to work.
Nothing below is needed for GitHub Releases.

1. **Create the PyPI project record** (one upload is enough to reserve the
   name): on pypi.org → Your projects → "Add a new project" → upload the wheel
   and sdist from `dist/` (built by the Release workflow, or `python -m build`)
   with "Provenance" checked. Name: `dmesg-agent`.
2. **Trusted publisher** on pypi.org, same project page → Publishing →
   "Add a new pending publisher":
   - Owner: `kean0048`
   - Repository name: `kdev-debug`
   - Workflow name: `release.yml`
   - Environment name: leave empty
3. **GitHub side**: repo Settings → Secrets and variables → Actions →
   Variables → New repository variable `PYPI_PUBLISH` = `true`. Also consider
   adding secret `MINIMAX_API_KEY` there — the known-issue workflow then runs
   weekly extraction automatically (raises root-cause coverage).

Verification: push a tag and the Release job's "Publish to PyPI" step must show
two uploads (`dmesg_agent-X.Y.Z-py3-none-any.whl`, `dmesg-agent-X.Y.Z.tar.gz`)
and `pip download dmesg-agent==X.Y.Z` resolves.

## Troubleshooting

| Error | Cause / fix |
|---|---|
| `invalid-publisher` / "Trusted publishing exchange failure" | Owner/repo/workflow/environment on PyPI do not match exactly. Filename is `release.yml`, not the full path; environment must stay empty. |
| `400 File already exists` | The version was already uploaded. Bump `__version__`; PyPI never allows overwriting a release. |
| Publish step skipped | Repository variable `PYPI_PUBLISH` is not `true`. |
| Tag guard fails | `__version__` and the tag disagree (`vX.Y.Z`). |

## What needs a human

Only the PyPI login/2FA and any first-project approval. Everything in the
repository (workflow, permissions, guard, docs) is already in place. If a
release fails, paste the failing step's log here and the repo-side fix can be
made directly.
