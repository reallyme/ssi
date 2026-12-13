# Repository privacy controls

Repository ignore rules define a publication boundary. A path excluded by any
repository `.gitignore` must not be tracked, appear in reachable published
history, or enter a release archive. Explicit negated rules retain the approved
public generated-source exceptions. Local instruction files are always rejected,
even when an older branch lacks their ignore rule.

Install the local safeguards in each clone:

```sh
python3 scripts/install_repository_privacy_hooks.py
```

The installer preserves unrelated hooks and refuses to replace an existing
pre-commit or pre-push hook or a custom hook directory. Its checker and baseline
policy live in local Git metadata so switching to an older branch cannot remove
them. Reinstall after reviewing policy changes. Each worktree sharing that Git
metadata uses the installed safeguards.

The pre-commit hook inspects every indexed path against the staged ignore policy,
the working-tree policy, and the installed baseline. Force-adding an excluded
file does not bypass this check. Nested ignore files, filenames containing
newlines, and staged policies that differ from the worktree are handled by Git's
own ignore engine. Unmerged indices and invalid policy files fail closed.

The pre-push hook checks all ancestry reachable from each proposed branch or tag
tip, including intermediate commits that introduced and later deleted excluded
files. Existing remote ancestry does not create an exception. Neither hook
removes local contents or changes the index.

The `Repository privacy` workflow checks branch and tag pushes, pull requests,
and merge groups. The required policy lane and package preflight also inspect
history. Package preparation and publication inspect actual crate members with
their repository-relative source locations before extraction or upload; Cargo
`include` overrides do not bypass that check.

Git source archives have a matching `export-ignore` policy. After editing ignore
rules, update and verify it:

```sh
python3 scripts/update_archive_exclusions.py
python3 scripts/update_archive_exclusions.py --check
python3 scripts/check_repository_privacy.py --history HEAD
python3 -m unittest discover -s scripts/privacy/tests -p 'test_*.py'
node --test scripts/privacy/tests/repository_files.test.mjs
```

Archive checks also reject the frozen signed trusted-list corpus and its
manifests, the dedicated corpus test, and the local JSON-LD context copies.
Derived conformance cases remain available. Build the public checkout from the
reviewed source export. Run `python3 scripts/check_repository_privacy.py --public-source`
before uploading it. This check inspects all ancestry reachable from `HEAD`
for held data. A Git push includes tracked files regardless of archive rules.

These tools require Python 3.11 or newer and Git. Audit findings, private
preservation copies, and history-remediation plans belong in ignored local
storage, never in commits, PR descriptions, CI uploads, or release evidence.

Local hooks can be disabled, and CI executes after a commit reaches GitHub.
Required checks can prevent merging and releasing; they do not prevent initial
exposure on a public feature branch. A strict pre-upload guarantee requires a
server-side receive policy or a restricted publisher that validates a private
source before updating the public repository. Repository administrators must
approve and configure those remote controls separately.
