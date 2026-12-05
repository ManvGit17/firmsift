# ADR 0002: Project name

- Status: accepted
- Date: 2026-12-05

## Candidates (checked 2026-12-05)

| Name | GitHub repos with the name | PyPI |
|---|---|---|
| firmsift | 0 | free |
| firmreach | 0 | free |
| reachsift | 0 | free |
| binreach | 0 | free |

The GitHub figure is a search of repository names; PyPI was checked with `pypi.org/pypi/<name>/json` returning 404. Also checked and rejected: firmtriage (1 repo), vulnsift (3), firmlens (5).

## Decision
**firmsift**: the working name from the plan. "Sift" says what the project does: it removes noise from CVE lists rather than adding another scanner. The same name is used for the repository, the Python package and the CLI.

## Consequences
- Register the PyPI name only if and when a release is published.
- The private GitHub repository is `ManvGit17/firmsift`.
