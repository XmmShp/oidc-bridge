# Repository instructions

- Follow the [English development standards](.standards/docs/en/README.md) at the recorded submodule revision and the [English project documentation](docs/en/README.md).
- Follow the [Git branching standards](.standards/docs/en/02-development/git-branching.md) before editing. Inspect the branch and working tree, refresh the approved target, and create or reuse a compliant topic branch without discarding unrelated work. Do not edit, commit or push directly on protected branches. Merge through a change request with the required technical checks.
- Recommend independent local [code review](.standards/docs/en/01-governance/review-standards.md) before merge. Platform required approvals are 0 under REV-04.
- Keep temporary scripts and task evidence out of version control under [MNT-09](.standards/docs/en/05-maintenance/maintenance-standards.md#keep-acceptance-records-outside-source-repositories).
- Keep changes to project documentation in matching English and Simplified Chinese pages. Keep this file English only.
- Run every command that invokes `dotnet` with elevated permissions on this Windows workstation.
- Use the contributor-approved Git identity for both author and committer.
