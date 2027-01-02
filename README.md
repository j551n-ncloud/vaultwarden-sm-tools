# Tools for Vaultwarden with a Secrets Manager

This repository has the tools for an unofficial fork of [Vaultwarden](https://github.com/dani-garcia/vaultwarden).
The fork adds a Secrets Manager: a place for the secrets that programs use, for example API keys and database passwords.
Owners and Admins manage it. They can give members and groups read access, or read and write access, to single projects.

WARNING: This is a hobby project and a proof of concept.
No independent expert has examined the security of the code.
Do not use it for real passwords or real secrets.

This project is not associated with Vaultwarden, Bitwarden or Bitwarden, Inc.

## Parts

| Part | Description | Guide |
|---|---|---|
| `release` | Scripts that test, build and update the server and the web vault | [Test, build, install and update](release/README.md) |
| `vwsm` | A command line tool for machines, CI jobs and AI agents | [vwsm](vwsm/README.md) |
| `github-action` | A GitHub Action that installs `vwsm` and reads secrets | [CI integrations](integrations/README.md#github-actions) |
| `gitlab-ci` | A GitLab CI template that installs `vwsm` | [CI integrations](integrations/README.md#gitlab-cicd) |
| `web-vault-tests` | Tests of the web vault in a real browser | [Browser tests](web-vault-tests/README.md) |

## Repositories

| Repository | Contents |
|---|---|
| [vaultwarden-sm](https://github.com/j551n-ncloud/vaultwarden-sm/tree/secrets-manager) | The server, branch `secrets-manager` |
| [vaultwarden-web](https://github.com/j551n-ncloud/vaultwarden-web/tree/secrets-manager) | The web vault, branch `secrets-manager` |
| [vaultwarden-sm-tools](https://github.com/j551n-ncloud/vaultwarden-sm-tools) | This repository |
| [vaultwarden-sm-ansible](https://github.com/j551n-ncloud/vaultwarden-sm-ansible) | The Ansible lookup plugin |

The server and the web vault are forks of the official projects.
This repository and the Ansible plugin do not have an official version below them.

Put the four repositories next to each other in one folder.
If a repository is in a different folder, set `SERVER_REPO`, `WEB_VAULT_REPO` or `ANSIBLE_REPO`.
The [release guide](release/README.md#repositories) tells you more.

## License

GPL-3.0. See [LICENSE](LICENSE).
