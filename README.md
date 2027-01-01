# Tools for Vaultwarden with a Secrets Manager

This repository has the tools for an unofficial fork of [Vaultwarden](https://github.com/dani-garcia/vaultwarden).
The fork adds a Secrets Manager: a place for the secrets that programs use, for example API keys and database passwords.

WARNING: This is a hobby project and a proof of concept.
No independent expert has examined the security of the code.
Do not use it for real passwords or real secrets.

The [release guide](release/README.md) also tells you how to install the fork on a server.
Use that part only if you decided to run the fork at your own risk.

This project is not associated with Vaultwarden, Bitwarden or Bitwarden, Inc.
One person maintains it. It is not from the Vaultwarden team or the Bitwarden team.

The Secrets Manager operates only with SQLite. With MySQL, MariaDB or PostgreSQL, it is off.

## Questions and problems

Do not send questions or problems about this fork to Vaultwarden or Bitwarden.

| Topic | Where |
|---|---|
| A question or an error | [Issues of this repository](https://github.com/j551n-ncloud/vaultwarden-sm-tools/issues) |
| A security problem | [SECURITY.md](SECURITY.md) |

## Parts

| Part | Description | Guide |
|---|---|---|
| `release` | Scripts that test, build and update the server and the web vault | [Test, build, install and update](release/README.md) |
| `vwsm` | A command line tool for machines, CI jobs and AI agents | [vwsm](vwsm/README.md) |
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
