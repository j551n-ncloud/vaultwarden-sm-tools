# Use vwsm in CI jobs

This guide shows how a CI job reads secrets with [`vwsm`](../vwsm/README.md).

| Term | Meaning |
|---|---|
| Runner | The computer or container that runs a CI job |
| Machine account | An identity for a program, with access to projects |
| Access token | The credential of a machine account |
| Secret ID | The identifier of one secret, for example `11111111-2222-3333-4444-555555555555` |

## Before you start

WARNING: This project is a proof of concept. Do not use it for real secrets.

WARNING: An access token contains the organization key. Only the server limits which secrets the token can read.
Keep secrets of persons out of this organization.

1. Create a machine account for each repository. Do not add `--write`.
2. Create an access token with an expiry date: `vwsm admin create-token <org> <machine> ci --expires-days 90`.
3. Store the token as a protected secret of your CI system.
4. Make sure that the runner can connect to your server with `https`.

The runner must run Linux on an amd64 or arm64 processor.

## Use `vwsm run`

`vwsm run` gives the secrets to one command only. Use it whenever you can.

- Each `--env NAME` gives the secret with the name `NAME` to the command.
- `vwsm run` refuses some names, for example `PATH`. The full list is in [`names.rs`](../vwsm/src/names.rs).
- The command does not start if the variable is already set.
- The command and everything it starts can read the secrets.

Do not use `--all`. With `--all`, a person who can write a secret also chooses the variable names.

## GitHub Actions

The job needs:

- `bash`, `curl`, `sha256sum`, `awk` and `od` on the runner. The Linux runners of GitHub have them.
- A GitHub secret with the access token, for example `VWSM_ACCESS_TOKEN`.

No tag contains the action yet. Replace `<tag>` with a tag or a commit ID that contains the folder `github-action`.

### Recommended: install only, then `vwsm run`

```yaml
jobs:
  deploy:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
      - uses: j551n-ncloud/vaultwarden-sm-tools/github-action@<tag>
        with:
          version: "0.2.0"
          install-only: "true"
      - run: vwsm run --env DB_PASSWORD -- ./deploy.sh
        env:
          VWSM_SERVER: https://vault.example.com
          VWSM_ACCESS_TOKEN: ${{ secrets.VWSM_ACCESS_TOKEN }}
```

### Give secrets to the following steps

Use this only if a following step cannot use `vwsm run`.

WARNING: Each following step of the job can read these values. This includes actions of other persons.

```yaml
      - uses: j551n-ncloud/vaultwarden-sm-tools/github-action@<tag>
        with:
          version: "0.2.0"
          server: https://vault.example.com
          access-token: ${{ secrets.VWSM_ACCESS_TOKEN }}
          secrets: |
            DB_PASSWORD=11111111-2222-3333-4444-555555555555
            DEPLOY_KEY=66666666-7777-8888-9999-000000000000
      - run: ./deploy.sh
```

### Inputs

| Input | Required | Meaning |
|---|---|---|
| `version` | Yes | Version of `vwsm`, for example `0.2.0`. The action does not accept `latest`. |
| `server` | To read secrets | Address of the server |
| `access-token` | To read secrets | Access token of the machine account |
| `secrets` | To read secrets | One line for each secret |
| `ca-file` | No | PEM file of your own certificate authority. The action uses it only to connect to your server. |
| `install-only` | No | `true` installs `vwsm` and reads no secret |

With `install-only`, set `VWSM_CA_FILE` in your own step if you need a CA file.

### Lines of the input `secrets`

Each line has the form `ENV_NAME=<secret ID>`.

- `ENV_NAME` is the variable name for the following steps. It can differ from the name of the secret.
- Use the secret ID. `vwsm secret get` does not accept the name of a secret.
- The action ignores empty lines and lines that start with `#`.

1. Set `VWSM_SERVER` and `VWSM_ACCESS_TOKEN` on your computer.
2. Run `vwsm secret list`.
3. Copy the ID of each secret that the job needs.

The action refuses these names:

- names that are not valid variable names
- names that `vwsm run` refuses
- names that start with `GITHUB_` or `RUNNER_`
- a name that occurs twice

The step also fails in these cases:

| Condition |
|---|
| The action cannot read a secret. |
| A value is empty. |
| A value contains a zero byte or the byte `0x01`. |

If the step fails, the following steps get none of the secrets.

## GitLab CI/CD

The job needs:

- An image with `sh` and `curl` or `wget`, for example Alpine.
- The standard tools `sha256sum`, `awk` and `mktemp`.

Some images, for example the official Debian images, have no `curl` and no `wget`.
For such an image, install one of them before the template runs:

```yaml
  before_script:
    - apt-get update && apt-get install -y curl ca-certificates
    - !reference [.vwsm, before_script]
```

Create these CI/CD variables in the settings of the project:

| Variable | Value | Settings |
|---|---|---|
| `VWSM_VERSION` | Version of `vwsm`, for example `0.2.0` | None. You can also set it in `.gitlab-ci.yml`. |
| `VWSM_SERVER` | `https://vault.example.com` | None |
| `VWSM_ACCESS_TOKEN` | The access token | Masked and protected |
| `VWSM_CA_FILE` | Only for your own CA: the PEM file | Type "File" |

WARNING: Do not write the access token in `.gitlab-ci.yml`.

A protected variable is only available to jobs on protected branches and protected tags.

No tag contains the template yet. Replace `<tag>` with a tag or a commit ID that contains the folder `gitlab-ci`.

```yaml
include:
  - remote: https://raw.githubusercontent.com/j551n-ncloud/vaultwarden-sm-tools/<tag>/gitlab-ci/vwsm.gitlab-ci.yml

deploy:
  extends: .vwsm
  image: alpine:3
  variables:
    VWSM_VERSION: "0.2.0"
  script:
    - vwsm run --env DB_PASSWORD -- ./deploy.sh
```

The template installs `vwsm` in `before_script`.
If your job has its own `before_script`, it replaces the one of the template. Then include both:

```yaml
  before_script:
    - !reference [.vwsm, before_script]
    - echo "my own commands"
```

The template does not give secrets to the whole job. Use `vwsm run` for each command that needs them.

## Jenkins

This example is not tested.

The job needs:

- `vwsm` in the `PATH` of the agent. See the [releases](https://github.com/j551n-ncloud/vaultwarden-sm-tools/releases).
- A credential of the type "Secret text" with the ID `vwsm-access-token`.
- The Credentials Binding plugin.

1. Download the program of one version and `SHA256SUMS` of the same release.
2. Run `sha256sum -c SHA256SUMS --ignore-missing`.
3. Copy the program to the agent as `vwsm`.
4. Add this stage to your `Jenkinsfile`.

```groovy
stage('Deploy') {
    environment {
        VWSM_SERVER = 'https://vault.example.com'
    }
    steps {
        withCredentials([string(credentialsId: 'vwsm-access-token', variable: 'VWSM_ACCESS_TOKEN')]) {
            sh 'vwsm run --env DB_PASSWORD -- ./deploy.sh'
        }
    }
}
```

Use single quotes for `sh`. With double quotes, Groovy puts values into the text of the command.

## Security notes

### Pin the version

- Set an exact `vwsm` version. Change it only after you read the release.
- Pin the action and the template to a commit ID. A person can move a tag.

The action and the template compare the program with `SHA256SUMS` of the same release.
This finds a damaged download. It does not protect against a person who can change the release.

### Protect the access token

- Store the token only as a protected secret of your CI system.
- Give the machine account read access to the necessary projects only.
- Set an expiry date. Revoke the token if it is possibly known: `vwsm admin revoke-token <machine> <token>`.
- Give write access to your repository only to persons who are permitted to read the secrets.

### What masking can and cannot do

Masking replaces a known text with `***` in the log of a job.

| CI system | Masked text |
|---|---|
| GitHub Actions | The GitHub secrets, and each line of each value that the action reads |
| GitHub Actions with `vwsm run` | The GitHub secrets only |
| GitLab CI/CD | The masked variables only, not the values from `vwsm run` |
| Jenkins | The bound credential only, not the values from `vwsm run` |

- Masking does not find a changed value, for example Base64 or only a part of a line.
- Masking does not protect files, artifacts or data that a job sends to a different computer.
- Masking does not stop a person who can change the job.
- The action masks short lines too. A line such as `{` then appears as `***` everywhere in the log.

CAUTION: Do not print a secret, also if the CI system masks it.

### Pull requests from forks

GitHub does not give secrets to a `pull_request` workflow from a fork. The action then fails.

WARNING: `pull_request_target` has the secrets. Do not run code of a fork in such a workflow.

GitLab does not give protected variables to branches that are not protected.
Check who can run pipelines for merge requests from forks in your project.

### Runners that you operate

A job can leave files on a runner that other jobs use.
`vwsm` [saves its login](../vwsm/README.md#saved-session) in a file.

- When the action reads secrets, it deletes this file at the end of its step.
- If you set `VWSM_STATE_DIR` yourself, the action does not delete the file.
- With `vwsm run`, set `VWSM_STATE_DIR=none` if other users can use the computer.
- With `VWSM_STATE_DIR=none`, each command logs in again. The server limits the number of logins.

## Tests

1. Run `bash github-action/test.sh`. The tests need no server and no network.
2. Run `shellcheck github-action/*.sh`.

The workflow [`integrations.yml`](../.github/workflows/integrations.yml) runs both.
