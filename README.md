# AWS SSM (sshPilot plugin)

Adds an **AWS SSM** protocol so AWS Session Manager shells open in a normal
sshPilot terminal tab — for environments where direct SSH is disabled.

Each connection runs:

```
aws ssm start-session --target <instance-id> [--profile …] [--region …] [--document-name …]
```

## Requirements

- **[AWS CLI v2](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html)**
  plus Amazon's **[Session Manager plugin](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-install-plugin.html)**
  (`session-manager-plugin`), both installed and on `PATH`. They are two
  separate downloads.
- A sign-in the AWS CLI can use (`aws login`, SSO, profiles, or environment).
  SSH Pilot versions after 6.6.1 offer the browser sign-in themselves when there
  is none or it has expired; with an older one, run `aws login` in a terminal.
  Company single sign-on needs `aws configure sso` once.
  **This plugin stores no credentials** — auth is delegated entirely to the CLI.
- Under Flatpak the host's `aws` is used via `flatpak-spawn --host` when it isn't
  present inside the sandbox.

## Use

Enable the plugin (Preferences ▸ Plugins) and restart. In the connection dialog
pick **AWS SSM** as the protocol, then set the instance id (and optionally
profile / region / SSM document).

The list button on **Instance ID** shows your machines by name, using the profile
and region in the form; the one on **AWS profile** shows the profiles the AWS CLI
knows (sshPilot 6.2.5 or later). The instance list needs the
`ssm:DescribeInstanceInformation` permission, and `ec2:DescribeInstances` for the
machines' names; with neither, type the id.

Type `exit` to end a session. Closing the tab leaves it open on AWS until it
times out, as closing any terminal running the AWS CLI does.

## Permissions

`process` (runs the `aws` CLI) — declared for transparency; sshPilot plugins run
unsandboxed with full app privileges. Only install plugins you trust.

## Develop / test

```sh
pip install pytest
pip install "sshpilot @ git+https://github.com/mfat/sshpilot" --no-deps
pytest -ra
```

The argv assembly (`build_ssm_argv`) is pure Python and unit-tested without the
AWS CLI or GTK.
