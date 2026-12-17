"""AWS SSM — open AWS Session Manager shells as a sshPilot protocol.

Many AWS environments disable inbound SSH and use
``aws ssm start-session`` instead. This plugin adds an "AWS SSM" protocol so an
SSM session opens in a normal sshPilot terminal tab. Authentication is delegated
entirely to the AWS CLI (profiles / SSO / environment) — no credentials are
stored by the plugin.

Protocol plugin: it registers a ``ProtocolBackend`` and returns a ``SpawnSpec``
whose argv the terminal runs directly (same contract as the built-in docker /
kubernetes backends). No GTK is imported.

Requires the AWS CLI v2 with the Session Manager plugin
(``session-manager-plugin``) installed and configured.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional, Tuple

from sshpilot.plugins.api import (
    FieldSpec,
    PluginContext,
    ProtocolBackend,
    ProtocolError,
    SpawnSpec,
    SshPilotPlugin,
)


AWS_CLI = (
    "Get the AWS CLI",
    "https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html",
)
SESSION_MANAGER_PLUGIN = (
    "Get the Session Manager plugin",
    "https://docs.aws.amazon.com/systems-manager/latest/userguide/"
    "session-manager-working-with-install-plugin.html",
)


# --- Flatpak helpers (stdlib only; plugins can't import platform_utils) ------

def _is_flatpak() -> bool:
    return bool(os.environ.get("FLATPAK_ID")) or os.path.exists("/.flatpak-info")


def _host_has(binary: str) -> bool:
    """Whether ``binary`` exists on the Flatpak host (outside the sandbox)."""
    spawn = shutil.which("flatpak-spawn")
    if not spawn:
        return False
    try:
        result = subprocess.run(
            [spawn, "--host", "which", binary],
            capture_output=True, text=True, timeout=10, check=False)
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False


# --- pure logic (no GTK) ----------------------------------------------------

def build_ssm_argv(data: Dict[str, Any], aws_bin: str, *,
                   flatpak_prefix: bool = False) -> List[str]:
    """Assemble the ``aws ssm start-session`` argv from connection data.

    ``flatpak_prefix`` prepends ``flatpak-spawn --host`` so the host's AWS CLI
    (with the user's profiles/SSO) is used from inside the sandbox."""
    instance = (data.get("instance_id") or "").strip()
    if not instance:
        raise ProtocolError("An EC2 instance id (i-…) is required.")

    argv = [aws_bin, "ssm", "start-session", "--target", instance]
    profile = (data.get("profile") or "").strip()
    if profile:
        argv += ["--profile", profile]
    region = (data.get("region") or "").strip()
    if region:
        argv += ["--region", region]
    document = (data.get("document_name") or "").strip()
    if document:
        argv += ["--document-name", document]

    if flatpak_prefix:
        argv = ["flatpak-spawn", "--host", *argv]
    return argv


def missing_programs(has_aws: bool, has_plugin: bool) -> ProtocolError:
    """The error for whichever of Amazon's two programs is not installed."""
    if not has_aws and not has_plugin:
        title, links = "Two Amazon programs are needed", [AWS_CLI, SESSION_MANAGER_PLUGIN]
        text = "Install both, then try again."
    elif not has_aws:
        title, links = "The AWS CLI is not installed", [AWS_CLI]
        text = "Install it, then try again."
    else:
        title = "Amazon's Session Manager plugin is not installed"
        links = [SESSION_MANAGER_PLUGIN]
        text = "Install it, then try again."
    try:
        from sshpilot.plugins.api import SetupRequired  # plugin API 1.19: buttons
    except ImportError:
        return ProtocolError("\n\n".join(
            [title, text, *(f"{label}:\n{url}" for label, url in links)]))
    return SetupRequired(title, text, links)


def _find_aws() -> Tuple[str, bool]:
    """The AWS CLI to run, and whether it lives on the Flatpak host.

    The CLI starts ``session-manager-plugin`` from the same ``PATH``, so both
    are looked for in the same place.
    """
    aws = shutil.which("aws")
    on_host = not aws and _is_flatpak()
    if on_host:
        has_aws, has_plugin = _host_has("aws"), _host_has("session-manager-plugin")
    else:
        has_aws, has_plugin = bool(aws), bool(shutil.which("session-manager-plugin"))
    if not (has_aws and has_plugin):
        raise missing_programs(has_aws, has_plugin)
    return aws or "aws", on_host


# --- suggestions for the connection editor (called off the UI thread) ---------

def _command_line(argv: List[str]) -> str:
    try:
        from sshpilot.plugins.api import local_command_line
    except ImportError:
        return shlex.join(argv)
    return local_command_line(argv)


def _run_aws(ctx: Any, aws: str, args: List[str]) -> str:
    """Output of one read-only AWS CLI command; its own error text on failure."""
    result = ctx.run_local_command(_command_line([aws, *args]), timeout=20)
    if result.exit_code != 0:
        raise RuntimeError((result.stderr or result.stdout or "").strip()
                           or f"aws exited with status {result.exit_code}")
    return result.stdout or ""


# What the AWS CLI says when there is no usable sign-in. Anything else (a wrong
# access key, no network, a missing permission) is not solved by signing in.
_NOT_SIGNED_IN = re.compile(
    r"NoCredentials|Unable to locate credentials|login session token"
    r"|reauthenticate|SSO Token|SSO session|ExpiredToken|has expired",
    re.IGNORECASE)
_NO_REGION = re.compile(r"NoRegion|You must specify a region", re.IGNORECASE)

# The regions an AWS account has from the start.
REGIONS = [
    ("us-east-1", "US East (N. Virginia)"),
    ("us-east-2", "US East (Ohio)"),
    ("us-west-1", "US West (N. California)"),
    ("us-west-2", "US West (Oregon)"),
    ("ca-central-1", "Canada (Central)"),
    ("sa-east-1", "South America (São Paulo)"),
    ("eu-central-1", "Europe (Frankfurt)"),
    ("eu-west-1", "Europe (Ireland)"),
    ("eu-west-2", "Europe (London)"),
    ("eu-west-3", "Europe (Paris)"),
    ("eu-north-1", "Europe (Stockholm)"),
    ("ap-south-1", "Asia Pacific (Mumbai)"),
    ("ap-southeast-1", "Asia Pacific (Singapore)"),
    ("ap-southeast-2", "Asia Pacific (Sydney)"),
    ("ap-northeast-1", "Asia Pacific (Tokyo)"),
    ("ap-northeast-2", "Asia Pacific (Seoul)"),
    ("ap-northeast-3", "Asia Pacific (Osaka)"),
]


def _scope(values: Dict[str, Any], *keys: str) -> List[str]:
    out: List[str] = []
    for key in keys:
        value = (values.get(key) or "").strip()
        if value:
            out += [f"--{key}", value]
    return out


def setup_needed(values: Dict[str, Any], ctx: Any, aws: str,
                 failure: str) -> Optional[ProtocolError]:
    """The sign-in or region ``failure`` (the CLI's words) asks for, if any."""
    no_region = bool(_NO_REGION.search(failure))
    if no_region:
        # The region is asked about first, signed in or not: look past it.
        try:
            _run_aws(ctx, aws, ["sts", "get-caller-identity", "--region", "us-east-1",
                                *_scope(values, "profile")])
            failure = ""
        except RuntimeError as error:
            failure = str(error)
    if _NOT_SIGNED_IN.search(failure):
        return _sign_in(values, ctx, aws, no_region)
    if no_region and not failure:
        return _choose_region(values, aws)
    return None


def _set_region(values: Dict[str, Any], aws: str, region: str) -> str:
    return _command_line([aws, "configure", "set", "region", region,
                          *_scope(values, "profile")])


def _region_choices() -> Dict[str, Any]:
    return {"choice_label": "Region", "default": "us-east-1",
            "choices": suggest_regions({}, None)}


def _choose_region(values: Dict[str, Any], aws: str) -> ProtocolError:
    title = "Choose an AWS region"
    try:
        from sshpilot.plugins.api import SetupAction, SetupRequired
    except ImportError:
        return ProtocolError(f"{title}\n\nType where your machines are in Region, "
                             "for example eu-central-1.")
    return SetupRequired(title, "The place your machines run in.", action=SetupAction(
        label="Continue", waiting="Saving…",
        commands=lambda region: [_set_region(values, aws, region)], **_region_choices()))


def _sign_in(values: Dict[str, Any], ctx: Any, aws: str, no_region: bool) -> ProtocolError:
    title = "Sign in to AWS"
    login = [aws, "login", *_scope(values, "profile")]
    if _uses_sso(values, ctx, aws):
        login, no_region = [aws, "sso", "login", *_scope(values, "profile")], False
    try:
        from sshpilot.plugins.api import SetupAction, SetupRequired
    except ImportError:
        command = " ".join(["aws", *map(shlex.quote, login[1:])])
        return ProtocolError(f"{title}\n\nRun this in a terminal, then try again:\n{command}")

    def commands(region: Optional[str]) -> List[str]:
        if region is None:
            return [_command_line(login + (
                _scope(values, "region") if login[1] == "login" else []))]
        # Without a terminal the CLI does not save the region it signed in with.
        return [_command_line([*login, "--region", region]),
                _set_region(values, aws, region)]

    return SetupRequired(
        title,
        "Choose where your machines are, then sign in with your browser."
        if no_region else "You will sign in with your browser.",
        action=SetupAction(label="Sign In", waiting="Waiting for your browser…",
                           # After a switch of accounts the CLI asks whether the
                           # profile may use the one just signed in with.
                           commands=commands, input="y\n", **(_region_choices() if no_region else {})))


def _setting(values: Dict[str, Any], ctx: Any, aws: str, name: str) -> str:
    """One setting of the profile, or "" when it is not set."""
    try:
        return _run_aws(ctx, aws, ["configure", "get", name,
                                   *_scope(values, "profile")]).strip()
    except RuntimeError:
        return ""


def _uses_sso(values: Dict[str, Any], ctx: Any, aws: str) -> bool:
    """Whether the profile signs in through a company's IAM Identity Center."""
    with ThreadPoolExecutor(max_workers=2) as pool:
        return any(pool.map(lambda name: _setting(values, ctx, aws, name),
                            ("sso_session", "sso_start_url")))


def account_name(identity_json: str) -> str:
    """``mfat · 123456789012`` from ``sts get-caller-identity``."""
    identity = json.loads(identity_json or "{}")
    # arn:aws:iam::1234:user/team/mfat, …:assumed-role/Admin/jo@corp, …:root
    name = str(identity.get("Arn") or "").rpartition(":")[2].rpartition("/")[2]
    return " · ".join(part for part in (name, str(identity.get("Account") or "")) if part)


def account_status(values: Dict[str, Any], ctx: Any) -> Any:
    """The "AWS account" row of the connection form (plugin API 1.19)."""
    from sshpilot.plugins.api import EditorStatus, SetupAction, SetupRequired

    try:
        aws, _on_host = _find_aws()
    except SetupRequired as missing:
        return EditorStatus(missing.title, button="Install…", setup=missing,
                            suggested=True, announce=True)
    scope = _scope(values, "profile", "region")
    with ThreadPoolExecutor(max_workers=2) as pool:
        identity = pool.submit(_run_aws, ctx, aws,
                               ["sts", "get-caller-identity", "--output", "json", *scope])
        login = pool.submit(_setting, values, ctx, aws, "login_session")
    failure = identity.exception()
    if failure is not None:
        needed = setup_needed(values, ctx, aws, str(failure))
        if needed is None:
            raise failure
        region_only = needed.action.label != "Sign In"
        return EditorStatus(
            "No region chosen" if region_only else "Not signed in",
            button="Choose Region…" if region_only else "Sign In",
            setup=needed, suggested=True)

    sign_out: List[str] = []
    if login.result():
        sign_out = [aws, "logout", *_scope(values, "profile")]
    elif _uses_sso(values, ctx, aws):
        sign_out = [aws, "sso", "logout"]
    name = account_name(identity.result())
    if not sign_out:  # access keys and the like: nothing to sign out of
        return EditorStatus(name)
    return EditorStatus(name, button="Sign Out", setup=SetupRequired(
        "Sign out of AWS", action=SetupAction(
            label="Sign Out", waiting="Signing out…",
            commands=lambda _choice: [_command_line(sign_out)])))


def suggest_profiles(values: Dict[str, Any], ctx: Any) -> List[Tuple[str, str]]:
    aws, _on_host = _find_aws()  # run_local_command reaches the host by itself
    out = _run_aws(ctx, aws, ["configure", "list-profiles"])
    return [(name, name) for name in map(str.strip, out.splitlines()) if name]


def suggest_instances(values: Dict[str, Any], ctx: Any) -> List[Tuple[str, str]]:
    """Machines by name: those Session Manager reaches first, then the other
    running ones, marked, so a missing machine explains itself.

    The two lists need different AWS permissions. One of them is enough.
    """
    aws, _on_host = _find_aws()
    scope = _scope(values, "profile", "region")
    scope += ["--output", "json"]

    with ThreadPoolExecutor(max_workers=2) as pool:
        managed = pool.submit(
            _run_aws, ctx, aws, ["ssm", "describe-instance-information", *scope])
        running = pool.submit(
            _run_aws, ctx, aws, ["ec2", "describe-instances", "--filters",
                                 "Name=instance-state-name,Values=running", *scope])
    if managed.exception() and running.exception():
        failure = managed.exception()
        raise setup_needed(values, ctx, aws, str(failure)) or failure
    found = merge_instances(
        None if managed.exception() else managed.result(),
        None if running.exception() else running.result())
    if not found:
        raise _no_machines(values, ctx, aws)
    return found


def _no_machines(values: Dict[str, Any], ctx: Any, aws: str) -> ProtocolError:
    """An empty list says where it looked: each region has its own machines."""
    region = ((values.get("region") or "").strip()
              or _setting(values, ctx, aws, "region"))
    title = f"No machines in {dict(REGIONS).get(region, region)}" if region else "No machines found"
    text = "If yours are somewhere else, pick that place in Region and try again."
    try:
        from sshpilot.plugins.api import SetupRequired
    except ImportError:
        return ProtocolError(f"{title}\n\n{text}")
    return SetupRequired(title, text)


def suggest_regions(values: Dict[str, Any], ctx: Any) -> List[Tuple[str, str]]:
    return [(code, f"{name} · {code}") for code, name in REGIONS]


def merge_instances(managed_json: Any, running_json: Any) -> List[Tuple[str, str]]:
    """``(instance id, label)`` pairs; ``None`` for a list AWS refused."""
    names: Dict[str, str] = {}
    for reservation in _items(running_json, "Reservations"):
        for instance in reservation.get("Instances") or []:
            tags = {t.get("Key"): t.get("Value") for t in instance.get("Tags") or []}
            names[instance["InstanceId"]] = (tags.get("Name") or "").strip()

    online: Dict[str, str] = {}
    for info in _items(managed_json, "InstanceInformationList"):
        if info.get("PingStatus") == "Online":
            iid = info["InstanceId"]
            online[iid] = (names.get(iid) or info.get("Name")
                           or info.get("ComputerName") or "")

    def rows(found: Dict[str, str], note: str = "") -> List[Tuple[str, str]]:
        ordered = sorted(found.items(),
                         key=lambda item: (not item[1], item[1].lower(), item[0]))
        return [(iid, (f"{name} · {iid}" if name else iid) + note)
                for iid, name in ordered]

    others = {iid: name for iid, name in names.items() if iid not in online}
    # Without the first list nothing is known about who is reachable.
    note = "" if managed_json is None else " (not reachable by Session Manager)"
    return rows(online) + rows(others, note)


def _items(text: Any, key: str) -> List[Dict[str, Any]]:
    return (json.loads(text).get(key) or []) if text and text.strip() else []


def _suggest(provider: Any) -> Dict[str, Any]:
    """``suggest=`` where this sshPilot knows it (plugin API 1.16)."""
    if "suggest" in getattr(FieldSpec, "__dataclass_fields__", {}):
        return {"suggest": provider}
    return {}


# --- protocol backend -------------------------------------------------------

class AwsSsmBackend(ProtocolBackend):
    protocol_id = "ssm"
    display_name = "AWS SSM"
    default_port = None
    status_title = "AWS account"
    status_fields = ("profile", "region")

    def capabilities(self) -> frozenset:
        # Not an SSH transport — hide SFTP, port-forwarding, ssh-copy-id, etc.
        return frozenset()

    def connection_fields(self) -> List[FieldSpec]:
        return [
            FieldSpec(key="instance_id", label="Instance ID", kind="text",
                      required=True, placeholder="i-0123456789abcdef0",
                      **_suggest(suggest_instances)),
            FieldSpec(key="profile", label="AWS profile", kind="text",
                      placeholder="default", group="advanced",
                      **_suggest(suggest_profiles)),
            FieldSpec(key="region", label="Region", kind="text",
                      placeholder="eu-central-1", group="advanced",
                      **_suggest(suggest_regions)),
            FieldSpec(key="document_name", label="SSM document", kind="text",
                      placeholder="(account default)", group="advanced"),
        ]

    def validate(self, data: Dict[str, Any]) -> List[str]:
        if not (data.get("instance_id") or "").strip():
            return ["An instance id is required."]
        return []

    def summary(self, data: Dict[str, Any]) -> str:
        # Also the name a connection saved without one is given.
        return (data.get("instance_id") or "").strip()

    def editor_status(self, data: Dict[str, Any], ctx: Any) -> Any:
        return account_status(data, ctx)

    def check_setup(self, data: Dict[str, Any], ctx: Any) -> Optional[ProtocolError]:
        """Asked by sshPilot (plugin API 1.19) after a connection failed."""
        try:
            aws, _on_host = _find_aws()
            _run_aws(ctx, aws, ["sts", "get-caller-identity",
                                *_scope(data, "profile", "region")])
        except ProtocolError as error:
            return error
        except RuntimeError as error:
            return setup_needed(data, ctx, aws, str(error))
        return None

    def build_spawn(self, connection: Any, ctx: PluginContext) -> SpawnSpec:
        data = getattr(connection, "data", None) or {}
        aws, flatpak_prefix = _find_aws()
        argv = build_ssm_argv(data, aws, flatpak_prefix=flatpak_prefix)
        return SpawnSpec(argv=argv, env=dict(os.environ))


class Plugin(SshPilotPlugin):
    def activate(self, ctx: PluginContext) -> None:
        ctx.register_protocol(AwsSsmBackend())
