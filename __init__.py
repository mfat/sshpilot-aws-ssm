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
import shlex
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Tuple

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
    scope: List[str] = []
    for key, flag in (("profile", "--profile"), ("region", "--region")):
        value = (values.get(key) or "").strip()
        if value:
            scope += [flag, value]
    scope += ["--output", "json"]

    with ThreadPoolExecutor(max_workers=2) as pool:
        managed = pool.submit(
            _run_aws, ctx, aws, ["ssm", "describe-instance-information", *scope])
        running = pool.submit(
            _run_aws, ctx, aws, ["ec2", "describe-instances", "--filters",
                                 "Name=instance-state-name,Values=running", *scope])
    if managed.exception() and running.exception():
        raise managed.exception()
    return merge_instances(
        None if managed.exception() else managed.result(),
        None if running.exception() else running.result())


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
                      placeholder="eu-central-1", group="advanced"),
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

    def build_spawn(self, connection: Any, ctx: PluginContext) -> SpawnSpec:
        data = getattr(connection, "data", None) or {}
        aws, flatpak_prefix = _find_aws()
        argv = build_ssm_argv(data, aws, flatpak_prefix=flatpak_prefix)
        return SpawnSpec(argv=argv, env=dict(os.environ))


class Plugin(SshPilotPlugin):
    def activate(self, ctx: PluginContext) -> None:
        ctx.register_protocol(AwsSsmBackend())
