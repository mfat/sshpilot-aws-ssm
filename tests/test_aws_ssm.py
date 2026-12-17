"""Tests for AWS SSM. Pure argv assembly is tested directly; the backend's
registration is tested via the registry (template style). No GTK needed."""

import importlib.util
import json
import os
import shlex
import sys

import pytest

HERE = os.path.dirname(__file__)


def _load():
    spec = importlib.util.spec_from_file_location(
        "aws_ssm_plugin", os.path.join(HERE, "..", "__init__.py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


class _Conn:
    def __init__(self, **data):
        self.data = data


def test_build_argv_minimal():
    mod = _load()
    argv = mod.build_ssm_argv({"instance_id": "i-123"}, "/usr/bin/aws")
    assert argv == ["/usr/bin/aws", "ssm", "start-session", "--target", "i-123"]


def test_build_argv_with_all_options():
    mod = _load()
    argv = mod.build_ssm_argv({
        "instance_id": "i-abc",
        "profile": "prod",
        "region": "eu-central-1",
        "document_name": "AWS-StartInteractiveCommand",
    }, "aws")
    assert argv == [
        "aws", "ssm", "start-session", "--target", "i-abc",
        "--profile", "prod",
        "--region", "eu-central-1",
        "--document-name", "AWS-StartInteractiveCommand",
    ]


def test_build_argv_flatpak_prefix():
    mod = _load()
    argv = mod.build_ssm_argv({"instance_id": "i-1"}, "aws", flatpak_prefix=True)
    assert argv[:3] == ["flatpak-spawn", "--host", "aws"]
    assert argv[-2:] == ["--target", "i-1"]


def test_build_argv_requires_instance():
    mod = _load()
    with pytest.raises(mod.ProtocolError):
        mod.build_ssm_argv({"instance_id": "  "}, "aws")


def test_validate():
    mod = _load()
    backend = mod.AwsSsmBackend()
    assert backend.validate({"instance_id": "i-1"}) == []
    assert backend.validate({}) != []
    assert backend.capabilities() == frozenset()
    assert {f.key for f in backend.connection_fields()} == {
        "instance_id", "profile", "region", "document_name"}


def test_summary_is_the_instance_id():
    """The app names a connection saved without a name after its summary."""
    backend = _load().AwsSsmBackend()
    assert backend.summary({"instance_id": " i-1 ", "region": "eu-west-1"}) == "i-1"
    assert backend.summary({}) == ""


def test_build_spawn_uses_which(monkeypatch):
    mod = _load()
    monkeypatch.setattr(mod.shutil, "which",
                        lambda name: f"/usr/bin/{name}")
    spec = mod.AwsSsmBackend().build_spawn(_Conn(instance_id="i-9"), None)
    assert spec.argv == ["/usr/bin/aws", "ssm", "start-session", "--target", "i-9"]


def test_build_spawn_missing_aws_raises(monkeypatch):
    mod = _load()
    monkeypatch.setattr(mod.shutil, "which", lambda name: None)
    monkeypatch.setattr(mod, "_is_flatpak", lambda: False)
    with pytest.raises(mod.ProtocolError):
        mod.AwsSsmBackend().build_spawn(_Conn(instance_id="i-9"), None)


def test_activate_registers_protocol():
    mod = _load()
    from sshpilot.plugins import registry as registry_mod
    registry_mod._registry = None
    mod.Plugin().activate(_ctx(registry_mod))
    assert registry_mod.protocol_registry().get_or_none("ssm") is not None


@pytest.mark.parametrize("installed, shown, not_shown", [
    ((), ["getting-started-install", "working-with-install-plugin"], []),
    (("aws",), ["working-with-install-plugin"], ["getting-started-install"]),
    (("session-manager-plugin",), ["getting-started-install"],
     ["working-with-install-plugin"]),
])
@pytest.mark.parametrize("flatpak", [False, True])
def test_only_the_missing_programs_are_named(monkeypatch, installed, shown, not_shown, flatpak):
    mod = _load()
    monkeypatch.setattr(mod.shutil, "which", lambda name: (
        f"/usr/bin/{name}" if name in installed and not flatpak else None))
    monkeypatch.setattr(mod, "_is_flatpak", lambda: flatpak)
    monkeypatch.setattr(mod, "_host_has", lambda name: name in installed)
    for call in (
        lambda: mod.AwsSsmBackend().build_spawn(_Conn(instance_id="i-9"), None),
        lambda: mod.suggest_instances({}, None),
        lambda: mod.suggest_profiles({}, None),
    ):
        with pytest.raises(mod.ProtocolError) as error:
            call()
        assert all(part in str(error.value) for part in shown)
        assert not any(part in str(error.value) for part in not_shown)


def test_missing_programs_without_buttons_keeps_the_addresses(monkeypatch):
    """sshPilot before plugin API 1.19 has no SetupRequired."""
    import sshpilot.plugins.api as api

    mod = _load()
    monkeypatch.delattr(api, "SetupRequired", raising=False)
    error = mod.missing_programs(False, False)
    assert type(error) is mod.ProtocolError
    assert mod.AWS_CLI[1] in str(error) and mod.SESSION_MANAGER_PLUGIN[1] in str(error)


class _Result:
    def __init__(self, stdout="", stderr="", exit_code=0):
        self.stdout, self.stderr, self.exit_code = stdout, stderr, exit_code


class _AwsCtx:
    """Answers by the AWS service word in the command line."""

    def __init__(self, **answers):
        self.answers, self.commands = answers, []

    def run_local_command(self, command, *, timeout=30, input=None):
        self.commands.append(command)
        return next(a for word, a in self.answers.items() if f" {word} " in command)


MANAGED = json.dumps({"InstanceInformationList": [
    {"InstanceId": "i-web", "PingStatus": "Online", "ComputerName": "ip-1.internal"},
    {"InstanceId": "mi-office", "PingStatus": "Online", "Name": "office"},
    {"InstanceId": "i-lost", "PingStatus": "ConnectionLost", "ComputerName": "x"},
]})
RUNNING = json.dumps({"Reservations": [{"Instances": [
    {"InstanceId": "i-web", "Tags": [{"Key": "Name", "Value": "web"}]},
    {"InstanceId": "i-bare"},
]}]})
DENIED = _Result(stderr="AccessDenied", exit_code=254)


@pytest.fixture
def aws_mod(monkeypatch):
    mod = _load()
    monkeypatch.setattr(mod.shutil, "which", lambda name: "/opt/aws")
    return mod


def test_instances_are_named_and_reachable_ones_come_first(aws_mod):
    ctx = _AwsCtx(ssm=_Result(MANAGED), ec2=_Result(RUNNING))
    found = aws_mod.suggest_instances({"profile": "my prod", "region": "eu-west-1"}, ctx)
    assert found == [
        ("mi-office", "office · mi-office"),
        ("i-web", "web · i-web"),
        ("i-bare", "i-bare (not reachable by Session Manager)"),
    ]
    for command in ctx.commands:
        assert "my prod" in shlex.split(command)
        assert "--region eu-west-1" in command


def test_one_permission_is_enough(aws_mod):
    assert aws_mod.suggest_instances({}, _AwsCtx(ssm=_Result(MANAGED), ec2=DENIED)) == [
        ("i-web", "ip-1.internal · i-web"), ("mi-office", "office · mi-office")]
    assert aws_mod.suggest_instances({}, _AwsCtx(ssm=DENIED, ec2=_Result(RUNNING))) == [
        ("i-web", "web · i-web"), ("i-bare", "i-bare")]


def test_both_lists_refused_shows_what_aws_said(aws_mod):
    with pytest.raises(RuntimeError, match="AccessDenied"):
        aws_mod.suggest_instances({}, _AwsCtx(ssm=DENIED, ec2=DENIED))


def test_profiles(aws_mod):
    ctx = _AwsCtx(configure=_Result("default\nprod\n"))
    assert aws_mod.suggest_profiles({}, ctx) == [("default", "default"), ("prod", "prod")]


def test_fields_still_load_on_an_sshpilot_without_suggestions(monkeypatch):
    mod = _load()

    class OldFieldSpec:
        __dataclass_fields__ = {"key": None}

        def __init__(self, key, label, kind="text", default=None, choices=None,
                     placeholder="", required=False, group="general"):
            self.key = key

    monkeypatch.setattr(mod, "FieldSpec", OldFieldSpec)
    assert len(mod.AwsSsmBackend().connection_fields()) == 4


def _ctx(registry_mod):
    from sshpilot.plugins.api import PluginContext
    return PluginContext(plugin_id="aws-ssm", app_config=None,
                         connection_manager=None,
                         protocol_registry=registry_mod.protocol_registry())
