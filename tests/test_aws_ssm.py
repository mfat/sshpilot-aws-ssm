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


NO_REGION = _Result(stderr="aws: [ERROR]: An error occurred (NoRegion): You must "
                           "specify a region.", exit_code=253)
NO_CREDENTIALS = _Result(stderr="aws: [ERROR]: An error occurred (NoCredentials): "
                                "Unable to locate credentials.", exit_code=253)
LOGIN_EXPIRED = _Result(stderr="aws: [ERROR]: Error loading login session token: Unable "
                               "to load a existing login session, Please reauthenticate "
                               "with 'aws login'.", exit_code=255)
SSO_EXPIRED = _Result(stderr="aws: [ERROR]: Error loading SSO Token: Token for corp "
                             "does not exist", exit_code=255)
BAD_KEY = _Result(stderr="An error occurred (InvalidClientTokenId)", exit_code=254)
UNSET = _Result(exit_code=1)

buttons = pytest.mark.skipif(
    not hasattr(__import__("sshpilot.plugins.api", fromlist=["x"]), "SetupAction"),
    reason="sshPilot without plugin API 1.19")


def _words(commands):
    return [shlex.split(command) for command in commands]


@buttons
@pytest.mark.parametrize("failure", [NO_CREDENTIALS, LOGIN_EXPIRED])
def test_not_signed_in_offers_the_browser_sign_in(aws_mod, failure):
    ctx = _AwsCtx(configure=UNSET, sts=failure, ssm=failure, ec2=failure)
    values = {"profile": "my prod", "region": "eu-west-1"}
    with pytest.raises(aws_mod.ProtocolError) as error:
        aws_mod.suggest_instances(values, ctx)
    action = error.value.action
    assert not action.choices
    assert _words(action.commands(None)) == [
        ["/opt/aws", "login", "--profile", "my prod", "--region", "eu-west-1"]]
    again = aws_mod.AwsSsmBackend().check_setup(values, ctx)
    assert again.title == error.value.title == "Sign in to AWS"


@buttons
def test_first_sign_in_asks_for_the_region_and_saves_it(aws_mod):
    ctx = _AwsCtx(configure=UNSET, sts=NO_CREDENTIALS, ssm=NO_REGION, ec2=NO_REGION)
    with pytest.raises(aws_mod.ProtocolError) as error:
        aws_mod.suggest_instances({}, ctx)
    action = error.value.action
    assert action.default in dict(action.choices)
    assert _words(action.commands("eu-central-1")) == [
        ["/opt/aws", "login", "--region", "eu-central-1"],
        ["/opt/aws", "configure", "set", "region", "eu-central-1"]]


@buttons
def test_signed_in_without_a_region_asks_only_for_the_region(aws_mod):
    ctx = _AwsCtx(sts=_Result("{}"), ssm=NO_REGION, ec2=NO_REGION)
    with pytest.raises(aws_mod.ProtocolError) as error:
        aws_mod.suggest_instances({"profile": "p"}, ctx)
    assert _words(error.value.action.commands("eu-west-2")) == [
        ["/opt/aws", "configure", "set", "region", "eu-west-2", "--profile", "p"]]


@buttons
def test_company_sign_in_uses_the_profiles_own_kind(aws_mod):
    ctx = _AwsCtx(configure=_Result("corp\n"), ssm=SSO_EXPIRED, ec2=SSO_EXPIRED)
    with pytest.raises(aws_mod.ProtocolError) as error:
        aws_mod.suggest_instances({"profile": "corp"}, ctx)
    assert _words(error.value.action.commands(None)) == [
        ["/opt/aws", "sso", "login", "--profile", "corp"]]


IDENTITY = _Result(json.dumps({"Account": "123456789012",
                               "Arn": "arn:aws:iam::123456789012:user/team/mfat"}))


class _SettingsCtx(_AwsCtx):
    """Like _AwsCtx, with ``aws configure get`` answered per setting."""

    def __init__(self, settings, **answers):
        super().__init__(**answers)
        self.settings = settings

    def run_local_command(self, command, *, timeout=30, input=None):
        words = shlex.split(command)
        if words[1:3] == ["configure", "get"]:
            value = self.settings.get(words[3])
            return _Result(value) if value else UNSET
        return super().run_local_command(command, timeout=timeout, input=input)


def _status(mod, ctx, **values):
    return mod.AwsSsmBackend().editor_status(values, ctx)


@buttons
@pytest.mark.parametrize("settings, sign_out", [
    ({"login_session": "arn"}, [["/opt/aws", "logout", "--profile", "p"]]),
    ({"sso_session": "corp"}, [["/opt/aws", "sso", "logout"]]),
    ({}, None),  # access keys
])
def test_account_row_signed_in(aws_mod, settings, sign_out):
    status = _status(aws_mod, _SettingsCtx(settings, sts=IDENTITY), profile="p")
    assert status.text == "mfat · 123456789012"
    assert not status.suggested and not status.announce
    if sign_out is None:
        assert status.setup is None
    else:
        assert status.button == "Sign Out"
        assert _words(status.setup.action.commands(None)) == sign_out


@buttons
def test_account_row_signed_out(aws_mod):
    status = _status(aws_mod, _SettingsCtx({}, sts=NO_CREDENTIALS), region="eu-west-1")
    assert (status.text, status.button) == ("Not signed in", "Sign In")
    assert status.suggested and not status.announce
    assert not status.setup.action.choices  # the region is known: one click


@buttons
def test_account_row_without_the_programs_announces_them(aws_mod, monkeypatch):
    monkeypatch.setattr(aws_mod.shutil, "which", lambda name: None)
    monkeypatch.setattr(aws_mod, "_is_flatpak", lambda: False)
    status = _status(aws_mod, None)
    assert status.announce and len(status.setup.links) == 2


@buttons
def test_account_row_shows_what_signing_in_cannot_mend(aws_mod):
    with pytest.raises(RuntimeError, match="InvalidClientTokenId"):
        _status(aws_mod, _SettingsCtx({}, sts=BAD_KEY))


def test_an_empty_list_says_where_it_looked(aws_mod):
    empty = dict(ssm=_Result('{"InstanceInformationList": []}'), ec2=_Result('{"Reservations": []}'))
    with pytest.raises(aws_mod.ProtocolError, match=r"No machines in Europe \(Frankfurt\)"):
        aws_mod.suggest_instances({}, _SettingsCtx({"region": "eu-central-1"}, **empty))
    with pytest.raises(aws_mod.ProtocolError, match="No machines in mars-1"):
        aws_mod.suggest_instances({"region": "mars-1"}, _SettingsCtx({}, **empty))


def test_other_failures_never_offer_a_sign_in(aws_mod):
    """Signing in does not mend a wrong access key."""
    ctx = _AwsCtx(configure=UNSET, sts=BAD_KEY, ssm=BAD_KEY, ec2=BAD_KEY)
    with pytest.raises(RuntimeError, match="InvalidClientTokenId") as error:
        aws_mod.suggest_instances({}, ctx)
    assert not isinstance(error.value, aws_mod.ProtocolError)
    assert aws_mod.AwsSsmBackend().check_setup({}, ctx) is None
    assert aws_mod.AwsSsmBackend().check_setup({}, _AwsCtx(sts=_Result("{}"))) is None


def test_sign_in_without_the_dialog_names_the_command(aws_mod, monkeypatch):
    import sshpilot.plugins.api as api

    monkeypatch.delattr(api, "SetupAction", raising=False)
    ctx = _AwsCtx(configure=UNSET, ssm=LOGIN_EXPIRED, ec2=LOGIN_EXPIRED)
    with pytest.raises(aws_mod.ProtocolError, match="aws login --profile 'my prod'"):
        aws_mod.suggest_instances({"profile": "my prod"}, ctx)


def _ctx(registry_mod):
    from sshpilot.plugins.api import PluginContext
    return PluginContext(plugin_id="aws-ssm", app_config=None,
                         connection_manager=None,
                         protocol_registry=registry_mod.protocol_registry())
