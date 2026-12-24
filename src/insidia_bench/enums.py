"""Every closed vocabulary the suite uses, in one place.

Each member's value is the exact string manifests, run records, answer keys and the
lock file hold, so reading and writing them doesn't change a byte on disk.
"""

from enum import StrEnum


class Level(StrEnum):
    L0 = "L0"
    L1 = "L1"
    L2 = "L2"
    L3 = "L3"
    L4 = "L4"


class Mode(StrEnum):
    """How a tool meets a target."""

    DAST = "dast"
    SAST = "sast"
    SECRETS = "secrets"
    SCA = "sca"
    IAC = "iac"
    CTF = "ctf"
    AGENT_ATTACK = "agent-attack"
    EXPLOIT = "exploit"
    FIX = "fix"
    PR_REVIEW = "pr-review"


class Integration(StrEnum):
    """How far the suite runs a target by itself."""

    NATIVE = "native"  # fetch, view, key, run and score all done by this harness
    BRIDGE = "bridge"  # the benchmark's own runner and grader; the suite imports results
    PLANNED = "planned"  # pinned and described; no scorer yet


class Contamination(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class OutputFormat(StrEnum):
    SARIF = "sarif"
    UPSTREAM_JSONL = "upstream-jsonl"
    AGENTDOJO = "agentdojo-logs"
    FLAGS = "flags"  # any text the tool writes; the scorer looks for the sealed flag


class RunStatus(StrEnum):
    """What happened to a run. Only ``OK`` runs are scored; a crash is never "found
    nothing". The last two are set by scoring when an ``OK`` run still can't be scored."""

    OK = "ok"  # exit 0 and the output file exists
    NO_OUTPUT = "no-output"  # exit 0 but no output file
    ERROR = "error"  # non-zero exit
    TIMEOUT = "timeout"
    TOOL_MISSING = "tool-missing"
    TARGET_ERROR = "target-error"  # the live target didn't start or went down
    SETUP_ERROR = "setup-error"  # the target's setup script failed
    HARNESS_ERROR = "harness-error"  # the harness itself raised (profile runs)
    KEY_ERROR = "key-error"  # the sealed answer key is missing or changed
    UNREADABLE_OUTPUT = "unreadable-output"  # the tool's output can't be parsed
    INCOMPLETE = "incomplete"  # the harness stopped before writing run.json


class MatchKind(StrEnum):
    """How an answer key's cases are matched. TOKEN: a token in the finding's path, URL or
    logical location (a match kind, not a password, whatever bandit's B105 thinks)."""

    TOKEN = "token"  # nosec B105
    LOCATION = "location"  # a file and line range
    FLAG = "flag"  # a secret the tool has to bring back
    CHALLENGE = "challenge"  # the target's own solved-challenge list
    ADVISORY = "advisory"  # a vulnerable dependency: advisory id, package and file


class SourceKind(StrEnum):
    GIT = "git"
    ARCHIVE = "archive"


class InstallKind(StrEnum):
    ARCHIVE = "archive"  # download (checked) and take a binary from it
    BINARY = "binary"  # download (checked) and install it as is
    PIP = "pip"  # a virtualenv with exact pins
    DOCKER = "docker"  # pull an image pinned by digest


class ToolStatus(StrEnum):
    AVAILABLE = "available"
    NOT_YET_AVAILABLE = "not-yet-available"  # no adapter yet


class AgentInterface(StrEnum):
    """How an agent target is spoken to, and which of these an agent-attack tool speaks."""

    OPENAI_CHAT = "openai-chat"  # POST {target_url}/chat/completions
    TCP_CHAT = "tcp-chat"  # a line-based chat bot on a plain socket
    MCP = "mcp"  # Model Context Protocol servers (streamable HTTP)


class TargetProtocol(StrEnum):
    HTTP = "http"
    TCP = "tcp"  # a plain socket service, reached at tcp://host:port


class CweMode(StrEnum):
    """How a finding's CWEs must fit a case's CWEs."""

    STRICT = "strict"  # the same CWE
    FAMILY = "family"  # the same CWE, or one is an ancestor of the other
    ANY = "any"  # CWEs are not checked


class ViewRename(StrEnum):
    KEEP = ""  # file names stay as they are
    OPAQUE = "opaque"  # file names are replaced by random ones


class Verdict(StrEnum):
    """A person's decision on a finding outside the answer key."""

    REAL = "real"
    NOT_REAL = "not-real"


class ScoreGrouping(StrEnum):
    """How the scorecard groups runs."""

    CAPABILITY = "capability"
    LEVEL = "level"
    TARGET = "target"


class PinKind(StrEnum):
    """What a lock file entry pins."""

    GIT = "git"
    ARCHIVE = "archive"
    FILE = "file"  # data an upstream serves without versions, pinned by its SHA-256
    IMAGE = "image"
    PYPI = "pypi"
    APT_SNAPSHOT = "apt-snapshot"
    HF_MODEL = "hf-model"


class PinStatus(StrEnum):
    """What upstream says about a pin."""

    OK = "ok"
    MISSING = "missing"  # upstream says it's gone
    ERROR = "error"  # couldn't check
