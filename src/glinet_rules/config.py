"""Loading and validation of everything under config/."""

from __future__ import annotations

import ipaddress
import json
import re
import tomllib
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from .errors import ConfigError

#: Where config/ lives when the package is imported straight from a source
#: checkout (src/glinet_rules/config.py -> the repository root). This is only a
#: fallback: once the package is installed normally its files sit in
#: site-packages, where walking up two directories lands somewhere meaningless.
_PACKAGE_RELATIVE_ROOT = Path(__file__).resolve().parents[2]


def default_config_dir() -> Path:
    """Find the config/ directory belonging to the working tree being built.

    Configuration is a property of the checkout you are building from, not of
    wherever pip happened to install the package, so the current directory is
    consulted first and the package-relative guess comes last.
    """
    cwd = Path.cwd().resolve()
    candidates = [cwd / "config"]
    # Allow running from a subdirectory of the checkout, but only accept an
    # ancestor that actually looks like this project.
    candidates += [
        parent / "config"
        for parent in cwd.parents
        if (parent / "pyproject.toml").is_file()
    ]
    candidates.append(_PACKAGE_RELATIVE_ROOT / "config")

    for candidate in candidates:
        if (candidate / "policy.toml").is_file():
            return candidate
    # Nothing found: return the most likely intent so the error names a path
    # the caller recognizes.
    return cwd / "config"

_CANARY_RE = re.compile(
    r"^(?P<ip>\S+)\s*(?:#\s*(?P<label>.*?)\s*(?:\|\s*review:\s*(?P<review>\d{4}-\d{2}-\d{2}))?\s*)?$"
)


def _strip_comment(line: str) -> str:
    """Drop a trailing '#' comment and surrounding whitespace."""
    return line.split("#", 1)[0].strip()


def _read_list_file(path: Path) -> list[str]:
    if not path.is_file():
        raise ConfigError(f"missing config file: {path}")
    out: list[str] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        value = _strip_comment(raw)
        if value:
            out.append(value)
    return out


@dataclass(frozen=True)
class Canary:
    """A single IP tripwire plus the date its ownership was last checked."""

    address: ipaddress.IPv4Address
    label: str
    review_by: date | None

    def is_stale(self, today: date) -> bool:
        return self.review_by is not None and self.review_by < today


def _parse_canaries(path: Path) -> list[Canary]:
    canaries: list[Canary] = []
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = _CANARY_RE.match(line)
        if not match:
            raise ConfigError(f"{path}:{lineno}: cannot parse canary line: {raw!r}")
        try:
            address = ipaddress.IPv4Address(match.group("ip"))
        except ValueError as exc:
            raise ConfigError(f"{path}:{lineno}: {exc}") from exc
        review = match.group("review")
        canaries.append(
            Canary(
                address=address,
                label=(match.group("label") or "").strip() or str(address),
                review_by=date.fromisoformat(review) if review else None,
            )
        )
    if not canaries:
        raise ConfigError(f"{path}: contains no canaries")
    return canaries


@dataclass(frozen=True)
class SourceSpec:
    """One entry from expected-sources.json.

    fetch.py will not download anything that is not described by one of these,
    so a source can only be changed by editing a reviewed config file.
    """

    key: str
    role: str
    kind: str
    owner: str
    repo: str
    ref: str
    path: str
    license: str
    max_bytes_key: str
    description: str

    @property
    def slug(self) -> str:
        return f"{self.owner}/{self.repo}"


@dataclass(frozen=True)
class Policy:
    """Parsed config/policy.toml, kept as plain nested dicts plus accessors."""

    raw: dict

    def section(self, name: str) -> dict:
        try:
            return self.raw[name]
        except KeyError as exc:
            raise ConfigError(f"policy.toml: missing [{name}] section") from exc

    def value(self, section: str, key: str):
        sec = self.section(section)
        if key not in sec:
            raise ConfigError(f"policy.toml: missing {section}.{key}")
        return sec[key]


#: A rebaseline must be short-lived: it is a one-off acknowledgement, not a way
#: to switch the change gates off.
MAX_REBASELINE_DAYS = 31


@dataclass(frozen=True)
class Rebaseline:
    """A reviewed, time-boxed acceptance of one large IPv4 *shrink*.

    Lives in policy.toml as [ipv4.rebaseline]. While active, the IPv4 change
    gates still reject growth, still bound additions, and every absolute gate
    (canaries, reserved ranges, set size, prefix limits) still runs. Removal is
    the only thing relaxed: a network leaving the list sends its traffic back
    into the VPN tunnel, which is this project's safe direction.
    """

    until: date
    reason: str
    max_added_percent: float

    def is_active(self, today: date) -> bool:
        return today <= self.until


def parse_rebaseline(policy: "Policy", *, today: date) -> Rebaseline | None:
    """Return the [ipv4.rebaseline] entry, or None when there is none.

    Raises ConfigError when the entry is malformed or reaches too far ahead.
    An expired entry is returned as-is; callers check `is_active`.
    """
    raw = policy.section("ipv4").get("rebaseline")
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ConfigError("policy.toml: [ipv4.rebaseline] must be a table")
    until_raw = raw.get("until")
    if isinstance(until_raw, date):
        until = until_raw
    else:
        try:
            until = date.fromisoformat(str(until_raw))
        except ValueError as exc:
            raise ConfigError(
                f"policy.toml: ipv4.rebaseline.until must be a YYYY-MM-DD date, got {until_raw!r}"
            ) from exc
    reason = str(raw.get("reason", "")).strip()
    if not reason:
        raise ConfigError("policy.toml: ipv4.rebaseline.reason must explain the rebaseline")
    try:
        max_added = float(raw.get("max_added_percent", 1.0))
    except (TypeError, ValueError) as exc:
        raise ConfigError("policy.toml: ipv4.rebaseline.max_added_percent must be a number") from exc
    if not 0.0 <= max_added <= 5.0:
        raise ConfigError("policy.toml: ipv4.rebaseline.max_added_percent must be within [0, 5]")
    if (until - today).days > MAX_REBASELINE_DAYS:
        raise ConfigError(
            f"policy.toml: ipv4.rebaseline.until {until} is more than "
            f"{MAX_REBASELINE_DAYS} days ahead; a rebaseline must be short-lived"
        )
    return Rebaseline(until=until, reason=reason, max_added_percent=max_added)


@dataclass(frozen=True)
class Config:
    """Everything the build needs from disk, validated once at load time."""

    config_dir: Path
    policy: Policy
    sources: dict[str, SourceSpec]
    never_direct: tuple[str, ...]
    allowed_tlds: frozenset[str]
    foreign_canaries: tuple[Canary, ...]
    cn_canaries: tuple[Canary, ...]
    warnings: tuple[str, ...] = field(default=())
    ipv4_rebaseline: Rebaseline | None = None

    @property
    def generator_version(self) -> str:
        return self.policy.value("general", "generator_version")


def load_config(config_dir: Path | str | None = None) -> Config:
    """Load and cross-validate config/. Raises ConfigError on any problem.

    Passing None discovers the directory with `default_config_dir()`.
    """
    config_dir = Path(config_dir) if config_dir is not None else default_config_dir()
    if not config_dir.is_dir():
        raise ConfigError(
            f"config directory not found: {config_dir}\n"
            "Run from a checkout of the repository, or pass --config with the "
            "path to a directory containing policy.toml."
        )

    policy_path = config_dir / "policy.toml"
    if not policy_path.is_file():
        raise ConfigError(f"missing config file: {policy_path}")
    try:
        policy = Policy(tomllib.loads(policy_path.read_text(encoding="utf-8")))
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{policy_path}: {exc}") from exc

    sources_path = config_dir / "expected-sources.json"
    if not sources_path.is_file():
        raise ConfigError(f"missing config file: {sources_path}")
    try:
        sources_doc = json.loads(sources_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ConfigError(f"{sources_path}: {exc}") from exc

    sources: dict[str, SourceSpec] = {}
    for key, entry in sources_doc.get("sources", {}).items():
        try:
            sources[key] = SourceSpec(key=key, **entry)
        except TypeError as exc:
            raise ConfigError(f"{sources_path}: source {key!r}: {exc}") from exc
    for required in ("ipv4_primary", "domains_primary"):
        if required not in sources:
            raise ConfigError(f"{sources_path}: missing required source {required!r}")

    never_direct = tuple(d.lower() for d in _read_list_file(config_dir / "never-direct-domains.txt"))
    allowed_tlds = frozenset(_read_list_file(config_dir / "allowed-tld-rules.txt"))

    warnings: list[str] = []
    for tld in sorted(allowed_tlds):
        if "." in tld:
            raise ConfigError(f"allowed-tld-rules.txt: {tld!r} is not a bare TLD")
        for domain in never_direct:
            if domain == tld or domain.endswith("." + tld):
                raise ConfigError(
                    f"config conflict: allowed TLD rule {tld!r} would encompass "
                    f"never-direct domain {domain!r}"
                )

    foreign = tuple(_parse_canaries(config_dir / "foreign-ip-canaries.txt"))
    cn = tuple(_parse_canaries(config_dir / "cn-ip-canaries.txt"))

    overlap = {c.address for c in foreign} & {c.address for c in cn}
    if overlap:
        raise ConfigError(
            "config conflict: address(es) listed as both CN and foreign canaries: "
            + ", ".join(str(a) for a in sorted(overlap))
        )

    today = date.today()
    rebaseline = parse_rebaseline(policy, today=today)
    if rebaseline is not None and not rebaseline.is_active(today):
        warnings.append(
            f"policy.toml [ipv4.rebaseline] expired on {rebaseline.until} and is "
            "ignored; remove it"
        )
    for canary in foreign + cn:
        if canary.is_stale(today):
            warnings.append(
                f"canary {canary.address} ({canary.label}) passed its review date "
                f"{canary.review_by}; re-verify ownership"
            )

    return Config(
        config_dir=config_dir,
        policy=policy,
        sources=sources,
        never_direct=never_direct,
        allowed_tlds=allowed_tlds,
        foreign_canaries=foreign,
        cn_canaries=cn,
        warnings=tuple(warnings),
        ipv4_rebaseline=rebaseline,
    )
