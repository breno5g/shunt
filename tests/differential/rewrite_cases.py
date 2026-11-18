"""Casos de Rewrite: cada um vira um conjunto de regras restrito ao seu próprio caminho."""

from __future__ import annotations

from dataclasses import dataclass, replace

from alfandega.core.location import Location
from alfandega.core.settings import Rewrite, RewriteRule, RewriteSet, Settings

from .harness import Call, Case, Env, Scenario, View, observable


@dataclass(frozen=True)
class RuleCase:
    """Regras aplicadas só a /<id>/*.

    URLs que começam com "/" ganham esse prefixo. Em URLs e nos valores das regras,
    {case} vira o id e {port_a}/{port_b} viram as portas das origens.
    """

    id: str
    rules: tuple[RewriteRule, ...]
    calls: tuple[Call, ...]
    view: View = observable
    sets: tuple[RewriteSet, ...] = ()
    """Conjuntos próprios do caso, no lugar do automático ({case} também vale nos caminhos)."""


def rule(kind: str, **fields: object) -> RewriteRule:
    return RewriteRule(kind=kind, **fields)  # type: ignore[arg-type]


def on_response(kind: str, **fields: object) -> RewriteRule:
    return rule(kind, on_request=False, on_response=True, **fields)


def get(url: str = "/x", *headers: tuple[str, str]) -> Call:
    return Call(url, headers=headers)


def _bound(item: RewriteRule, case_id: str, env: Env) -> RewriteRule:
    def bound(text: str) -> str:
        # As portas das origens só existem em tempo de execução.
        return (
            text.replace("{case}", case_id)
            .replace("{port_a}", str(env.port_a))
            .replace("{port_b}", str(env.port_b))
        )

    return replace(item, match_value=bound(item.match_value), new_value=bound(item.new_value))


def _sets(case: RuleCase, env: Env) -> tuple[RewriteSet, ...]:
    own = case.sets or (RewriteSet(name=case.id, locations=(Location(path="/{case}/*"),)),)
    return tuple(
        replace(
            rule_set,
            locations=tuple(
                replace(location, path=location.path.replace("{case}", case.id))
                for location in rule_set.locations
            ),
            rules=tuple(_bound(item, case.id, env) for item in rule_set.rules or case.rules),
        )
        for rule_set in own
    )


def _url(url: str, case_id: str) -> str:
    absolute = f"http://{{a}}/{case_id}{url}" if url.startswith("/") else url
    return absolute.replace("{case}", case_id)


def rewrite_scenario(name: str, cases: tuple[RuleCase, ...]) -> Scenario:
    def settings(env: Env) -> Settings:
        sets = tuple(rule_set for case in cases for rule_set in _sets(case, env))
        return Settings(rewrite=Rewrite(sets=sets))

    return Scenario(
        name,
        settings,
        tuple(
            Case(
                case.id,
                tuple(replace(call, url=_url(call.url, case.id)) for call in case.calls),
                view=case.view,
            )
            for case in cases
        ),
    )
